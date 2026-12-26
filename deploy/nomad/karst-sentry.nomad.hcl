# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright the karst-sentry contributors.
#
# Standalone job for the karst-sentry collector. Deliberately isolated
# from any Karst production job that might share the same Nomad node:
# its own Docker network (never the `karst` network control/keycloak/
# console use), its own host volume, its own admin credential. See
# docs/ARCHITECTURE.md for why.

variable "node_name" {
  type        = string
  default     = "shannon"
  description = "Nomad node (attr.unique.hostname) to pin this job to, since its SQLite file is bind-mounted from one host path."
}

variable "data_dir" {
  type        = string
  default     = "/opt/karst-sentry/data"
  description = "Host directory (on var.node_name, not this repo's checkout) holding karst-sentry.db. Created if absent; must persist across job restarts."
}

variable "collector_image" {
  type        = string
  description = "Image reference for the karst-sentry-collector build, e.g. ghcr.io/karst-net/karst-sentry-collector:TAG or a local tag built from collector/."
}

variable "listen_port" {
  type        = number
  default     = 8085
  description = "Agents' ingest port inside the container; also the host-mapped port Caddy proxies /v1/devices/* to. Never forward this from the router directly: only Caddy's 443 is forwarded."
}

variable "admin_port" {
  type        = number
  default     = 8086
  description = "Admin dashboard port inside the container and on the host. Reach it over the LAN or tailnet only; never port-forward it or add it to a public Caddy site."
}

variable "admin_user" {
  type        = string
  description = "HTTP basic-auth username for the admin dashboard."
}

variable "admin_pass" {
  type        = string
  description = "HTTP basic-auth password for the admin dashboard. Pass via `nomad job run -var-file` from a file outside version control, not inline."
}

variable "retention_days" {
  type        = number
  default     = 180
  description = "Days of visit events the collector keeps; older events are deleted hourly. 0 keeps every event forever."
}

variable "docker_network" {
  type        = string
  default     = "karst-sentry"
  description = "Pre-created via `docker network create karst-sentry`, distinct from the `karst` network Karst's own control/keycloak/console job uses."
}

job "karst-sentry" {
  datacenters = ["dc1"]
  type        = "service"

  constraint {
    attribute = "${attr.unique.hostname}"
    value     = var.node_name
  }

  group "collector" {
    count = 1

    network {
      port "http" {
        static = var.listen_port
      }
      # The dashboard's own port, kept off the ingest port on purpose
      # (see collector/cmd/karst-sentry-collector/main.go): the router
      # forwards only 443 to Caddy, and Caddy only proxies the agents'
      # ingest routes, so nothing public ever reaches this one.
      port "admin" {
        static = var.admin_port
      }
    }

    task "collector" {
      driver = "docker"

      # A direct Docker bind-mount via the driver's own `volumes` config,
      # not a Nomad-level `volume "data" { type = "host" ... }` block:
      # that mechanism requires the target the (real, shared) Nomad
      # client registers a matching `host_volume` in its own agent
      # config first, which would mean editing /etc/nomad.d/nomad.hcl on
      # shannon and restarting its Nomad agent -- a live member of the
      # real cluster, currently running the actual `karst` job. The
      # docker plugin stanza there already has `volumes { enabled =
      # true }`, so a plain bind-mount works without touching that
      # agent's config or restarting it at all.
      config {
        image           = var.collector_image
        ports           = ["http", "admin"]
        network_mode    = var.docker_network
        network_aliases = ["karst-sentry-collector"]
        volumes         = ["${var.data_dir}:/data"]
      }

      env {
        KARST_SENTRY_LISTEN_ADDR       = ":${var.listen_port}"
        # All interfaces inside the container, so Docker's port mapping
        # can reach it; what keeps it private is that nothing forwards
        # the host's var.admin_port.
        KARST_SENTRY_ADMIN_LISTEN_ADDR = ":${var.admin_port}"
        KARST_SENTRY_SQLITE_PATH       = "/data/karst-sentry.db"
        KARST_SENTRY_ADMIN_USER        = var.admin_user
        KARST_SENTRY_ADMIN_PASS        = var.admin_pass
        KARST_SENTRY_RETENTION_DAYS    = "${var.retention_days}"
      }

      resources {
        cpu    = 200
        memory = 128
      }

      service {
        # Nomad's own native service discovery, not Consul: karst's own
        # job (karst-deploy-rc*/karst.nomad.hcl) has no `service` stanza
        # at all, precisely because this cluster doesn't run Consul --
        # without `provider = "nomad"`, Nomad defaults a `service` block
        # to Consul and adds an implicit `${attr.consul.version}`
        # placement constraint, which `nomad job plan` confirmed fails
        # outright on every node here ("1 nodes excluded by filter").
        provider = "nomad"
        name     = "karst-sentry-collector"
        port     = "http"

        check {
          type     = "http"
          path     = "/healthz"
          interval = "30s"
          timeout  = "5s"
        }
      }
    }
  }
}
