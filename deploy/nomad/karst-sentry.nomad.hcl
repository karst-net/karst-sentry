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
  default     = "/home/adrian/code/clara/deploy/state"
  description = "Host directory holding karst-sentry.db. Created if absent; must persist across job restarts."
}

variable "collector_image" {
  type        = string
  description = "Image reference for the karst-sentry-collector build, e.g. ghcr.io/karst-net/karst-sentry-collector:TAG or a local tag built from collector/."
}

variable "listen_port" {
  type        = number
  default     = 8085
  description = "Port the collector listens on inside its container; also the host-mapped port Caddy proxies to."
}

variable "admin_user" {
  type        = string
  description = "HTTP basic-auth username for the admin dashboard."
}

variable "admin_pass" {
  type        = string
  description = "HTTP basic-auth password for the admin dashboard. Pass via `nomad job run -var-file` from a file outside version control, not inline."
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

    volume "data" {
      type      = "host"
      source    = "karst-sentry-data"
      read_only = false
    }

    network {
      port "http" {
        static = var.listen_port
      }
    }

    task "collector" {
      driver = "docker"

      volume_mount {
        volume      = "data"
        destination = "/data"
      }

      # network_mode (not "networks" -- that's not a real docker-driver
      # config key) joins the pre-created karst-sentry network, matching
      # how karst.nomad.hcl's own control/keycloak/console tasks join the
      # karst network. network_aliases lets anything else on this same
      # network reach it by name; the static host port above is what lets
      # something on a *different* network (e.g. the existing Caddy job)
      # reach it -- see deploy/Caddyfile.snippet for why that can't just
      # be "localhost".
      config {
        image           = var.collector_image
        ports           = ["http"]
        network_mode    = var.docker_network
        network_aliases = ["karst-sentry-collector"]
      }

      env {
        KARST_SENTRY_LISTEN_ADDR = ":${var.listen_port}"
        KARST_SENTRY_SQLITE_PATH = "/data/karst-sentry.db"
        KARST_SENTRY_ADMIN_USER  = var.admin_user
        KARST_SENTRY_ADMIN_PASS  = var.admin_pass
      }

      resources {
        cpu    = 200
        memory = 128
      }

      service {
        name = "karst-sentry-collector"
        port = "http"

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
