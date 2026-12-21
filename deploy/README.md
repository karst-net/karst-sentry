<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# Deploying the collector

One-time setup on the target host (matches the pattern
`karst-deploy-rc*/karst.nomad.hcl` uses for the `karst` Docker network —
see that file's header comment):

```sh
docker network create karst-sentry

mkdir -p /home/adrian/code/clara/deploy/state
```

Register the host volume in that Nomad client's config (not in the job
spec — Nomad host volumes are declared at the client level):

```hcl
# in the Nomad client's config, e.g. /etc/nomad.d/client.hcl
client {
  host_volume "karst-sentry-data" {
    path      = "/home/adrian/code/clara/deploy/state"
    read_only = false
  }
}
```

then restart the Nomad client agent so it picks up the new volume.

Build and push (or load locally) the collector image:

```sh
cd collector
# however images are built/pushed in this org's existing workflow —
# ghcr.io/karst-net/karst-sentry-collector:TAG, or a local tag for a
# single-node deploy.
```

Run the job, keeping the admin password out of version control:

```sh
nomad job plan deploy/nomad/karst-sentry.nomad.hcl \
  -var="collector_image=ghcr.io/karst-net/karst-sentry-collector:TAG" \
  -var="admin_user=..." -var-file=secrets.vars.hcl

nomad job run ...   # same vars, once plan looks right
```

Add a site block to the host's existing Caddy config
([`Caddyfile.snippet`](Caddyfile.snippet)) for the public hostname —
a distinct hostname/route from whatever Karst's own console/control Caddy
config already serves, not sharing it.
