<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# Deploying the collector

One-time setup on the target host (shannon, matching the pattern
`karst-deploy-rc*/karst.nomad.hcl` uses for the `karst` Docker network —
see that file's header comment):

```sh
docker network create karst-sentry
sudo mkdir -p /opt/karst-sentry/data
sudo chown 65532:65532 /opt/karst-sentry/data
```

The `chown` matters: the collector image's final stage is
`gcr.io/distroless/static-debian12:nonroot`, which runs as uid/gid 65532,
not root. Without it, the container starts but fails to open the
database (`sqlite: unable to open database file`), because a bind mount
owned by a different uid only grants that container's user read+execute
on it, not write — caught by actually `docker run`ning the built image
against a bind mount locally, not assumed from reading the Dockerfile.

No Nomad client config change and no Nomad agent restart needed:
`deploy/nomad/karst-sentry.nomad.hcl` bind-mounts `/opt/karst-sentry/data`
directly via the Docker driver's own `volumes` config (the docker plugin
stanza in shannon's `/etc/nomad.d/nomad.hcl` already has `volumes {
enabled = true }`), not Nomad's separate host-volume mechanism — that
would need a `host_volume` block added to the *client's* own config and
the agent restarted to pick it up, on a host that's a live member of the
real cluster and currently running the actual `karst` job. See that
job spec's own comment on the `volumes` line for why this was changed
from an earlier draft that did exactly that.

The image is built and pushed by
[`.github/workflows/collector-image-build-push.yml`](../.github/workflows/collector-image-build-push.yml)
on every push to `main` that touches `collector/`, to
`ghcr.io/karst-net/karst-sentry-collector:latest` /
`:sha-<commit>`. shannon's Nomad agent already has a `docker.auth.config`
pointed at root's own `docker login` for pulling private `ghcr.io/karst-net`
images (same `/etc/nomad.d/nomad.hcl`), so `nomad job run` can pull the
image directly without a separate `docker pull`/load step, as long as
that login covers this new image too (same registry/org as the images it
already pulls for `karst`, so it should).

Run the job, keeping the admin password out of version control:

```sh
nomad job plan deploy/nomad/karst-sentry.nomad.hcl \
  -var="collector_image=ghcr.io/karst-net/karst-sentry-collector:latest" \
  -var="admin_user=..." -var-file=secrets.vars.hcl

nomad job run ...   # same vars, once plan looks right
```

`secrets.vars.hcl` (`admin_pass = "..."`, gitignored) keeps the admin
dashboard password out of version control and out of `nomad job plan`'s
own output.

## Exposing it: TLS in Caddy, dashboard off the internet

The collector serves two listeners: agents' ingest on `listen_port`
(8085) and the admin dashboard on `admin_port` (8086). Only the ingest
routes ever go through the internet, and only through Caddy over TLS.

1. Point a DNS A/AAAA record for the collector's public hostname at
   shannon's external IP.
2. Add a site block to the host's existing Caddy config
   ([`Caddyfile.snippet`](Caddyfile.snippet)) for that hostname — a
   distinct hostname/route from whatever Karst's own console/control
   Caddy config already serves, not sharing it — then reload Caddy.
   Caddy gets and renews a publicly trusted certificate for it on its
   own, and proxies only `/v1/devices/*`; everything else is a 404.
3. On the home router, forward **only TCP 443** to Caddy. Don't forward
   8085 or 8086, and don't forward 80 (Caddy completes the ACME
   TLS-ALPN-01 challenge on 443 alone). If a forward to 8085 exists from
   before, remove it.
4. Reach the dashboard on `http://<shannon's LAN or tailnet
   address>:8086/`. Never port-forward 8086 or add it to a public Caddy
   site.

### Moving an existing deployment over

Earlier deployments forwarded the collector's single plain-HTTP port
straight from the router, with `collector_url` set to `http://...` and
an App Transport Security exception in the reporter bundle. To move one
over:

1. Do steps 1–3 above and check that
   `curl -X POST https://<hostname>/v1/devices/x/events` gets a `401`
   from the collector, not a TLS error, and that `https://<hostname>/`
   gets a `404`.
2. Redeploy the job from this version (`nomad job run`, same vars) so
   the dashboard moves to 8086.
3. Install a client build from this version (it has no ATS exception and
   refuses `http://`), and change each device's `config.json`
   `collector_url` to `https://<hostname>`. Until both happen, that
   device's reports queue up locally and upload once it's fixed; none
   are lost.
4. Remove the old router forward to 8085.
5. Rotate what crossed the internet in cleartext: change the admin
   password (`admin_pass` in `secrets.vars.hcl`, then redeploy), and
   consider enrolling each device afresh for a new token.
