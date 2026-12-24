<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# Threat model

This is a monitoring tool. Writing down plainly what it captures, who can
see it, and what it deliberately does not do is the point of this
document — not a compliance exercise.

## What it captures

For every network flow a managed device makes, once correlated on-device:

- the domain name, when one can be matched (see
  [`ARCHITECTURE.md`](ARCHITECTURE.md) for how correlation works and when
  it fails);
- the remote IP address and port;
- the protocol (TCP/UDP);
- bytes sent and received;
- start time and duration.

It does **not** capture, by design:

- page content, request/response bodies, URLs or paths beyond the domain,
  or anything else that would require inspecting TLS-encrypted payloads;
- keystrokes, screen content, messages, files, or any other on-device
  activity unrelated to network flows;
- credentials of any kind.

## Who can see the data

- The device's own user **can** see a bounded window of recent reported
  events from the device itself — the agent's menu bar app's "Recent
  activity" list. This is a deliberate choice, not an oversight: a tool
  whose job is accountability is less defensible if the person being
  watched cannot check what it has actually sent, and showing a rolling
  window costs nothing a determined reader of this source code (see
  "Why this repository is public" below) couldn't already infer from the
  data model. What the device's own user cannot do is see further back
  than that window, or anything from any *other* device — both need the
  collector's own admin credential, which is never stored on this device
  (see `AgentConfig`'s own doc comment).
- Whoever holds the collector's admin credential can see everything for
  every device registered to that collector instance. In the first real
  deployment, that is one parent, for one device, registered to one
  collector they run themselves.
- The bearer token transmitted between agent and collector, if captured in
  transit, would let an attacker submit forged events for that device —
  it does not grant read access to past events (the dashboard uses a
  separate admin credential). It travels only over TLS: the agent
  refuses a `collector_url` that isn't `https`, carries no App Transport
  Security exception, and the public path is Caddy on 443 with a
  publicly trusted certificate. Earlier deployments (through December
  2026) sent it, the reports and the dashboard's basic-auth credentials
  over plain HTTP through a router port forward, so a token or admin
  password from that period should be treated as possibly captured and
  rotated.
- The admin dashboard is served on its own collector listener, separate
  from the agents' ingest port, and is meant to be reached over the LAN
  or the tailnet only. Its basic-auth credential is never sent across
  the internet as part of normal operation.

## Why a standard-user account on the device cannot disable it

On macOS, enabling or disabling a System Extension, or changing a Network
Extension content-filter configuration, requires administrator
authentication (`systemextensionsctl`, and the equivalent System Settings
UI, both prompt for an admin password). A standard (non-admin) user account
cannot turn the agent off, uninstall it, or starve it of the entitlements it
needs — short of wiping the whole machine, which is outside this tool's
threat model to prevent (an administrator-level action is always able to
discard any client-side control; this tool's job is to make the *normal*
toggles unavailable to the monitored account, not to defend against a full
reinstall).

This used to be a narrower claim than the heading implied: capture itself
needed admin auth to disable, as above, but the on-disk queues
connecting the two System Extensions to the correlate-and-upload step,
and that step's own on/off switch, lived entirely inside the agent's
menu bar app — a standard-user-owned process, reading and writing files
inside that same standard user's own App Group container. Found on real
hardware (2026-12-21): a standard user could delete those `.jsonl` files
directly, no admin rights needed, erasing unreported activity before it
ever reached the collector, and quitting the app (one click, no prompt)
stopped uploading entirely. Fixed by moving both the storage (now a
root-owned directory, `SharedStorage.privilegedDirectory`) and the
correlate-and-upload step itself behind the same admin-auth boundary
the System Extensions already had. That step is now split across two
root processes rather than one — `KarstSentryFilter`'s own
`CorrelationTimer` correlates, and `KarstSentryReporter` (a separate
root LaunchDaemon, installed via `SMAppService.daemon()`, itself
requiring admin approval the same way the System Extensions do) uploads
— but the admin-auth boundary around both halves is the same one
described here: neither is reachable or stoppable from the monitored
account. The host app now only submits activation/registration requests
and reads (never writes) a capped, world-readable log of what's already
been successfully reported, for the "Recent activity" display above —
it has no access to anything not yet uploaded, and no way to stop the
extensions or the reporter daemon from capturing, correlating, or
uploading regardless of whether it's even running.

## Why this repository is public

The most common failure mode of monitoring software is that the monitored
person has no way to know what it actually does, and has to trust a
vendor's marketing description of it. Publishing the source — including
this document — means anyone, including the person being monitored once
they're old enough to read code, can verify the claims above directly
instead of taking them on faith. That transparency is treated as a feature
of the design, not a risk to be minimized by keeping the repo private.

## Known limitations (prototype status)

- Domain correlation can miss or mismatch flows, as above; a `null` domain
  is reported honestly rather than silently guessed. The collector does
  make one best-effort guess of its own after the fact — a reverse-DNS
  (PTR) lookup on the remote IP, run server-side, mainly to catch traffic
  for which no DNS query the device observed ever matches (investigated
  2026-12-23: mostly ordinary HTTP connection reuse over shared CDN/edge
  IPs, not encrypted DNS bypassing the device — see
  `docs/ARCHITECTURE.md`) — but that result is stored and shown
  separately from a real on-device-correlated domain, and clearly marked
  wherever it's shown, rather than presented with the same confidence.
- IPv6 correlation specifically can under-match: the DNS parser doesn't
  produce RFC 5952 zero-compressed addresses, so a flow's OS-reported
  endpoint string may not exactly match a DNS answer's address string even
  when they're the same address. IPv4 is unaffected.
- No defense against a determined administrator-level attacker on the
  monitored device (see above) — this targets a standard-user account, not
  a hostile root user.
- No rate limiting or anomaly detection on the collector yet; it is a
  straightforward authenticated ingest-and-store service.
- Not independently security-reviewed.
