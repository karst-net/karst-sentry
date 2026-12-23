<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# Architecture

```
managed device (e.g. macOS, standard user)         collector host
┌───────────────────────────────────────┐         ┌──────────────────────────┐
│ DNS proxy extension (own OS process,   │         │ karst-sentry collector   │
│ root)                                  │         │  (own network, isolated  │
│  - every DNS query, forwarded upstream │         │   from anything else on │
│    intact                              │         │   the host)              │
│  - writes DNSRecord → dns-queue.jsonl ─┼─┐       │                          │
│                                         │ │       │  - /v1/devices/{id}/    │
│ Filter extension (own OS process, root)│ │ root-  │    events (bearer auth) │
│  - every new flow: remote ip:port,     │ │ owned  │  - SQLite storage       │
│    proto, byte tally in/out            │ │ dir    │  - / dashboard (basic   │
│  - writes FlowRecord → flow-queue.jsonl┼─┤ (0755, │    auth, admin-only)   │
│  - ReportingTimer (own background      │ │ not    └──────────────────────────┘
│    timer): drains both queues above,   │ │ the App         ▲
│    runs Correlator, writes VisitEvent  │ │ Group           │ HTTPS POST batch
│    → upload-queue.jsonl, then Uploader │◄┘ container)      │
│    drains that queue to the collector,─┼───────────────────┘
│    mirroring each upload into a capped │
│    reported-log.jsonl in the same dir  │
│                                         │
│ KarstSentryStatus.app (menu bar,       │
│ standard user, no root)                │
│  - submits activation requests only    │
│  - reads (never writes) reported-log   │
│    .jsonl for "Recent activity"        │
└───────────────────────────────────────┘
```

**Why a root-owned directory, not the App Group container**: an App
Group container resolves under the console user's own home directory --
fully writable by that same standard user this tool exists to keep from
tampering with its own capture history (found on real hardware,
2026-12-21: deleting the queue files there took no admin rights at all).
`SharedStorage.privilegedDirectory` is `/Library/Application
Support/net.karst.sentry`, created and kept at `0755` by whichever
extension gets there first (`ensurePrivilegedDirectory()`), with each
file inside it at `0644` (`DurableQueue`'s own `init`): writable only by
root (the two extensions), but still world-*readable*, since
`reported-log.jsonl` is deliberately something the host app -- and so
the monitored user -- can read (see docs/THREAT-MODEL.md).

`AgentConfig`'s `config.json` lives here too, not the App Group
container, even though it was never moved for the tampering reason
above -- found separately, also on real hardware (2026-12-21), enrolling
a real test device: `containerURL(forSecurityApplicationGroupIdentifier:)`
resolves relative to the *calling process's* own UID, so the host app
(console user) and the two extensions (root) see two different
directories for the same App Group identifier. Once `ReportingTimer`
moved into a root process, a `config.json` written as the console user
-- the only way the App Group container is reachable from outside root
-- could never be read by anything that now looks for it. Living in
`privilegedDirectory` instead sidesteps the per-UID question entirely,
since that path is absolute. The App Group container itself is no
longer used by anything in this codebase; the entitlement declaring it
is left in place (removing it would mean re-registering each bundle
ID's capabilities and regenerating its provisioning profile) but does
nothing currently.

**Why these three queues, not one shared in-memory object**: each System
Extension macOS activates runs as its own OS process -- there is no
shared memory between `KarstSentryDNSProxy` and `KarstSentryFilter`. A
file in `privilegedDirectory`, not an in-process `Correlator` instance,
is what actually connects them. `SentryCore`'s `DurableQueue<Record>` is
generic over exactly the three record types these processes hand off:
`DurableQueue<DNSRecord>` (written by the DNS proxy extension),
`DurableQueue<FlowRecord>` (written by the filter extension), and
`DurableQueue<VisitEvent>` (written by the filter extension's own
`ReportingTimer`, drained by `Uploader`).

**Why `KarstSentryFilter`, not the host app, runs `ReportingTimer`**:
moved here from the host app's own `ReportingLoop` (now deleted) for the
same real-hardware finding above -- a standard user could stop reporting
entirely with one click (Quit), no admin prompt, since the host app ran
as that same standard user. The filter extension already runs as root
and already runs continuously while traffic flows, so it is the one
process in this system both positioned to hold a single long-lived
`Correlator` and *not* reachable by the account this tool is meant to
watch, closing that gap rather than just documenting around it.

## Why correlation happens on-device

A raw packet or flow record only has an IP address, not a domain name.
Rather than ship raw flow and raw DNS records separately and make the
collector reconstruct "what site was this," the main app's periodic
correlation pass joins a flow's remote IP against the most recent DNS
answer observed for that IP, within a short time window, and produces a
single `VisitEvent`:

```
{ ts, domain | null, remote_ip, port, proto, bytes_in, bytes_out, duration_ms }
```

This keeps the collector simple (no packet-level data ever reaches it) and
limits what crosses the network to what a usage report actually needs.
`domain` is `null` when a flow's destination IP doesn't match any DNS
answer observed in the correlation window (e.g. an app that resolved the
address earlier than the window, hardcoded an IP, or used a protocol like
mDNS/QUIC-with-ECH that this prototype doesn't yet resolve).

## Why the transport doesn't depend on Karst

The agent does a plain HTTPS `POST` to a configured collector hostname.
There is no Karst library dependency anywhere in `client/`. This is
deliberate: the motivating problem was a VPN tunnel being actively blocked
by a network's firewall, so the fix does not route this agent's own
traffic through a VPN tunnel either. If Karst happens to be installed and
active on the same device, and its mesh DNS resolves that same hostname
to an internal address, that's incidental — nothing in the agent's code
branches on whether Karst is present.

Confirmed on real hardware (2026-12-23): a Network Extension provider's
own networking (the only thing `KarstSentryFilter`'s `Uploader` has, since
reporting runs inside that extension, not the host app — see
`client/README.md`'s own note on why) cannot route through *any* active
VPN tunnel at all, including Tailscale's, regardless of what the
collector hostname resolves to. That's a stronger version of "doesn't
depend on Karst" than originally intended: it means this agent's traffic
can't use *any* VPN tunnel present on the device, deliberately or not.
The actual deployment on shannon reaches the collector over the regular
internet instead (the home router port-forwards one port to it), and
since that collector has no publicly-trusted TLS cert yet, the "HTTPS"
above is aspirational for now — the real `collector_url` is plain HTTP to
a domain `KarstSentryFilter` carries a narrow ATS exception for.

## Why the collector doesn't share Karst's auth or network

Where this is deployed alongside Karst's own control-plane services (same
host, different Nomad job), the collector:

- runs on its own Docker network, never joining the network
  control/Keycloak/console use;
- checks its own HTTP basic-auth credential for the admin dashboard,
  rather than depending on the same Keycloak instance Karst's console
  uses.

Both choices keep this prototype's blast radius — a new, less-reviewed
service — from reaching anything the Karst control plane depends on.

## Data model

- `devices`: one row per enrolled device — id, display name, hashed
  bearer token, creation time. The raw token is shown once at enrollment
  and never stored.
- `visit_events`: one row per correlated visit — device id, timestamp,
  domain (nullable), remote IP, port, protocol, bytes in/out, duration.
  Indexed on `(device_id, ts)` since every query is "this device, this
  time range."

## Multi-device shape

Every ingest and dashboard route is scoped by `device_id`, and each
device has its own bearer token, even though the first real deployment is
a single laptop. That's intentional given this is meant as a prototype for
a possible general Karst feature, not a one-off hardcoded for one device.
