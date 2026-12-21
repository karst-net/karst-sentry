<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# Architecture

```
managed device (e.g. macOS, standard user)         collector host
┌───────────────────────────────────────┐         ┌──────────────────────────┐
│ DNS proxy extension (own OS process)   │         │ karst-sentry collector   │
│  - every DNS query, forwarded upstream │         │  (own network, isolated  │
│    intact                              │         │   from anything else on │
│  - writes DNSRecord → dns-queue.jsonl ─┼─┐       │   the host)              │
│                                         │ │       │                          │
│ Filter extension (own OS process)      │ │ shared │  - /v1/devices/{id}/    │
│  - every new flow: remote ip:port,     │ │  App   │    events (bearer auth) │
│    proto, byte tally in/out            │ │ Group  │  - SQLite storage       │
│  - writes FlowRecord → flow-queue.jsonl┼─┤  dir   │  - / dashboard (basic   │
│                                         │ │        │    auth, admin-only)   │
│ KarstSentry.app (menu bar, + a         │ │        └──────────────────────────┘
│ background task on a timer)            │ │                 ▲
│  - visible status only, no report data │ │                 │ HTTPS POST batch
│  - drains both queues above, runs      │◄┘                 │
│    Correlator, writes VisitEvent  ─────┼───────────────────┘
│    → upload-queue.jsonl, then Uploader │
│    drains that queue to the collector  │
└───────────────────────────────────────┘
```

**Why three separate on-disk queues, not one shared in-memory object**:
each System Extension macOS activates runs as its own OS process -- there
is no shared memory between `KarstSentryDNSProxy`, `KarstSentryFilter`, and
the main app. A file in the shared App Group container, not an in-process
`Correlator` instance, is what actually connects them. `SentryCore`'s
`DurableQueue<Record>` is generic over exactly the three record types
these three processes hand off: `DurableQueue<DNSRecord>` (written by the
DNS proxy extension), `DurableQueue<FlowRecord>` (written by the filter
extension), and `DurableQueue<VisitEvent>` (written by the main app,
drained by `Uploader`). The main app is the one process that runs
continuously enough to hold a single long-lived `Correlator` and do the
actual join.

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
