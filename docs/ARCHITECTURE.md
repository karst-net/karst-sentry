<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# Architecture

```
managed device (e.g. macOS, standard user)           collector host
┌─────────────────────────────────────────┐         ┌──────────────────────────┐
│ DNS proxy extension (own OS process,     │         │ karst-sentry collector   │
│ root, System Extension)                  │         │  (own network, isolated  │
│  - every DNS query, forwarded upstream   │         │   from anything else on │
│    intact                                │         │   the host)              │
│  - writes DNSRecord → dns-queue.jsonl ───┼─┐       │                          │
│                                           │ │       │  - /v1/devices/{id}/    │
│ Filter extension (own OS process, root,  │ │ root-  │    events (bearer auth) │
│ System Extension)                        │ │ owned  │  - SQLite storage       │
│  - every new flow: remote ip:port,       │ │ dir    │  - dashboard: own port, │
│    proto, byte tally in/out              │ │ (0700, │    never forwarded     │
│  - writes FlowRecord → flow-queue.jsonl ─┼─┤ not    └──────────────────────────┘
│  - CorrelationTimer (own background      │ │ the App         ▲
│    timer): drains both queues above,     │ │ Group           │ HTTPS POST,
│    runs Correlator, writes VisitEvent    │ │ container,      │ capped batches
│    → upload-queue.jsonl                  │◄┘ cross-process   │
│                                           │   flock'd)        │
│ KarstSentryReporter (own OS process,     │        │          │
│ root, plain LaunchDaemon — not a System  │        │          │
│ Extension, launchd-invoked every 300s)   │        │          │
│  - drains upload-queue.jsonl──────────────┼────────┘          │
│  - Uploader POSTs each batch to the ─────┼───────────────────┘
│    collector, removing it from the queue│
│    only once acknowledged                │
│                                           │
│ KarstSentryStatus.app (menu bar,         │
│ standard user, no root)                  │
│  - submits System Extension activation   │
│    requests and registers the reporter   │
│    LaunchDaemon (SMAppService.daemon())  │
│  - reads nothing from the queue dir      │
└─────────────────────────────────────────┘
```

**Why a root-owned directory, not the App Group container**: an App
Group container resolves under the console user's own home directory --
fully writable by that same standard user this tool exists to keep from
tampering with its own capture history (found on real hardware,
2026-12-21: deleting the queue files there took no admin rights at all).
`SharedStorage.privilegedDirectory` is `/Library/Application
Support/net.karst.sentry`, created and kept at `0700` by whichever
extension gets there first (`ensurePrivilegedDirectory()`), with each
file inside it at `0600` (`DurableQueue`, which also puts that mode back
after every atomic rewrite): readable and writable only by root (the two
extensions and `KarstSentryReporter`). These files hold every DNS query
and flow on the device, for every account on it, so nothing
unprivileged may read them either (review of 2026-12-24; see
docs/THREAT-MODEL.md). The host app reads nothing here.

`AgentConfig`'s `config.json` lives here too, not the App Group
container, even though it was never moved for the tampering reason
above -- found separately, also on real hardware (2026-12-21), enrolling
a real test device: `containerURL(forSecurityApplicationGroupIdentifier:)`
resolves relative to the *calling process's* own UID, so the host app
(console user) and the two extensions (root) see two different
directories for the same App Group identifier. Once the correlate-and-
upload step moved into a root process, a `config.json` written as the
console user -- the only way the App Group container is reachable from
outside root
-- could never be read by anything that now looks for it. Living in
`privilegedDirectory` instead sidesteps the per-UID question entirely,
since that path is absolute. The App Group container itself is no
longer used by anything in this codebase; the entitlement declaring it
is left in place (removing it would mean re-registering each bundle
ID's capabilities and regenerating its provisioning profile) but does
nothing currently.

**Why these three queues, not one shared in-memory object**: each of
`KarstSentryDNSProxy`, `KarstSentryFilter`, and now `KarstSentryReporter`
runs as its own OS process -- there is no shared memory between any of
them. A file in `privilegedDirectory`, not an in-process `Correlator` or
`Uploader` instance, is what actually connects them. `SentryCore`'s
`DurableQueue<Record>` is generic over exactly the three record types
these processes hand off: `DurableQueue<DNSRecord>` (written by the DNS
proxy extension), `DurableQueue<FlowRecord>` (written by the filter
extension), and `DurableQueue<VisitEvent>` (written by the filter
extension's own `CorrelationTimer`, drained by `KarstSentryReporter`'s
`Uploader`). That last queue is the one case where the writer and the
remover are in two genuinely different processes rather than just two
different System Extensions, which is why `DurableQueue` takes a real
cross-process (`flock(2)`) lock, not just its own in-process one -- see
that type's own doc comment, and `appendWaitsForAnotherHolderOfTheFileLock`
in its tests.

**Why `KarstSentryFilter`, not the host app, runs `CorrelationTimer`**:
moved here from the host app's own `ReportingLoop` (now deleted) for the
same real-hardware finding above -- a standard user could stop reporting
entirely with one click (Quit), no admin prompt, since the host app ran
as that same standard user. The filter extension already runs as root
and already runs continuously while traffic flows, so it is the one
process in this system both positioned to hold a single long-lived
`Correlator` and *not* reachable by the account this tool is meant to
watch, closing that gap rather than just documenting around it.

**Why `KarstSentryReporter` is its own LaunchDaemon, not folded into
`KarstSentryFilter`**: it used to be -- `KarstSentryFilter`'s own
`ReportingTimer` ran `Uploader` directly, in-process, until
karst-net/karst-sentry#41. Confirmed on real hardware: a Network
Extension provider's own networking cannot reach anything off the local
network at all, regardless of what the collector hostname resolves to
-- a strictly stronger restriction than the VPN-routing one described
below, and not one any entitlement or configuration can lift, since it's
inherent to the provider sandbox itself. Uploading therefore has to run
somewhere that isn't a Network Extension provider; `KarstSentryReporter`
is a plain root `SMAppService.daemon()`, registered by
`KarstSentryStatus` (the only process that both runs as admin-launched
and isn't itself sandboxed) and re-registered unconditionally on every
launch of the host app, not merely when first missing -- found on real
hardware that guarding `register()` on "already `.enabled`" leaves
`launchd`'s own cached `ProgramArguments` stale after an update, since
that cache is only refreshed by a fresh `register()` call, never by
`launchd` re-reading the plist on its own. Being a plain LaunchDaemon
rather than a System Extension, `KarstSentryReporter` carries no
NetworkExtension entitlement -- but it still needs a real Developer ID
Application provisioning profile and a genuine (if minimal) `.app`
bundle wrapping its executable: found on real hardware that `amfid`'s
embedded-provisioning-profile lookup requires an actual `Contents/`
directory to walk up to and back down into, and never finds a profile
merely sitting on disk next to a bare executable, regardless of
entitlements.

**Why `Uploader` sends capped batches, not the whole pending queue in
one request**: found on real hardware once uploading actually started
working again after the above -- a backlog that had grown into six
figures (hours of blocked uploads during the debugging above, with
`CorrelationTimer` still appending the whole time) turned one
all-or-nothing POST so large it got reset mid-transfer, with the request
never even reaching the collector's own handler. The same oversized
request then failed identically on every 300s retry: permanently stuck,
not merely slow. `Uploader.flush()` instead drains the queue a few
hundred events at a time, removing each batch only once the collector
acknowledges it, so a backlog of any size makes steady forward progress
and a mid-batch failure never has to redo already-confirmed work.

**Why `Uploader` splits a refused batch instead of retrying it**: a
4xx used to be treated like a 5xx, so one batch the collector would
never accept (a 400 for a malformed event, a 413 for a body over its
cap) was offered unchanged on every pass, forever, with the whole
backlog stuck behind it. Now a 400, 413 or similar splits the batch in
half and sends each half on its own, down to single events. A single
refused event is dropped, but only once the collector has accepted
something else in the same pass; if it refuses everything, that looks
like the agent and collector disagreeing about the format, and nothing
is dropped. A 401, 403, 404 or 405 is about the device or the URL, not
the events, so it keeps the backlog without splitting, and 5xx, 408 and
429 are retried unchanged on the next pass. The collector logs every
400 and 413 it sends, with the device ID, so a dropped event always
leaves a line on that side.

**Why a queue skips lines it can't read, and stops growing at 64 MiB**
(review of 2026-12-24): a process that crashed, or a Mac that lost
power, partway through an append left half a line at the end of a
queue file, and one undecodable line used to make every later read of
that queue throw, so nothing behind it was ever delivered. Each queue
now ends a torn last line before its next append, skips any line that
doesn't decode, and copies skipped lines into a `.quarantine` file
beside it (capped at 1 MiB) as it drains past them. With the collector
unreachable the queues also used to grow until the disk filled; each
now refuses new records once 64 MiB is waiting, logging the first
refusal and the total once it has room again, and `CorrelationTimer`
keeps draining the DNS and flow queues while the upload queue is full
rather than retrying (and duplicating) the same batch forever. See
`DurableQueue`'s doc comment for why it refuses the newest record
rather than dropping the oldest.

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
answer retained within `Correlator`'s matching window (e.g. an app that
resolved the address long enough ago that the answer's since been
pruned, a hardcoded IP, or a protocol like mDNS/QUIC-with-ECH that this
prototype doesn't yet resolve).

**Why the match is against a flow's own *open* time, not its close
time**: `FlowRecord.ts` is stamped when a flow closes, since that's the
only point its final byte tally and duration are known. Matching
directly against `flow.ts`, as `Correlator` used to, meant the DNS
answer behind a connection -- which happened when it *opened* -- was
only ever within the matching window for flows that also closed almost
immediately. Found on real hardware (2026-12-23), diagnosing a report
that came back almost entirely bare IP addresses (~99% of ~164k
`visit_events`): ordinary longer-lived connections (keep-alive HTTP/2,
WebSockets, streaming -- nothing exotic) never matched, confirmed by the
same remote IP (e.g. `1.1.1.1`) coming back domain-resolved when a flow
to it was short (~30ms) and bare-IP when long (~75s), despite both using
the exact same DNS answer. `Correlator.resolve` now computes
`flow.ts - flow.durationMS` to recover the flow's actual open time and
matches against that instead.

That alone wasn't enough, though: plenty of short flows (tens of
milliseconds) to common infrastructure IPs still came back unresolved
even after that fix. The OS's own resolver caches a DNS answer for its
TTL and serves many independent, short-lived connections straight from
that cache, without `KarstSentryDNSProxy` ever seeing a fresh query for
them -- so a short flow opened minutes after the one DNS lookup it
actually depends on just doesn't have a nearby-enough answer to match,
regardless of the open-vs-close-time fix. `matchWindow` (how much slack
to allow between a DNS answer and a flow's open time) is 300s (5
minutes) to match a common real-world DNS TTL, not a connect-latency
figure. `Correlator` separately retains DNS history for
`maxFlowDuration` (900s) *beyond* that matching window, so a still-open,
long-lived flow's eventual resolution doesn't lose the answer it needs
to pruning along the way. A flow open longer than that, or one whose
one-time DNS lookup is older than `matchWindow`, will still correctly
report `domain: null` rather than reach for what could be a stale
answer.

## Why the collector also runs its own reverse-DNS lookups

Widening `matchWindow` closed the DNS-TTL-caching gap above, but a
separate, structurally different chunk of `domain: null` events remained
even after that fix, with no nearby DNS answer for the flow's remote IP
at all -- not even an older one outside the window. The first
hypothesis (2026-12-23) was DNS-over-HTTPS: some traffic resolving
names through an encrypted resolver that bypasses the system resolver
entirely, so there'd be no query for `KarstSentryDNSProxy` to ever see.
Investigated properly once reverse-DNS enrichment made the gap easy to
inspect, and ruled out: iCloud Private Relay is confirmed disabled via
the existing MDM profile, and the monitored account's own Chrome
profile has no explicit Secure DNS override (Chrome's automatic
upgrade-to-DoH only triggers for a short list of known public
resolvers, and this network's actual nameservers -- the home router,
Tailscale's MagicDNS -- aren't on it).

What the data actually shows: the *same* remote IP, within seconds,
with both a confirmed domain on some flows and `null` on others --
e.g. one shared Apple edge IP serving `fmip.fe2.apple-dns.net`,
`p161-contacts.icloud.com`, and three more hostnames, where every
short (sub-second) flow resolved cleanly and every long (30s-280s)
flow next to them didn't; the same pattern on a Fastly IP serving six
different `cnn.com` API subdomains. If DoH were bypassing the proxy
for this traffic, correlation would never succeed on these IPs at
all -- instead it succeeds and fails right next to each other. The
real cause looks like ordinary HTTP keep-alive/connection reuse: once
a connection to a shared CDN/edge IP is established from one real,
observed DNS query, the OS or app can reuse it (or multiplex a
different hostname over it) for a later flow with no fresh query at
all, so that flow has no DNS answer to correlate against regardless of
window size -- a client-side limitation no amount of correlation
tuning can fix, but a different and more mundane one than encrypted
DNS.

Rather than guess at blocking some resolvers (which wouldn't address
the actual cause above, and would affect every app on the device, not
just reporting), the collector itself now does a best-effort
reverse-DNS (PTR) lookup on
`remote_ip` whenever an ingested event arrives with no correlated
domain: `internal/enrich.Runner`, started once from `main`, runs on its
own goroutine and wakes either on a periodic tick or a `Nudge()` from
`ingest.Handler` right after a batch containing an unresolved event is
stored. It looks up one distinct remote IP at a time (not once per
event -- the same infrastructure IP is typically behind many), and
records the result (or an explicit "looked up, found nothing," so a
negative result isn't retried forever) back onto every currently-
unresolved event sharing that IP.

This is deliberately a weaker, separately-tracked signal
(`VisitEvent.ReverseDNS`), never written into `Domain` itself: a PTR
record frequently names a CDN or hosting provider's own infrastructure
(e.g. an AWS `ec2-*.compute-1` hostname) rather than the site a person
actually visited, and many anycast CDN/cloud IPs have no PTR record at
all. Folding that into `Domain` would silently claim the same
confidence as an on-device-observed DNS answer. The dashboard reflects
the same distinction: a reverse-DNS-derived name is shown, but marked,
never presented identically to a confirmed domain.

## Why the transport doesn't depend on Karst

The agent does a plain HTTPS `POST` to a configured collector hostname.
There is no Karst library dependency anywhere in `client/`. This is
deliberate: the motivating problem was a VPN tunnel being actively blocked
by a network's firewall, so the fix does not route this agent's own
traffic through a VPN tunnel either. If Karst happens to be installed and
active on the same device, and its mesh DNS resolves that same hostname
to an internal address, that's incidental — nothing in the agent's code
branches on whether Karst is present.

Confirmed on real hardware (2026-12-23, back when `Uploader` still ran
inside `KarstSentryFilter` itself): a Network Extension provider's own
networking cannot route through *any* active VPN tunnel at all,
including Tailscale's, regardless of what the collector hostname
resolves to. That's a stronger version of "doesn't depend on Karst" than
originally intended: it means this agent's traffic can't use *any* VPN
tunnel present on the device, deliberately or not. A second, stronger
finding followed from the first (karst-net/karst-sentry#41): a Network
Extension provider's own networking can't reach anything *off the local
network at all*, VPN tunnel or not — which is the real reason `Uploader`
now runs in `KarstSentryReporter`, a plain root LaunchDaemon with none of
a Network Extension provider's sandboxing, rather than inside
`KarstSentryFilter` (see that section above). The actual deployment on
shannon reaches the collector over the regular internet: the home
router forwards TCP 443, and only 443, to Caddy, which terminates TLS
with a publicly trusted certificate it obtains itself and proxies only
`/v1/devices/*` to the collector's ingest port
(`deploy/Caddyfile.snippet`). So the "HTTPS" above is what actually
happens end to end, as ADR-0081 in karst-net/karst describes it.
`KarstSentryReporter` carries no ATS exception (default ATS applies),
and `Uploader` refuses a `collector_url` that isn't `https`, so a
misconfigured device fails loudly instead of sending its bearer token
in cleartext.

Earlier deployments (through December 2026) didn't work this way: the router forwarded the
collector's one plain-HTTP port directly, `collector_url` was
`http://`, and `KarstSentryReporter`'s `Info.plist` carried an ATS
exception for it. Reports, the device bearer token and the admin
dashboard's basic-auth credentials all crossed the internet in
cleartext, on the same forwarded port.

## Why the collector doesn't share Karst's auth or network

Where this is deployed alongside Karst's own control-plane services (same
host, different Nomad job), the collector:

- runs on its own Docker network, never joining the network
  control/Keycloak/console use;
- checks its own HTTP basic-auth credential for the admin dashboard,
  rather than depending on the same Keycloak instance Karst's console
  uses.

Within the collector itself, the agents' ingest routes and the admin
dashboard are served on two separate listeners (`KARST_SENTRY_LISTEN_ADDR`,
default `:8085`, and `KARST_SENTRY_ADMIN_LISTEN_ADDR`, default
`127.0.0.1:8086`; the collector refuses to start if they share a port).
The ingest listener serves only `/healthz` and `/v1/devices/`, so even a
port forwarded straight to it can't expose the dashboard or its
basic-auth prompt. The admin listener is meant for the LAN or the
tailnet only: nothing forwards it, and Caddy's public site block
doesn't proxy to it.

Both choices keep this prototype's blast radius — a new, less-reviewed
service — from reaching anything the Karst control plane depends on.

## Data model

- `devices`: one row per enrolled device — id, display name, hashed
  bearer token, creation time. The raw token is shown once at enrollment
  and never stored.
- `visit_events`: one row per correlated visit — device id, timestamp,
  domain (nullable), remote IP, port, protocol, bytes in/out, duration,
  reverse-DNS result (nullable; see "Why the collector also runs its own
  reverse-DNS lookups" above). Indexed on `(device_id, ts)` since every
  query is "this device, this time range," and on `remote_ip` for rows
  still needing a reverse-DNS lookup, and on `ts` alone for the
  retention purge.

Visit events are kept for `KARST_SENTRY_RETENTION_DAYS` (default 180;
`0` keeps them forever). Once at startup and then hourly, the collector
deletes every event older than that, by the event's own `ts`, in batches
so ingest isn't held up. Device enrollments are never purged.

## Multi-device shape

Every ingest and dashboard route is scoped by `device_id`, and each
device has its own bearer token, even though the first real deployment is
a single laptop. That's intentional given this is meant as a prototype for
a possible general Karst feature, not a one-off hardcoded for one device.
