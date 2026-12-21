<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# karst-sentry

**Network-activity visibility for managed endpoints.**

> **Status: prototype.** This is an early, unreviewed prototype exploring
> whether network-activity reporting belongs as a feature alongside
> [Karst](https://github.com/karst-net/karst), the post-quantum mesh VPN.
> It is not a Karst dependency and does not require Karst to be installed
> or running. Nothing here has had security review.

A small agent runs on a managed device (first target: macOS) and reports
what that device connected to — domain, remote address, protocol, bytes
transferred, duration — to a collector service that an administrator (in
the prototype's first deployment: a parent) controls. It exists because
full-tunnel VPN approaches to this problem run into networks that actively
block VPN traffic (e.g. school wifi filtering): instead of fighting that,
the agent observes activity locally on the device and reports it over a
plain HTTPS connection, independent of whether any VPN tunnel on that
device is usable at all.

## Why this is public

This repo is public, under the same org as Karst, even though its first
real deployment is a parent monitoring a minor's laptop. See
[`docs/THREAT-MODEL.md`](docs/THREAT-MODEL.md) for an explicit statement of
what this captures, who can see it, and why that's being published in the
open rather than kept private — written deliberately, not as an
afterthought, because transparency about what a monitoring tool does is
part of what makes it defensible.

## Layout

- `collector/` — the receiving service (Go). Accepts batched activity
  reports over HTTPS from enrolled devices, stores them, and serves an
  administrator-only dashboard. See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).
- `client/` — the on-device agent (Swift, macOS), as four plain SwiftPM
  packages (no Xcode project): two Network Extensions (a DNS proxy, a
  flow-level content filter), a visible menu bar host app, and a shared
  `SentryCore` library. See `client/README.md`.
- `deploy/` — Nomad job spec and Caddy config for running the collector.
- `docs/` — architecture and threat model.

## Status of this prototype

- `collector/`: builds and has tests (`cd collector && go test ./...`).
- `client/SentryCore`: builds and has tests, verified both on a real Mac
  and in CI.
- `client/KarstSentryStatus`, `client/KarstSentryDNSProxy`,
  `client/KarstSentryFilter`: compile as plain SwiftPM packages, verified
  by `.github/workflows/macos-*-swift-build.yml` on GitHub's macOS
  runners — not yet run on real hardware, not yet signed/notarized/
  packaged into an installable `.app`. See `client/README.md`'s "What's
  still genuinely unverified".
