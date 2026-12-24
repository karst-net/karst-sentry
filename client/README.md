<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# karst-sentry client (macOS)

Structured as plain SwiftPM packages, not an Xcode project — following
`karst-net/karst`'s own precedent for exactly this situation
(`packaging/macos/KarstPacketTunnel`, `KarstPacketTunnelAppExtension`,
`KarstStatus`): karst itself has no `.xcodeproj` anywhere, including for
its Network Extension provider code, and builds/tests all of it with plain
`swift build`/`swift test`, verified on GitHub-hosted macOS runners
(`.github/workflows/macos-*-swift-build.yml`) rather than locally in
Xcode. This repo's `.github/workflows/` does the same for the four
packages below. No Mac was available while writing most of this; CI on a
real macOS runner (full Xcode, Network Extension SDK) is how it actually
gets compiler/linker feedback, not Xcode's UI.

## What's here

- `SentryCore/` — plain library package: models, the on-disk
  `DurableQueue`, DNS message parsing, the `Correlator`, the
  `CorrelationRunner` that drains the two extensions' queues, and
  `Uploader`. Has tests. Verified passing both in CI and, by hand, on a
  real (Command-Line-Tools-only) Mac — see "First: verify SentryCore on
  its own" below.
- `KarstSentryStatus/` — the menu bar host app. AppKit (`NSStatusItem`),
  not SwiftUI — matches `KarstStatus`'s proven shape. Owns
  `SystemExtensionActivator.swift` (submits the `OSSystemExtensionRequest`
  that activates the two extensions below — adapted from karst's own,
  which that project's comments describe as verified on real hardware)
  and `NetworkExtensionConfigurator.swift` (tells the OS to actually
  route DNS/flows to them once activated). Runs as the standard user,
  with no root access and nothing it can disable — it does not
  correlate or upload anything; see `KarstSentryFilter` below for why.
- `KarstSentryDNSProxy/` — `NEDNSProxyProvider` System Extension,
  executable target (`main.swift` calls
  `NEProvider.startSystemExtensionMode()` + `dispatchMain()`, same as
  karst's `KarstPacketTunnel/main.swift`).
- `KarstSentryFilter/` — `NEFilterDataProvider` System Extension, same
  shape as `KarstSentryDNSProxy`, plus `CorrelationTimer.swift`: a
  `DispatchSourceTimer`-driven periodic correlation pass, moved here
  from the host app's own (now deleted) `ReportingLoop` — found on real
  hardware (2026-12-21) that running it in a standard-user process let
  a standard user both delete the on-disk queues directly and stop
  reporting with one click (Quit), neither needing admin rights.
  Running it here, as root, against `SharedStorage.privilegedDirectory`
  (also root-owned, see docs/ARCHITECTURE.md) closes both.
- `KarstSentryReporter/` — a plain root LaunchDaemon (not a System
  Extension), `launchd`-invoked every 300s (its own
  `net.karst.sentry.reporter.plist`) to drain the upload queue
  `KarstSentryFilter`'s correlation pass fills. Its own separate
  process, not folded into `KarstSentryFilter` above, because of
  karst-net/karst-sentry#41: confirmed on real hardware that a Network
  Extension provider's own networking can't reach anything off the
  local network at all, which uploading necessarily needs to. See
  `SentryCore`'s `Uploader.swift` doc comment. Despite being a plain
  LaunchDaemon rather than a System Extension, it's staged and signed
  as a real, minimal `.app` bundle, the same shape as the two Network
  Extension targets below — found on real hardware (karst-net/
  karst-sentry#42) that `amfid`'s embedded-provisioning-profile lookup
  requires an actual `Contents/` directory to walk up to and back down
  into, and never finds a profile merely sitting on disk next to a
  bare executable, regardless of entitlements.

Each of the four non-`SentryCore` packages carries its own
`.entitlements` file alongside `Package.swift` — `swift build` doesn't
read it (that's `build-macos-app.sh`'s job, once a real bundle exists to
sign). All four, `KarstSentryReporter` included, also carry an
`Info.plist` the same way, each staged into its own bundle by that
script. They exist so the real values are written down, reviewed, and not
invented from scratch at packaging time. `net.karst.sentry.*` bundle
identifiers, `group.net.karst.sentry`
App Group, and `TEAMID` as a literal placeholder for your real 10-character
Apple Developer Team ID throughout — replace every `TEAMID` occurrence
before actually signing anything.

## CI

`.github/workflows/macos-*-swift-build.yml`, one per package, each
`runs-on: macos-15` (full Xcode preinstalled) and runs `swift build`
and/or `swift test` for that package — mirroring karst's own
`macos-packettunnel-swift-build.yml`/`macos-appextension-swift-build.yml`/
`macos-status-swift-build.yml` almost exactly. This is the actual
verification mechanism for the two Network Extension packages: neither
has been opened in Xcode or run on real hardware, so "does it compile and
link against the real NetworkExtension SDK" is a genuinely open question
each of these workflows answers, not a formality.

## First: verify SentryCore on its own

Already done, on `vm-mac` (Command Line Tools only, no full Xcode,
Swift 6.4): all 13 tests pass.

```sh
cd SentryCore
swift test
```

If that fails with `TestingMacros` / "plugin for module 'TestingMacros'
not found" — happened on a Command-Line-Tools-only install, not expected
on CI's full-Xcode runners — force the plugin path explicitly:

```sh
swift test -Xswiftc -plugin-path -Xswiftc \
  /Library/Developer/CommandLineTools/usr/lib/swift/host/plugins/testing
```

Uses Swift Testing (`import Testing`, `@Test`), not XCTest — XCTest isn't
resolvable without a full Xcode install, and Swift Testing ships with the
toolchain, so this (unlike the two extension packages) also runs on a
Command-Line-Tools-only Mac, not only in CI.

## Building the other four packages

Each depends on `SentryCore` via a local SwiftPM path dependency
(`Package.swift`'s `.package(path: "../SentryCore")`) — no Xcode package
graph to resolve, just:

```sh
cd KarstSentryStatus && swift build
cd KarstSentryDNSProxy && swift build
cd KarstSentryFilter && swift build
cd KarstSentryReporter && swift build
```

These need the real `NetworkExtension`/`AppKit`/`SystemExtensions` SDKs —
turns out Command Line Tools alone is enough for that (unlike XCTest):
confirmed by actually running `swift build` for all three on `vm-mac`
(Command Line Tools only, macOS 26 beta, SDK `MacOSX27.0.sdk`), not just
assumed. All three built clean (warnings only — a couple of Swift 6
Sendable notes CI's older SDK reports as outright errors instead, since
this Mac's SDK/toolchain is further ahead than any CI runner's). The two
extension binaries (`KarstSentryDNSProxy`, `KarstSentryFilter`) were also
run directly outside any extension host, briefly, by hand: neither
crashes on launch, both just idle in their own `dispatchMain()` — the
expected, uninformative result for a provider nothing has actually
activated, but at least not an immediate crash either.

As of this writing, all four packages (`SentryCore`, `KarstSentryStatus`,
`KarstSentryDNSProxy`, `KarstSentryFilter`) build cleanly in CI on a real
macos-15 runner too. Getting there corrected several real API mistakes no
amount of local review caught — wrong types (`NWHostEndpoint` doesn't
exist in this SDK; `NEAppProxyUDPFlow`/`NEFilterSocketFlow` use
`Network.NWEndpoint` instead), wrong argument labels
(`handleInboundDataComplete(for:)`, not `(from:)`), APIs that are
iOS-only and don't exist on macOS at all
(`NEFilterRemediationVerdict`, `NEFilterNewFlowVerdict.needRules`), a
macOS-15 availability floor two packages didn't originally declare, and
a couple of genuine Swift 6 strict-concurrency errors. See the git log
for exactly what each one was and how it was found — that history is
more informative than a summary here would be.

## What's still genuinely unverified

The three items that used to live in this section — whether the
providers' runtime behavior matches what compiles, whether
`SystemExtensionActivator`'s activation requests succeed against a real
signed/notarized build, and whether an actual bundling/signing/packaging
step even exists — are **all now confirmed**, not just compiled: a
signed, notarized build (`build-macos-app.sh`) has been activating both
System Extensions, correlating real DNS/flow records into `VisitEvent`s,
and uploading them to the collector on a real target device for hours
(karst-net/karst-sentry#41, #42). None of that needed an additional
entitlement beyond what `Status.entitlements` already carried forward
from karst#159.

What's still genuinely open:

- **Off the home network.** The deployed `collector_url` depends on the
  home router forwarding 443 to Caddy on `shannon` (`collector_url` must
  be `https`; `Uploader` refuses anything else). Nothing has confirmed
  DNS-proxying, filtering, correlation, or uploading still work — or
  fail how you'd want them to — on a network that doesn't route there
  at all, e.g. the school network that originally motivated this
  project, or a phone hotspot.
- **Under the actual monitored (standard-user) account.** This is the
  big one: every build/deploy/verification so far has gone through the
  admin account (`adriananderson`, UID 501) over SSH — confirmed by
  checking who's actually logged in (`who`) and that the monitored
  standard-user account's own GUI session isn't even active right now.
  The two System Extensions and `KarstSentryReporter` run as root
  regardless of which GUI session is active, so DNS/flow capture,
  correlation, and uploading don't depend on this. `KarstSentryStatus`,
  the menu bar host app, does: it's a per-user `LaunchAgent`, and
  nothing has actually logged into that account's own session yet to
  confirm the icon appears there and that toggling the Network
  Extensions off from that account
  demands admin authentication and fails without it. That's the actual
  test of this design's whole tamper-resistance property — see
  "Installing under the monitored (standard-user) account" below — and
  it hasn't been run against the real monitored account yet, only
  inferred from how `LaunchAgent`/System Extension admin-auth gating is
  documented to work in general.
- **A `.pkg` installer.** Every deploy so far has been a hand-run
  zip/scp/unzip/codesign pipeline, not something a parent could run
  themselves without a terminal.

Also worth knowing, found only once an actual MDM-managed device was the
deploy target rather than a personal Mac: **Jamf enrollment adds a real
prerequisite this design didn't originally account for.** A Jamf Service
Management allow-list policy on the real target device blocked
`KarstSentryReporter`'s `SMAppService.daemon().register()` outright until
a narrowly-scoped additional Jamf configuration profile was pushed to
allow-list its label specifically (see docs/ARCHITECTURE.md). Nothing in
this design assumes Jamf, but deploying to any other Jamf-managed Mac
should expect to need the same kind of allow-list change, not just
signing and installing the app.

## Enrollment and config

`KarstSentryFilter`'s `CorrelationTimer` and `KarstSentryReporter` both
read `config.json` (`AgentConfig.load`) — `device_id`, `token`,
`collector_url` — from `SharedStorage.privilegedDirectory`, **not** the
App Group container:
found on real hardware (2026-12-21) enrolling a real test device that
`containerURL(forSecurityApplicationGroupIdentifier:)` resolves per the
*calling process's* own UID, so the host app (console user) and the two
extensions (root) see two different directories for the same App Group
identifier — writing `config.json` as yourself, the way this file used
to say, can never reach a reader running as root. Create a device on the
collector's dashboard first (`POST /devices` there, or the form on its
index page) to get a `device_id`/`token` pair, then write `config.json`
as root (`sudo`), e.g. from Terminal once either extension has run at
least once (so `ensurePrivilegedDirectory()` has created the directory):

```sh
sudo tee "/Library/Application Support/net.karst.sentry/config.json" > /dev/null <<'EOF'
{
  "device_id": "...",
  "token": "...",
  "collector_url": "https://sentry.example.com"
}
EOF
sudo chmod 644 "/Library/Application Support/net.karst.sentry/config.json"
```

`KarstSentryReporter` re-reads this fresh on every 300s `launchd`
invocation (it isn't a resident process — see its own `main.swift`), so
a `collector_url`/`token` change there takes effect on its own within
five minutes, nothing to force. `KarstSentryFilter` still only reads
this once, at process startup, for its own one-time "am I enrolled at
all" check — after writing it, either wait for the OS to naturally
restart that extension, or force it (`sudo kill <pid>`, found by
`ps aux | grep KarstSentryFilter`) to pick it up immediately. **Found on
real hardware (2026-12-21): killing the filter extension can briefly
disrupt the Mac's own network connectivity**
(plausibly `NEFilterProviderConfiguration.disableDefaultDrop`
defaulting to `false`, meaning new flows are dropped while no filter
provider is active) — expect a brief SSH/network hiccup immediately
after, not a sign anything is actually broken.

A `.pkg` installer that writes this file as part of installation (so the
parent doing the install types it once, not via Terminal on the actual
monitored account) is the real deployment path — not built yet.

## Installing under the monitored (standard-user) account

Once a signed build exists and activation has been verified on real
hardware under your own admin account:

1. Have the admin account install the signed `.app` into `/Applications`
   and approve the Network Extensions in System Settings (requires admin
   auth — this is the one-time step that can't be done from the
   monitored account, which is the point).
2. Install `KarstSentryStatus/net.karst.sentry.status.plist` as a
   LaunchAgent so the status icon is always running, not just whenever
   someone happens to have opened the app — found on real hardware
   (2026-12-22), without this, exiting the app any way at all (the
   menu's own now-removed "Quit" item, Activity Monitor, a crash, a
   kill) just left it gone until someone reopened it by hand, which
   defeats the point of a visible, not-hideable indicator:
   ```sh
   sudo cp KarstSentryStatus/net.karst.sentry.status.plist /Library/LaunchAgents/
   sudo chown root:wheel /Library/LaunchAgents/net.karst.sentry.status.plist
   sudo chmod 644 /Library/LaunchAgents/net.karst.sentry.status.plist
   ```
   Loads automatically for every user at their next login (system-wide
   LaunchAgents are per-user but not per-account to install). For a
   session that's already open, load it immediately instead of waiting
   for the next login:
   ```sh
   launchctl bootstrap gui/$(id -u) /Library/LaunchAgents/net.karst.sentry.status.plist
   ```
3. Log into the monitored standard-user account and confirm the menu bar
   icon appears and the extensions show as active under System Settings
   (visible, as intended — see `KarstSentryStatus/AppDelegate.swift`'s
   menu).
4. From that same standard-user session, try toggling the Network
   Extension off in System Settings — it should demand admin
   authentication and fail without it. That's the actual test of the
   tamper-resistance property this whole design depends on; do it before
   considering this done.
