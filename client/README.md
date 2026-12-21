<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# karst-sentry client (macOS)

This was written and organized as source files outside Xcode (no Mac was
available while writing it), so there is no `.xcodeproj` yet. The Swift
itself is real and, for `SentryCore`, has tests; the two Network
Extensions' use of `NEDNSProxyProvider`/`NEFilterDataProvider` has real
uncertainty in it that only Xcode on a Mac can resolve — see the comments
in `DNSProxyExtension/DNSProxyProvider.swift` and
`FilterExtension/FilterDataProvider.swift` for exactly what to check.

## What's here

- `SentryCore/` — a Swift package, fully buildable and tested with
  `swift test` on a Mac (no Xcode project needed for this part): models,
  the on-disk `DurableQueue`, DNS message parsing, the `Correlator`, the
  `CorrelationRunner` that drains the two extensions' queues, and
  `Uploader`. This is where the actually-verified logic lives.
- `App/` — the menu bar app's SwiftUI source (`KarstSentryApp.swift`,
  `StatusView.swift`, `ReportingLoop.swift`).
- `DNSProxyExtension/` — `NEDNSProxyProvider` subclass source.
- `FilterExtension/` — `NEFilterDataProvider` subclass source.

## First: verify SentryCore on its own

Actually run, on `vm-mac` (Command Line Tools only, no full Xcode,
Swift 6.4): all 13 tests pass.

```sh
cd SentryCore
swift test
```

If that fails with `TestingMacros` / "plugin for module 'TestingMacros'
not found" — happened on a Command-Line-Tools-only install, not
reproduced with full Xcode — force the plugin path explicitly:

```sh
swift test -Xswiftc -plugin-path -Xswiftc \
  /Library/Developer/CommandLineTools/usr/lib/swift/host/plugins/testing
```

Do this before wiring anything into Xcode — if this doesn't pass, nothing
built on top of it will work either, and it's much faster to iterate on
here than inside Xcode's extension-debugging cycle. Uses Swift Testing
(`import Testing`, `@Test`), not XCTest — XCTest itself isn't resolvable
without a full Xcode install, and Swift Testing is bundled with the
toolchain.

## Setting up the Xcode project

1. **New Xcode project** → macOS → App. Product name `KarstSentry`,
   interface SwiftUI, language Swift. Delete the template's generated
   `ContentView.swift`/`App.swift`; add this directory's `App/*.swift`
   instead.
2. **Add SentryCore as a local Swift package dependency**: File → Add
   Package Dependencies → Add Local… → select `client/SentryCore`. Add
   the `SentryCore` library product to the App target.
3. **Add the two extension targets**: File → New → Target → for each,
   "Network Extension" (macOS) → choose **DNS Proxy** for one, **Filter
   Data Provider** for the other. Name them `DNSProxyExtension` and
   `FilterExtension` to match these directories. Replace Xcode's
   generated provider source file in each with this directory's
   corresponding `*.swift` file. Add the `SentryCore` package product to
   both extension targets too.
4. **App Group**: for the App target and both extension targets, add the
   **App Groups** capability (Signing & Capabilities), same group id in
   all three — `group.net.karst.sentry` (matches
   `SentryCore/Sources/SentryCore/AppGroup.swift`; change it there too if
   you use a different id, since all three targets must agree).
5. **Network Extension entitlement**: both extension targets need the
   **Network Extensions** capability with the right provider type
   checked (DNS Proxy / Content Filter — Data Provider). This requires
   your paid Apple Developer account's App ID configuration to include
   the Network Extension entitlement; Xcode will prompt you to fix this
   under your team once you add the capability.
6. **Signing**: set your Developer Team for all three targets. For actual
   distribution/install outside Xcode's own debug-run, you'll want to
   archive, sign, and notarize — standard `notarytool` flow, no
   karst-sentry-specific steps beyond having the entitlements above
   correctly approved for your App ID.
7. **Bundle identifiers**: pick a consistent reverse-DNS prefix, e.g.
   `net.karst.sentry` (app), `net.karst.sentry.dnsproxy`,
   `net.karst.sentry.filter`.

## Build order once set up

Build the App target (it depends on the extensions being present, but not
necessarily built first) — Xcode resolves the SentryCore package
automatically. Run on your own admin account first, not the monitored
standard-user account: System Settings → General → Login Items &
Extensions → Network Extensions should show both extensions after the
app's first launch triggers `OSSystemExtensionRequest` activation
(implicit the first time a provider's `startProxy`/`startFilter` is
asked to run — if that doesn't happen automatically in your Xcode
version's template, you may need an explicit
`OSSystemExtensionRequest.activationRequest` call in the app's startup;
not included here since the exact trigger point differs by whether Xcode
scaffolds it into the Network Extension template already).

## Enrollment and config

The app reads `config.json` from the shared App Group container
(`AgentConfig.load`) — `device_id`, `token`, `collector_url`. Create a
device on the collector's dashboard first (`POST /devices` there, or the
form on its index page) to get a `device_id`/`token` pair, then write
`config.json` into the App Group container, e.g. from Terminal once the
app has run at least once (so the container exists):

```json
{
  "device_id": "...",
  "token": "...",
  "collector_url": "https://sentry.example.com"
}
```

A `.pkg` installer that writes this file as part of installation (so the
parent doing the install types it once, not via Terminal on the actual
monitored account) is the real deployment path — not built yet; `pkgbuild`
with a postinstall script that `defaults write`s or copies this JSON into
place is the standard shape.

## Installing under the monitored (standard-user) account

Once verified working under your own admin account:

1. Have the admin account install the signed `.app` into `/Applications`
   and approve the Network Extensions in System Settings (requires admin
   auth — this is the one-time step that can't be done from the
   monitored account, which is the point).
2. Log into the monitored standard-user account and confirm the menu bar
   icon appears and the extensions show as active under System Settings
   (visible, as intended — see `StatusView.swift`).
3. From that same standard-user session, try toggling the Network
   Extension off in System Settings — it should demand admin
   authentication and fail without it. That's the actual test of the
   tamper-resistance property this whole design depends on; do it before
   considering this done.
