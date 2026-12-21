// swift-tools-version:6.0
// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the karst-sentry contributors.
//
// KarstSentryDNSProxy -- the macOS NEDNSProxyProvider System Extension.
// See docs/ARCHITECTURE.md for what it's for.
//
// Written and restructured on a Linux machine with no Xcode or macOS to
// develop against directly, following karst-net/karst's own
// packaging/macos/KarstPacketTunnel precedent for exactly this situation
// (a System Extension written without Xcode, verified by a plain
// `swift build`/`swift test` on a real macos GitHub Actions runner instead
// of locally) -- see .github/workflows/macos-dnsproxy-swift-build.yml.
// Nothing here has run on real hardware yet; that gap, not "does it
// build," is what remains before trusting it. See
// Sources/KarstSentryDNSProxy/main.swift for the System-Extension entry
// point this needs (not Xcode's app-extension template's), and
// DNSProxy.entitlements / Info.plist for what's still a template pending
// a real Apple Developer Team ID.
//
// macOS 15, not karst's own .macOS(.v13): CI found that
// NEAppProxyUDPFlow's open(withLocalFlowEndpoint:)/readDatagrams/
// writeDatagrams -- the actual, current API shape, confirmed by that same
// CI run -- are marked unavailable before macOS 15. No older-OS fallback
// is worth writing for a brand-new prototype package.
//
// tools-version 6.0, not 5.9 like KarstSentryStatus: CI found
// PackageDescription's SupportedPlatform.MacOSVersion doesn't gain `.v15`
// until 6.0 -- tried 5.10 first ("'v15' is unavailable" against both 5.9
// and 5.10's manifest API) -- so unlike KarstSentryStatus, this package
// can't dodge Swift 6's stricter default concurrency checking just by
// staying below 6.0. relay()'s own `Task { try? await flow.writeDatagrams
// (...) }` captures `flow` (a class, not Sendable) exactly the way
// ReportingLoop's did before that needed `@MainActor` -- whether this
// needs the same fix or compiles as-is is what the next CI run on this
// commit actually answers, not assumed here.

import PackageDescription

let package = Package(
    name: "KarstSentryDNSProxy",
    platforms: [.macOS(.v15)],
    dependencies: [
        .package(path: "../SentryCore")
    ],
    targets: [
        .executableTarget(
            name: "KarstSentryDNSProxy",
            dependencies: [.product(name: "SentryCore", package: "SentryCore")],
            path: "Sources/KarstSentryDNSProxy"
        )
    ]
)
