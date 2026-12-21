// swift-tools-version:5.10
// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the karst-sentry contributors.
//
// KarstSentryFilter -- the macOS NEFilterDataProvider System Extension.
// See docs/ARCHITECTURE.md for what it's for, and
// client/KarstSentryDNSProxy/Package.swift's header for why this is a
// plain SwiftPM package rather than an Xcode project, and for why this
// needs tools-version 5.10 (for `.v15`) and `.macOS(.v15)` specifically:
// CI found NEFilterSocketFlow.remoteFlowEndpoint is macOS-15-only too.

import PackageDescription

let package = Package(
    name: "KarstSentryFilter",
    platforms: [.macOS(.v15)],
    dependencies: [
        .package(path: "../SentryCore")
    ],
    targets: [
        .executableTarget(
            name: "KarstSentryFilter",
            dependencies: [.product(name: "SentryCore", package: "SentryCore")],
            path: "Sources/KarstSentryFilter"
        )
    ]
)
