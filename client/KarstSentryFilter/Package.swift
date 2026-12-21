// swift-tools-version:6.0
// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the karst-sentry contributors.
//
// KarstSentryFilter -- the macOS NEFilterDataProvider System Extension.
// See docs/ARCHITECTURE.md for what it's for, and
// client/KarstSentryDNSProxy/Package.swift's header for why this is a
// plain SwiftPM package rather than an Xcode project.

import PackageDescription

let package = Package(
    name: "KarstSentryFilter",
    platforms: [.macOS(.v13)],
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
