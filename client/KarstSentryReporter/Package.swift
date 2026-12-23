// swift-tools-version:5.9
// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the karst-sentry contributors.
//
// KarstSentryReporter -- a plain root LaunchDaemon (not a System
// Extension, not a Network Extension provider) that does exactly one
// thing: drain `SharedStorage.uploadQueue()` to the collector. See its
// own main.swift and SentryCore's `Uploader` doc comment for why this is
// its own process rather than living in `KarstSentryFilter` alongside
// correlation, the way it used to (karst-net/karst-sentry#41).

import PackageDescription

let package = Package(
    name: "KarstSentryReporter",
    platforms: [.macOS(.v13)],
    dependencies: [
        .package(path: "../SentryCore")
    ],
    targets: [
        .executableTarget(
            name: "KarstSentryReporter",
            dependencies: [.product(name: "SentryCore", package: "SentryCore")],
            path: "Sources/KarstSentryReporter"
        )
    ]
)
