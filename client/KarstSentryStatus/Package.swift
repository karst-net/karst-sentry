// swift-tools-version:5.9
// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the karst-sentry contributors.
//
// KarstSentryStatus -- the macOS menu bar host app. AppKit (NSStatusItem),
// not SwiftUI's MenuBarExtra: matches karst-net/karst's own
// packaging/macos/KarstStatus, which is proven to build this way on a
// real macos GitHub Actions runner without Xcode, rather than introducing
// an unverified SwiftUI-executable-target combination of my own.

import PackageDescription

let package = Package(
    name: "KarstSentryStatus",
    platforms: [.macOS(.v13)],
    dependencies: [
        .package(path: "../SentryCore")
    ],
    targets: [
        .executableTarget(
            name: "KarstSentryStatus",
            dependencies: [.product(name: "SentryCore", package: "SentryCore")],
            path: "Sources/KarstSentryStatus"
        )
    ]
)
