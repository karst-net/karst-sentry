// swift-tools-version:6.0
// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the karst-sentry contributors.
import PackageDescription

let package = Package(
    name: "SentryCore",
    platforms: [.macOS(.v13)],
    products: [
        .library(name: "SentryCore", targets: ["SentryCore"])
    ],
    targets: [
        .target(name: "SentryCore"),
        .testTarget(name: "SentryCoreTests", dependencies: ["SentryCore"]),
    ]
)
