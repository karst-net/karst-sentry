// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the karst-sentry contributors.

import SwiftUI

/// The visible part of karst-sentry: a menu bar item explaining that
/// reporting is active, with no report contents shown here, plus the
/// background loop that actually correlates and uploads what the two
/// extensions have observed (see ReportingLoop.swift). Quitting this app
/// stops *that* loop -- but not monitoring itself: the DNS proxy and
/// filter System Extensions keep running, managed by macOS independently
/// of whether this app is running, and a standard user account can't
/// disable those (see docs/THREAT-MODEL.md). Install this as a login item
/// (client/README.md) so the loop is actually running most of the time,
/// rather than relying on someone to have opened the menu recently.
@main
struct KarstSentryApp: App {
    private let reportingLoop = ReportingLoop(appGroup: appGroupIdentifier)

    init() {
        reportingLoop?.start()
    }

    var body: some Scene {
        MenuBarExtra("karst-sentry", systemImage: "eye.circle") {
            StatusView()
        }
        .menuBarExtraStyle(.window)
    }
}
