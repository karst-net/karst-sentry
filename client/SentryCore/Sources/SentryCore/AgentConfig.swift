// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the karst-sentry contributors.

import Foundation

/// This device's enrollment: which collector to report to, and the
/// bearer token identifying it. Written once at install time (by an
/// administrator, with `sudo`) as `config.json` in
/// `SharedStorage.privilegedDirectory`, and read from there by
/// `KarstSentryFilter`'s `ReportingTimer` -- the only thing that still
/// reads it, now that reporting runs there rather than in the host app.
///
/// Not the App Group container, even though it predates this file ever
/// moving to the privileged directory for the three queues (see
/// `SharedStorage`): found on real hardware (2026-12-21), trying to
/// enroll `vm-mac` after that move, that `containerURL(forSecurityApplicationGroupIdentifier:)`
/// resolves relative to the *calling process's* own UID, not a single
/// shared location -- the host app (console user) and the two
/// extensions (root) see two entirely different directories for the
/// same App Group identifier (confirmed: `/Users/adrian/Library/Group
/// Containers/group.net.karst.sentry/` vs. `/var/root/Library/Group
/// Containers/group.net.karst.sentry/`). Writing `config.json` as the
/// console user, as this file's docs used to say, could never reach a
/// reader running as root. Living in `privilegedDirectory` instead
/// sidesteps the whole per-UID question, since that path is absolute,
/// not App-Group-relative.
///
/// This file is still world-readable (`0644`, like everything else in
/// `privilegedDirectory`) -- including by a standard, monitored user
/// account -- and that's fine: possessing this device's own upload
/// token lets someone submit forged events for this device, nothing
/// more. It does not grant access to past reports (the dashboard's
/// separate admin credential is never stored on this device at all) and
/// does not let a standard user disable the System Extensions that
/// collect this data (that requires administrator authentication
/// regardless of what's in this file). See docs/THREAT-MODEL.md.
public struct AgentConfig: Codable, Sendable {
    public let deviceID: String
    public let token: String
    public let collectorURL: URL

    enum CodingKeys: String, CodingKey {
        case deviceID = "device_id"
        case token
        case collectorURL = "collector_url"
    }

    public init(deviceID: String, token: String, collectorURL: URL) {
        self.deviceID = deviceID
        self.token = token
        self.collectorURL = collectorURL
    }

    public static func load() -> AgentConfig? {
        let url = SharedStorage.privilegedDirectory.appendingPathComponent("config.json")
        guard let data = try? Data(contentsOf: url) else { return nil }
        return try? JSONDecoder().decode(AgentConfig.self, from: data)
    }
}
