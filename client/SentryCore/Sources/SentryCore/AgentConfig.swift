// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the karst-sentry contributors.

import Foundation

/// This device's enrollment: which collector to report to, and the
/// bearer token identifying it. Written once at install time (by the
/// `.pkg` installer, run with administrator authorization) as
/// `config.json` in the shared App Group container, and read from there
/// by the main app on every launch.
///
/// This file is readable by whichever account is logged in when the app
/// runs -- including a standard, monitored user account -- and that's
/// fine: possessing this device's own upload token lets someone submit
/// forged events for this device, nothing more. It does not grant access
/// to past reports (the dashboard's separate admin credential is never
/// stored on this device at all) and does not let a standard user disable
/// the System Extensions that collect this data (that requires
/// administrator authentication regardless of what's in this file). See
/// docs/THREAT-MODEL.md.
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

    public static func load(appGroup: String) -> AgentConfig? {
        guard let dir = SharedStorage.containerURL(appGroup: appGroup) else { return nil }
        let url = dir.appendingPathComponent("config.json")
        guard let data = try? Data(contentsOf: url) else { return nil }
        return try? JSONDecoder().decode(AgentConfig.self, from: data)
    }
}
