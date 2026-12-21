// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the karst-sentry contributors.

import Foundation
import NetworkExtension
import os.log

/// Turns an *activated* System Extension into one macOS is actually
/// routing real traffic through. `SystemExtensionActivator` only asks
/// macOS to trust and load the extension bundle -- confirmed on real
/// hardware (2026-12-21): both extensions reach `[activated enabled]` in
/// `systemextensionsctl list` from that alone, with no process of either
/// ever running, because nothing yet tells the OS to send DNS queries or
/// network flows to them. That is a separate configuration object per
/// provider type, enabled here.
///
/// Modeled on karst-net/karst's own NetworkExtensionEnrollment.swift's
/// idempotent load-then-mutate-then-save shape -- that file targets
/// `NETunnelProviderManager`, a different manager class and protocol type
/// than either used here, but "never touch a configuration this app did
/// not itself just create" carries over unchanged, for the same reason:
/// there is no documented way to tell a user's deliberate disable apart
/// from one this app never touched.
enum NetworkExtensionConfigurator {
    private static let log = OSLog(subsystem: "net.karst.sentry.status", category: "neconfig")

    /// Idempotent: safe on every launch, including ones after the first.
    /// Only a *newly created* manager has `isEnabled` set here -- an
    /// already-configured one for this `providerBundleIdentifier` is left
    /// exactly as it is, enabled or not.
    static func ensureDNSProxyEnabled(providerBundleIdentifier: String) {
        let manager = NEDNSProxyManager.shared()
        manager.loadFromPreferences { error in
            if let error {
                os_log(
                    "NEDNSProxyManager loadFromPreferences failed: %{public}@",
                    log: Self.log, type: .error, error.localizedDescription
                )
                return
            }
            // `manager.providerProtocol` is already typed
            // `NEDNSProxyProviderProtocol?`, not `NEVPNProtocol?` -- found
            // via a real "conditional downcast ... does nothing" compiler
            // warning on the `as?` this started with, not assumed.
            if let existing = manager.providerProtocol,
               existing.providerBundleIdentifier == providerBundleIdentifier {
                os_log(
                    "NEDNSProxyManager already configured for %{public}@ (enabled=%{public}@)",
                    log: Self.log, type: .info, providerBundleIdentifier, manager.isEnabled.description
                )
                return
            }
            let proto = NEDNSProxyProviderProtocol()
            proto.providerBundleIdentifier = providerBundleIdentifier
            manager.providerProtocol = proto
            manager.localizedDescription = "karst-sentry"
            manager.isEnabled = true
            manager.saveToPreferences { error in
                if let error {
                    os_log(
                        "NEDNSProxyManager saveToPreferences failed: %{public}@",
                        log: Self.log, type: .error, error.localizedDescription
                    )
                    return
                }
                os_log(
                    "NEDNSProxyManager configured and enabled for %{public}@",
                    log: Self.log, type: .info, providerBundleIdentifier
                )
            }
        }
    }

    /// Same idempotent shape as `ensureDNSProxyEnabled`, for the content
    /// filter. `NEFilterProviderConfiguration` carries no
    /// `providerBundleIdentifier` field the way `NEDNSProxyProviderProtocol`/
    /// `NETunnelProviderProtocol` do: macOS allows only one active
    /// content-filter extension at a time, matched automatically rather
    /// than addressed by bundle id. `filterSockets = true` (not
    /// `filterPackets`) is what routes flows to a socket-level
    /// `NEFilterDataProvider` like `FilterDataProvider` -- the provider
    /// type karst-sentry actually has, as opposed to a packet-level
    /// `NEFilterPacketProvider`, which this project does not.
    ///
    /// Written against Apple's published `NEFilterManager`/
    /// `NEFilterProviderConfiguration` API, not yet run on real
    /// hardware -- flagged the same way karst's own
    /// NetworkExtensionEnrollment.swift flags its own untested calls,
    /// pending the actual test this whole file exists for.
    static func ensureFilterEnabled() {
        let manager = NEFilterManager.shared()
        manager.loadFromPreferences { error in
            if let error {
                os_log(
                    "NEFilterManager loadFromPreferences failed: %{public}@",
                    log: Self.log, type: .error, error.localizedDescription
                )
                return
            }
            if manager.providerConfiguration != nil {
                os_log(
                    "NEFilterManager already configured (enabled=%{public}@)",
                    log: Self.log, type: .info, manager.isEnabled.description
                )
                return
            }
            let config = NEFilterProviderConfiguration()
            config.filterSockets = true
            config.filterPackets = false
            manager.providerConfiguration = config
            manager.localizedDescription = "karst-sentry"
            manager.isEnabled = true
            manager.saveToPreferences { error in
                if let error {
                    os_log(
                        "NEFilterManager saveToPreferences failed: %{public}@",
                        log: Self.log, type: .error, error.localizedDescription
                    )
                    return
                }
                os_log("NEFilterManager configured and enabled", log: Self.log, type: .info)
            }
        }
    }
}
