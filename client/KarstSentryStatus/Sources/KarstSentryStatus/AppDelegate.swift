// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the karst-sentry contributors.

import AppKit
import SentryCore
import os.log

/// The whole app: one `NSStatusItem` whose menu explains that reporting
/// is active, never what has been reported (see docs/THREAT-MODEL.md),
/// plus the background `ReportingLoop` that actually does the
/// correlating/uploading. No window, no Dock icon -- `main.swift` sets
/// `.accessory` activation policy.
///
/// Quitting this app stops the reporting loop, but not monitoring
/// itself: the two System Extensions keep running, managed by macOS
/// independently of whether this app is running, and a standard user
/// account can't disable those -- see docs/ARCHITECTURE.md /
/// docs/THREAT-MODEL.md. This app should be a login item
/// (client/README.md) so the loop is actually running most of the time.
final class AppDelegate: NSObject, NSApplicationDelegate {
    private static let log = OSLog(subsystem: "net.karst.sentry.status", category: "app")

    /// `KarstSentryDNSProxy`/`KarstSentryFilter`'s own `Info.plist`
    /// `CFBundleIdentifier` values -- activation needs the real bundle,
    /// not just this app, present on disk; see client/README.md for the
    /// packaging step that stages one inside the other.
    private static let extensionIdentifiers = [
        "net.karst.sentry.dnsproxy",
        "net.karst.sentry.filter",
    ]

    private let statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.squareLength)
    private var reportingLoop: ReportingLoop?

    func applicationDidFinishLaunching(_ notification: Notification) {
        if let button = statusItem.button {
            button.image = NSImage(systemSymbolName: "eye.circle", accessibilityDescription: "karst-sentry")
        }
        statusItem.menu = buildMenu()

        // Runs at every launch, not only on first install: cheap once
        // already activated/approved, and the only way to pick up a
        // replaced extension bundle after an update (see
        // SystemExtensionActivator's own `.replace` note).
        for identifier in Self.extensionIdentifiers {
            SystemExtensionActivator.activate(extensionIdentifier: identifier) { result in
                switch result {
                case .success(let outcome):
                    os_log("activation request for %{public}@ finished: %{public}@", log: Self.log, type: .info, identifier, String(describing: outcome))
                    // Activation alone leaves the extension loaded and
                    // trusted but idle -- confirmed on real hardware
                    // (2026-12-21): `systemextensionsctl list` showed
                    // `[activated enabled]` with no provider process ever
                    // running, because nothing had told the OS to route
                    // DNS queries/flows to it yet. That is a separate
                    // configuration object per provider type.
                    switch identifier {
                    case "net.karst.sentry.dnsproxy":
                        NetworkExtensionConfigurator.ensureDNSProxyEnabled(providerBundleIdentifier: identifier)
                    case "net.karst.sentry.filter":
                        NetworkExtensionConfigurator.ensureFilterEnabled()
                    default:
                        break
                    }
                case .failure(let error):
                    os_log("activation request for %{public}@ failed: %{public}@", log: Self.log, type: .error, identifier, String(describing: error))
                }
            }
        }

        reportingLoop = ReportingLoop(appGroup: appGroupIdentifier)
        reportingLoop?.start()
        if reportingLoop == nil {
            os_log("no AgentConfig found in the App Group container -- not enrolled yet, see client/README.md", log: Self.log, type: .info)
        }
    }

    private func buildMenu() -> NSMenu {
        let menu = NSMenu()
        menu.addItem(disabledItem("Network activity reporting is active"))
        menu.addItem(disabledItem("on this Mac."))
        menu.addItem(.separator())
        menu.addItem(disabledItem("The System Extensions that capture it"))
        menu.addItem(disabledItem("require administrator authentication to"))
        menu.addItem(disabledItem("disable -- not available from a standard"))
        menu.addItem(disabledItem("user account."))
        menu.addItem(.separator())
        menu.addItem(disabledItem("Quit below only pauses uploading what's"))
        menu.addItem(disabledItem("captured -- capture itself continues"))
        menu.addItem(disabledItem("either way, and uploading resumes the"))
        menu.addItem(disabledItem("next time this app runs."))
        menu.addItem(.separator())
        menu.addItem(disabledItem("This app does not display what has"))
        menu.addItem(disabledItem("been reported."))
        menu.addItem(.separator())
        menu.addItem(disabledItem("Source: github.com/karst-net/karst-sentry"))
        menu.addItem(.separator())
        menu.addItem(withTitle: "Quit", action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q")
        return menu
    }

    private func disabledItem(_ title: String) -> NSMenuItem {
        let item = NSMenuItem(title: title, action: nil, keyEquivalent: "")
        item.isEnabled = false
        return item
    }
}
