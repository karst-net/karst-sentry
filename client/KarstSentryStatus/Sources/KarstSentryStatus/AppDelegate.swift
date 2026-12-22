// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the karst-sentry contributors.

import AppKit
import SentryCore
import os.log

/// The whole app: one `NSStatusItem` whose menu explains that reporting
/// is active and shows the most recent events actually reported (see
/// docs/THREAT-MODEL.md on why that's shown, not hidden). No window, no
/// Dock icon -- `main.swift` sets `.accessory` activation policy.
///
/// This app no longer does any of the actual capturing, correlating, or
/// uploading -- that moved to `KarstSentryFilter`'s own `ReportingTimer`
/// (found on real hardware, 2026-12-21: running it here meant a standard
/// user could both delete the on-disk queues this app's old
/// `ReportingLoop` drained, straight out of its own App Group container,
/// and stop reporting entirely just by quitting this app -- neither
/// needed admin rights). Quitting this app now changes nothing about
/// reporting: the two System Extensions capture, correlate, and upload
/// independently of whether this process is even running, and a
/// standard user account can't disable those -- see docs/THREAT-MODEL.md.
/// All this app still does is ask macOS to activate/configure them, and
/// read-only display what they've already reported.
final class AppDelegate: NSObject, NSApplicationDelegate, NSMenuDelegate {
    private static let log = OSLog(subsystem: "net.karst.sentry.status", category: "app")

    /// How many of the most recent reported events to show -- a small
    /// slice of `SharedStorage.reportedLog()`'s own (larger) cap, since
    /// this renders as plain `NSMenuItem`s, not a scrollable list.
    private static let recentActivityItemCount = 10

    /// `KarstSentryDNSProxy`/`KarstSentryFilter`'s own `Info.plist`
    /// `CFBundleIdentifier` values -- activation needs the real bundle,
    /// not just this app, present on disk; see client/README.md for the
    /// packaging step that stages one inside the other.
    private static let extensionIdentifiers = [
        "net.karst.sentry.dnsproxy",
        "net.karst.sentry.filter",
    ]

    private let statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.squareLength)
    private let recentActivityMenu = NSMenu()

    func applicationDidFinishLaunching(_ notification: Notification) {
        if let button = statusItem.button {
            button.image = NSImage(systemSymbolName: "eye.circle", accessibilityDescription: "karst-sentry")
        }
        recentActivityMenu.delegate = self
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
    }

    private func buildMenu() -> NSMenu {
        let menu = NSMenu()
        menu.addItem(disabledItem("Network activity reporting is active"))
        menu.addItem(disabledItem("on this Mac."))
        menu.addItem(.separator())
        menu.addItem(disabledItem("The System Extensions that capture,"))
        menu.addItem(disabledItem("correlate, and upload it run"))
        menu.addItem(disabledItem("independently of this app, and require"))
        menu.addItem(disabledItem("administrator authentication to disable"))
        menu.addItem(disabledItem("-- not available from a standard user"))
        menu.addItem(disabledItem("account. Quitting this app changes"))
        menu.addItem(disabledItem("nothing about that."))
        menu.addItem(.separator())
        let recentActivityItem = NSMenuItem(title: "Recent activity", action: nil, keyEquivalent: "")
        recentActivityItem.submenu = recentActivityMenu
        menu.addItem(recentActivityItem)
        menu.addItem(.separator())
        menu.addItem(disabledItem("Source: github.com/karst-net/karst-sentry"))
        // Deliberately no "Quit" item. Quitting this app would be
        // harmless -- see this file's own header comment -- but a
        // one-click "Quit" sitting right under text explaining that
        // monitoring is active reads as an invitation to try, on a Mac
        // whose whole point is a visible, not-hideable status icon. She
        // can still force-quit via Activity Monitor like any process in
        // her own session; nothing here stops that, and nothing needs
        // to, since it wouldn't touch the System Extensions either way.
        return menu
    }

    /// Populated lazily, right before the submenu is actually shown,
    /// rather than kept continuously up to date -- this app has nothing
    /// else that needs to poll `reportedLog()` on a timer, and a stale
    /// menu the user never opened costs nothing.
    func menuNeedsUpdate(_ menu: NSMenu) {
        guard menu === recentActivityMenu else { return }
        menu.removeAllItems()

        let events = (try? SharedStorage.reportedLog().pending()) ?? []
        guard !events.isEmpty else {
            menu.addItem(disabledItem("Nothing reported yet."))
            return
        }

        for event in events.suffix(Self.recentActivityItemCount).reversed() {
            menu.addItem(disabledItem(Self.describe(event)))
        }
    }

    private static let byteFormatter: ByteCountFormatter = {
        let formatter = ByteCountFormatter()
        formatter.countStyle = .binary
        return formatter
    }()

    private static let relativeDateFormatter: RelativeDateTimeFormatter = {
        let formatter = RelativeDateTimeFormatter()
        formatter.unitsStyle = .abbreviated
        return formatter
    }()

    /// E.g. "2m ago -- example.com (1.2 KB)" or, when correlation found
    /// no matching DNS answer, "2m ago -- 93.184.216.34:443 (412 bytes)".
    private static func describe(_ event: VisitEvent) -> String {
        let when = relativeDateFormatter.localizedString(
            for: Date(timeIntervalSince1970: TimeInterval(event.ts)), relativeTo: Date()
        )
        let destination = event.domain ?? "\(event.remoteIP):\(event.port)"
        let bytes = byteFormatter.string(fromByteCount: event.bytesIn + event.bytesOut)
        return "\(when) -- \(destination) (\(bytes))"
    }

    private func disabledItem(_ title: String) -> NSMenuItem {
        let item = NSMenuItem(title: title, action: nil, keyEquivalent: "")
        item.isEnabled = false
        return item
    }
}
