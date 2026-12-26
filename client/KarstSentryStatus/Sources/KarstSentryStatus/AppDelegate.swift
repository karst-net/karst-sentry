// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the karst-sentry contributors.

import AppKit
import ServiceManagement
import os.log

/// The whole app: one `NSStatusItem` whose menu explains that reporting
/// is active. No window, no Dock icon -- `main.swift` sets `.accessory`
/// activation policy.
///
/// This app no longer does any of the actual capturing, correlating, or
/// uploading -- that moved to `KarstSentryFilter`'s own
/// `CorrelationTimer` (found on real hardware, 2026-12-21: running it
/// here meant a standard user could both delete the on-disk queues this
/// app's old `ReportingLoop` drained, straight out of its own App Group
/// container, and stop reporting entirely just by quitting this app --
/// neither needed admin rights). Quitting this app now changes nothing
/// about reporting: the two System Extensions capture and correlate,
/// and `net.karst.sentry.reporter` (a separate root LaunchDaemon,
/// registered below) uploads, independently of whether this process is
/// even running, and a standard user account can't disable any of them
/// -- see docs/THREAT-MODEL.md. All this app still does is ask macOS to
/// activate/configure the extensions and register that daemon; it
/// displays no report contents and reads nothing from
/// `SharedStorage.privilegedDirectory`, which is root-only -- the
/// collector's own dashboard is where report contents are reviewed.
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

        Self.registerReporterDaemon()
    }

    /// Registers `net.karst.sentry.reporter` (see that target's own
    /// main.swift) in the `system/` launchd domain -- `.daemon`, not
    /// `.agent`, is specifically what keeps it root-scoped rather than
    /// the console user's own, the same tamper-resistance bar the two
    /// System Extensions are already held to. Called unconditionally on
    /// every launch, not guarded on `status != .enabled`: found on real
    /// hardware (2026-12-23) that such a guard is exactly backwards --
    /// `status` reads `.enabled` the moment registration first succeeds
    /// and stays that way even once launchd's own copy of
    /// ProgramArguments (its contents read at registration time, not
    /// re-read from the plist on every spawn attempt) has gone stale
    /// after an update, so skipping register() whenever already
    /// `.enabled` is precisely what stopped it from ever picking up a
    /// replaced daemon's new path. register() is cheap and, per Apple's
    /// own documented usage, meant to be called every launch regardless
    /// of current status.
    private static func registerReporterDaemon() {
        let service = SMAppService.daemon(plistName: "net.karst.sentry.reporter.plist")
        do {
            try service.register()
            os_log("registered net.karst.sentry.reporter", log: log, type: .info)
        } catch {
            os_log("failed to register net.karst.sentry.reporter: %{public}@", log: log, type: .error, String(describing: error))
        }
    }

    private func buildMenu() -> NSMenu {
        let menu = NSMenu()
        menu.addItem(disabledItem("Karst Sentry"))
        menu.addItem(disabledItem("Network activity reporting is active"))
        menu.addItem(disabledItem("on this Mac."))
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

    private func disabledItem(_ title: String) -> NSMenuItem {
        let item = NSMenuItem(title: title, action: nil, keyEquivalent: "")
        item.isEnabled = false
        return item
    }
}
