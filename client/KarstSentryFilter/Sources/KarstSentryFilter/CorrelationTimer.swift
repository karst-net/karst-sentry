// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the karst-sentry contributors.

import Foundation
import os.log
import SentryCore

/// Drives this process's periodic correlation work: joins whatever both
/// extensions have queued on disk into `uploadQueue`, ready for
/// `net.karst.sentry.reporter` (a separate LaunchDaemon) to upload.
///
/// Was `ReportingTimer`, and did the uploading too, until karst-net/
/// karst-sentry#41: confirmed on real hardware that a Network Extension
/// provider's own networking cannot reach anything off the local
/// network at all (not just VPN tunnels, as first suspected -- a public,
/// port-forwarded address timed out identically from a genuinely
/// different network), which is architectural, not fixable by changing
/// what `collector_url` points at. Correlation itself is unaffected --
/// it's pure local disk I/O, no networking -- so it stays here; only
/// the upload step moved to a plain (non-NE) root LaunchDaemon, which
/// isn't subject to that restriction. See docs/ARCHITECTURE.md.
///
/// Moved here from `KarstSentryStatus`'s own `ReportingLoop` (now
/// deleted): found on real hardware (2026-12-21) that running this from
/// the host app meant its queues, and the ability to pause reporting
/// entirely, both lived inside the standard user's own reach --
/// deleting the App Group container's `.jsonl` files took no admin
/// rights at all, and quitting the app stopped uploading with one
/// click. Running it from this extension instead -- root, already
/// requiring administrator authentication to disable per
/// docs/THREAT-MODEL.md, against `SharedStorage`'s now root-owned
/// queues -- closes both gaps at once. `KarstSentryFilter` over
/// `KarstSentryDNSProxy` for no reason beyond "pick one": either root
/// process can reach the same shared, root-owned storage.
///
/// `DispatchSourceTimer`, not `Timer`: `main.swift` keeps this process
/// alive with `dispatchMain()`, not `RunLoop.main.run()` -- a plain
/// Foundation `Timer` needs an active `CFRunLoop` pumped to fire and
/// isn't guaranteed one here, where a GCD-native timer is.
///
/// Not actor-isolated: `tick()`'s `Task` captures `runner`/`logger`
/// directly (not `self`), and `CorrelationRunner` is `@unchecked
/// Sendable` for exactly this -- no need for the `@MainActor` trick
/// `ReportingLoop` used, since there's no AppKit main-thread requirement
/// here to begin with.
final class CorrelationTimer {
    private let logger = Logger(subsystem: "net.karst.sentry", category: "CorrelationTimer")
    private var timerSource: DispatchSourceTimer?
    private let runner: CorrelationRunner

    init?() {
        SharedStorage.ensurePrivilegedDirectory()
        guard AgentConfig.load() != nil else {
            os_log(
                "no AgentConfig found in the privileged directory -- not enrolled yet, see client/README.md",
                log: OSLog(subsystem: "net.karst.sentry", category: "CorrelationTimer"), type: .info
            )
            return nil
        }
        runner = CorrelationRunner(
            dnsQueue: SharedStorage.dnsQueue(),
            flowQueue: SharedStorage.flowQueue(),
            uploadQueue: SharedStorage.uploadQueue()
        )
    }

    func start(interval: TimeInterval = 300) {
        tick()
        let source = DispatchSource.makeTimerSource(queue: .main)
        source.schedule(deadline: .now() + interval, repeating: interval)
        source.setEventHandler { [weak self] in self?.tick() }
        source.activate()
        timerSource = source
    }

    private func tick() {
        Task { [runner, logger] in
            let started = Date()
            do {
                let correlated = try runner.run()
                let finished = Date()

                // Logged every tick (unlike DurableQueue's own
                // threshold-based warnings), since a tick is already
                // rare (every 300s) rather than per-flow -- this is
                // what would show whether a slow tick is spent
                // correlating or waiting (e.g. on `DurableQueue`'s lock,
                // which logs its own wait time separately if that's
                // where it went).
                logger.debug(
                    "correlated \(correlated) flows in \(finished.timeIntervalSince(started), format: .fixed(precision: 3))s"
                )
            } catch {
                // Deliberately not surfaced anywhere a monitored user
                // would see it: per docs/THREAT-MODEL.md, only the
                // "Recent activity" display (successfully reported
                // events only) and the collector's own dashboard show
                // report contents. os_log is for an administrator
                // debugging this on the device directly (Console.app).
                //
                // `.public`: this describes a local correlation failure
                // (disk I/O), never report contents (no visited
                // domain/IP), so os_log's default privacy redaction has
                // nothing here worth hiding.
                logger.error("correlation pass failed: \(error.localizedDescription, privacy: .public)")
            }
        }
    }
}
