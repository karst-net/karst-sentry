// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the karst-sentry contributors.

import Foundation
import os.log
import SentryCore

/// Drives this process's periodic reporting work: correlate whatever
/// both extensions have queued on disk, then upload whatever's ready.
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
/// Not actor-isolated: `tick()`'s `Task` captures `runner`/`uploader`/
/// `logger` directly (not `self`), and both `CorrelationRunner` and
/// `Uploader` are `@unchecked Sendable` for exactly this -- no need for
/// the `@MainActor` trick `ReportingLoop` used, since there's no AppKit
/// main-thread requirement here to begin with.
final class ReportingTimer {
    private let logger = Logger(subsystem: "net.karst.sentry", category: "ReportingTimer")
    private var timerSource: DispatchSourceTimer?
    private let runner: CorrelationRunner
    private let uploader: Uploader

    init?() {
        SharedStorage.ensurePrivilegedDirectory()
        guard let config = AgentConfig.load() else {
            os_log(
                "no AgentConfig found in the privileged directory -- not enrolled yet, see client/README.md",
                log: OSLog(subsystem: "net.karst.sentry", category: "ReportingTimer"), type: .info
            )
            return nil
        }
        runner = CorrelationRunner(
            dnsQueue: SharedStorage.dnsQueue(),
            flowQueue: SharedStorage.flowQueue(),
            uploadQueue: SharedStorage.uploadQueue()
        )
        uploader = Uploader(
            config: UploaderConfig(collectorURL: config.collectorURL, deviceID: config.deviceID, token: config.token),
            queue: SharedStorage.uploadQueue(),
            reportedLog: SharedStorage.reportedLog()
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
        Task { [runner, uploader, logger] in
            let started = Date()
            do {
                let correlated = try runner.run()
                let correlatedAt = Date()
                let uploaded = try await uploader.flush()
                let finished = Date()

                // Logged every tick (unlike DurableQueue's own
                // threshold-based warnings), since a tick is already
                // rare (every 300s) rather than per-flow -- this is
                // what would show whether a slow tick is spent
                // correlating, uploading, or neither (e.g. waiting on
                // `DurableQueue`'s lock, which logs its own wait time
                // separately if that's where it went).
                logger.debug(
                    "correlated \(correlated) flows in \(correlatedAt.timeIntervalSince(started), format: .fixed(precision: 3))s, uploaded \(uploaded) events in \(finished.timeIntervalSince(correlatedAt), format: .fixed(precision: 3))s"
                )
            } catch {
                // Deliberately not surfaced anywhere a monitored user
                // would see it: per docs/THREAT-MODEL.md, only the
                // "Recent activity" display (successfully reported
                // events only) and the collector's own dashboard show
                // report contents. os_log is for an administrator
                // debugging this on the device directly (Console.app).
                //
                // `.public`: this is a networking-error description (a
                // failed connection to our own collector), never report
                // contents (no visited domain/IP), so os_log's default
                // privacy redaction has nothing here worth hiding --
                // and hides exactly the detail (e.g. which DNS/routing
                // failure) an administrator debugging a reporting outage
                // on the device directly needs to see.
                logger.error("reporting pass failed: \(error.localizedDescription, privacy: .public)")
            }
        }
    }
}
