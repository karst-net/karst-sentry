// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the karst-sentry contributors.

import Foundation
import os.log
import SentryCore

/// Drives the main app's periodic work: correlate whatever the two
/// extensions have queued on disk, then upload whatever's ready. Runs
/// for as long as this app process is alive -- see client/README.md on
/// making it a login item so that's "most of the time," not just when
/// someone happens to open the menu bar icon.
///
/// `@MainActor`: driven by a `Timer` on the main run loop anyway (an
/// `NSApplicationDelegate` method creates it), and this is what lets
/// `tick()`'s `Task { }` capture `self`/`runner`/`uploader` -- none of
/// them `Sendable` -- without a Swift 6 strict-concurrency error. The
/// `Task` inherits this actor's isolation rather than crossing an
/// isolation boundary, since nothing here needs a background thread; the
/// actual waiting happens at `uploader.flush()`'s own `await`, on
/// whatever `URLSession` does internally.
@MainActor
final class ReportingLoop {
    private let logger = Logger(subsystem: "net.karst.sentry", category: "ReportingLoop")
    private var timer: Timer?
    private let runner: CorrelationRunner?
    private let uploader: Uploader?

    init?(appGroup: String) {
        guard
            let config = AgentConfig.load(appGroup: appGroup),
            let dnsQueue = SharedStorage.dnsQueue(appGroup: appGroup),
            let flowQueue = SharedStorage.flowQueue(appGroup: appGroup),
            let uploadQueue = SharedStorage.uploadQueue(appGroup: appGroup)
        else {
            return nil
        }
        runner = CorrelationRunner(dnsQueue: dnsQueue, flowQueue: flowQueue, uploadQueue: uploadQueue)
        uploader = Uploader(
            config: UploaderConfig(collectorURL: config.collectorURL, deviceID: config.deviceID, token: config.token),
            queue: uploadQueue
        )
    }

    func start(interval: TimeInterval = 300) {
        tick()
        timer = Timer.scheduledTimer(withTimeInterval: interval, repeats: true) { [weak self] _ in
            self?.tick()
        }
    }

    private func tick() {
        guard let runner, let uploader else { return }
        Task {
            do {
                let correlated = try runner.run()
                let uploaded = try await uploader.flush()
                logger.debug("correlated \(correlated) flows, uploaded \(uploaded) events")
            } catch {
                // Deliberately not surfaced in this app's own UI: per
                // docs/THREAT-MODEL.md, the UI shows status only, never
                // report contents or failure details that might hint at
                // them. os_log is for an administrator debugging this on
                // the device directly (Console.app), not for display here.
                logger.error("reporting pass failed: \(error.localizedDescription)")
            }
        }
    }
}
