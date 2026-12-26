// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the karst-sentry contributors.

import Foundation
import os.log
import SentryCore

/// `net.karst.sentry.reporter`: a plain root LaunchDaemon, launched by
/// `launchd` every `StartInterval` (its own
/// `net.karst.sentry.reporter.plist`, not a timer in here) rather than
/// staying resident with its own `DispatchSourceTimer` the way
/// `KarstSentryFilter`'s `CorrelationTimer` does -- there's no reason for
/// this one process to live any longer than one flush takes, and
/// `launchd` already won't start a new instance while one it started is
/// still running, so there's no risk of two overlapping flushes either.
///
/// Why this exists as its own process at all, separate from
/// `KarstSentryFilter` (which used to do this too, before karst-net/
/// karst-sentry#41): confirmed on real hardware, side by side on the
/// same device at the same moment, that a Network Extension provider's
/// own networking cannot reach anything off the local network --
/// Tailscale, a public port-forwarded address, didn't matter which --
/// while a plain process (this one) reaches the exact same destination
/// instantly. Not a sandbox this process is in, so none of that applies
/// here.
///
/// Root, not the console user, same as `KarstSentryFilter`: a root-
/// scoped (`system/`) LaunchDaemon can't be disabled by a standard user
/// account without administrator authentication, the same bar
/// docs/THREAT-MODEL.md already holds the two System Extensions to --
/// see `KarstSentryStatus`'s `AppDelegate` for where this gets
/// registered (`SMAppService.daemon`, not `.agent`, is what keeps it in
/// that `system/` scope rather than the user's own).
let logger = Logger(subsystem: "net.karst.sentry", category: "Reporter")

guard let config = AgentConfig.load() else {
    os_log(
        "no AgentConfig found in the privileged directory -- not enrolled yet, see client/README.md",
        log: OSLog(subsystem: "net.karst.sentry", category: "Reporter"), type: .info
    )
    exit(0)
}

let uploader = Uploader(
    config: UploaderConfig(collectorURL: config.collectorURL, deviceID: config.deviceID, token: config.token),
    queue: SharedStorage.uploadQueue()
)

// `main.swift` runs synchronously and this process should exit as soon
// as one flush is done (see this file's own header comment on why
// there's no `dispatchMain()` here) -- a semaphore, not `await` at the
// top level, since plain executable targets' `main.swift` isn't itself
// `async`.
let done = DispatchSemaphore(value: 0)
Task {
    defer { done.signal() }
    do {
        let summary = try await uploader.flush()
        logger.debug("uploaded \(summary.uploaded) events")
        if summary.dropped > 0 {
            // A count only, never the events themselves; the collector
            // logs each refusal with its reason.
            logger.notice("dropped \(summary.dropped, privacy: .public) events the collector refused")
        }
    } catch {
        // `.public`: a networking-error description about our own
        // connection to the collector, never report contents -- see
        // `CorrelationTimer`'s identical reasoning for its own error log.
        logger.error("reporting pass failed: \(error.localizedDescription, privacy: .public)")
    }
}
done.wait()
