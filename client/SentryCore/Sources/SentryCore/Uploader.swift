// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the karst-sentry contributors.

import Foundation

public struct UploaderConfig: Sendable {
    /// The collector's base URL, e.g. `https://sentry.example.com`. Plain
    /// HTTPS -- no Karst dependency. If Karst happens to be installed and
    /// its mesh DNS resolves this same hostname internally, that's
    /// incidental to this code, not something it branches on. Must be
    /// `https`: `flush()` refuses anything else rather than send the
    /// bearer token in cleartext (see `UploaderError.insecureCollectorURL`).
    public let collectorURL: URL
    public let deviceID: String
    public let token: String

    public init(collectorURL: URL, deviceID: String, token: String) {
        self.collectorURL = collectorURL
        self.deviceID = deviceID
        self.token = token
    }
}

/// What one `Uploader.flush()` pass did.
public struct FlushSummary: Sendable, Equatable {
    /// Events the collector accepted, now removed from the queue.
    public let uploaded: Int
    /// Events the collector refused on their own (HTTP 400, 413 and the
    /// like) while accepting others in the same pass, now removed from
    /// the queue so they can't block it. The collector logs each refusal.
    public let dropped: Int

    public init(uploaded: Int, dropped: Int) {
        self.uploaded = uploaded
        self.dropped = dropped
    }
}

public enum UploaderError: Error {
    /// A response worth retrying unchanged on the next pass: 5xx, 408,
    /// 429, or no HTTP response at all. The backlog is kept.
    case unexpectedResponse(statusCode: Int)
    /// HTTP 401, 403, 404 or 405: the collector refused this device or
    /// this URL, not the events. Nothing about the batch would change
    /// that, so the backlog is kept for after the device is re-enrolled
    /// or `collector_url` is fixed.
    case deviceRejected(statusCode: Int)
    /// The collector refused every event this pass offered it, one at a
    /// time, without accepting any. That looks like the collector and
    /// this agent disagreeing about the format rather than a few bad
    /// records, so nothing is dropped: the backlog is kept.
    case batchRejected(statusCode: Int)
    /// `collector_url` isn't `https`. Every request carries this device's
    /// bearer token and its activity reports, so a plain-HTTP URL is
    /// refused outright instead of relying on App Transport Security
    /// alone (an ATS exception in some bundle's Info.plist is exactly how
    /// cleartext uploads happened before; see KarstSentryReporter's
    /// Info.plist).
    case insecureCollectorURL(String)
}

/// So `KarstSentryReporter`'s `localizedDescription` log line says what
/// actually went wrong instead of a bare enum case number.
extension UploaderError: LocalizedError {
    public var errorDescription: String? {
        switch self {
        case .unexpectedResponse(let statusCode):
            return "collector responded with HTTP \(statusCode), expected 202; will retry next pass"
        case .deviceRejected(let statusCode):
            return "collector refused this device or URL (HTTP \(statusCode)); keeping the backlog, check the device token and collector_url"
        case .batchRejected(let statusCode):
            return "collector refused every event it was offered (HTTP \(statusCode)) and accepted none; keeping the backlog, check the collector's log for why"
        case .insecureCollectorURL(let url):
            return "collector_url must be https (got \(url)); refusing to send reports or the device token in cleartext"
        }
    }
}

/// Periodically drains a `DurableQueue<VisitEvent>` to the collector. Uncompressed
/// NDJSON body -- the collector also accepts a gzip-encoded body
/// (`Content-Encoding: gzip`) but at this prototype's data volumes the
/// complexity of gzip-framing on the client isn't worth it yet.
///
/// Driven by `KarstSentryReporter`, a plain root LaunchDaemon -- not a
/// Network Extension provider, unlike where this ran before (karst-net/
/// karst-sentry#41): confirmed on real hardware that a Network
/// Extension provider's own networking cannot reach anything off the
/// local network at all, which `flush` below necessarily needs to.
/// `queue` is now drained from a different process than the one that
/// appends to it (`KarstSentryFilter`'s `CorrelationTimer`) -- safe only
/// because `DurableQueue` itself takes a cross-process (`flock`) lock
/// now, not just its own in-process one; see that type's own doc
/// comment.
public final class Uploader {
    private let config: UploaderConfig
    private let queue: DurableQueue<VisitEvent>
    private let session: URLSession
    private let encoder = JSONEncoder()

    /// The most events one POST ever carries. Found on real hardware
    /// (2026-12-23) why this can't be unbounded: a backlog that grew
    /// into six figures (this session's own extended debugging, with
    /// every 300s pass appending and no successful upload for hours)
    /// turned one single all-or-nothing request so large it got a bare
    /// TCP "Connection reset by peer" partway through sending, with
    /// nothing reaching the collector's own request handling at all
    /// (confirmed: zero matching log lines on the collector side for
    /// that attempt, against *every* smaller batch's own "ingested
    /// events" line logged right where it should be). Capping batch
    /// size doesn't just dodge that one reset -- it's what turns a
    /// stuck-forever backlog (the same oversized request retried every
    /// interval, failing the exact same way each time) into one that
    /// makes steady forward progress instead, a few hundred events at a
    /// time, however large it's grown. 500 is a guess at "comfortably
    /// under whatever actually broke," not a measured limit -- nothing
    /// here pinned down whether the reset's real cause was the request
    /// body's size, the connection's duration, or something about the
    /// home router's own port-forward/NAT path this hardware happens to
    /// go through.
    private let maxBatchSize: Int

    /// The most refusals (HTTP 400, 413 and the like) one `flush()` will
    /// take before giving up until the next pass. Finding one bad event
    /// in a full batch by halving takes one refusal per halving, so 10
    /// for a batch of 500; this leaves room for a few bad events
    /// without letting a collector that refuses everything cost a
    /// thousand requests every pass.
    private let maxRefusalsPerFlush: Int

    public init(
        config: UploaderConfig,
        queue: DurableQueue<VisitEvent>,
        session: URLSession = .shared,
        maxBatchSize: Int = 500,
        maxRefusalsPerFlush: Int = 50
    ) {
        self.config = config
        self.queue = queue
        self.session = session
        self.maxBatchSize = maxBatchSize
        self.maxRefusalsPerFlush = maxRefusalsPerFlush
    }

    /// Uploads whatever is currently pending, `maxBatchSize` events at a
    /// time, removing each batch from the queue only once the collector
    /// has acknowledged it -- so a failure partway through a large
    /// backlog still keeps whatever progress the earlier, already-
    /// acknowledged batches made; the next `flush()` picks up where this
    /// one left off rather than re-sending everything from the start.
    ///
    /// Responses are handled by what they say about the batch:
    ///
    /// - 202: accepted, removed from the queue.
    /// - 400, 413 and other 4xx that are about the request body: the
    ///   batch is split in half and each half sent on its own, down to
    ///   single events, so one event the collector will never accept
    ///   can't hold up everything queued behind it. A single refused
    ///   event is dropped, but only once the collector has accepted
    ///   something else in the same pass: if it refuses everything, that
    ///   points at the collector and this agent disagreeing about the
    ///   format, and dropping the whole backlog for that would be worse
    ///   than waiting (`UploaderError.batchRejected`). Before this, any
    ///   4xx was retried unchanged every pass, forever, with everything
    ///   behind it stuck.
    /// - 401, 403, 404, 405: about the device or URL, not the events, so
    ///   nothing is split or dropped (`UploaderError.deviceRejected`).
    /// - Anything else (5xx, 408, 429, no response): retried unchanged on
    ///   the next pass (`UploaderError.unexpectedResponse`).
    @discardableResult
    public func flush() async throws -> FlushSummary {
        // Checked before looking at the queue, so a misconfigured
        // `collector_url` fails loudly on every pass, backlog or not,
        // rather than only once there's something to send.
        guard config.collectorURL.scheme?.lowercased() == "https" else {
            throw UploaderError.insecureCollectorURL(config.collectorURL.absoluteString)
        }
        var progress = Progress()
        while true {
            // Only this batch's worth, not the whole backlog every time
            // round (review of 2026-12-24).
            let events = try queue.pending(limit: maxBatchSize)
            guard !events.isEmpty else { break }

            try await deliver(events[...], &progress)

            // Every event in the batch was refused and none accepted:
            // nothing was removed, so stop rather than offer the same
            // batch again.
            if progress.heldRefusals > 0 {
                throw UploaderError.batchRejected(statusCode: progress.lastRefusalStatus)
            }
            if events.count < maxBatchSize { break }
        }
        return FlushSummary(uploaded: progress.uploaded, dropped: progress.dropped)
    }

    private struct Progress {
        var uploaded = 0
        var dropped = 0
        var refusals = 0
        var lastRefusalStatus = 0
        /// Whether the collector has accepted any batch this pass, the
        /// evidence that a refused event is that event's fault.
        var collectorAccepted = false
        /// Single events refused before the collector accepted anything,
        /// still at the head of the queue. Dropped (removed) as soon as
        /// the collector accepts something after them; kept if it never
        /// does.
        var heldRefusals = 0
    }

    enum Verdict {
        case accepted
        case refusedBatch
        case refusedDevice
        case retryLater
    }

    static func verdict(forStatus status: Int) -> Verdict {
        switch status {
        case 202: return .accepted
        case 401, 403, 404, 405: return .refusedDevice
        case 408, 429: return .retryLater
        case 400..<500: return .refusedBatch
        default: return .retryLater
        }
    }

    /// Sends `events`, which are always the next events at the head of
    /// the queue (everything before them is already removed or held in
    /// `progress.heldRefusals`), and splits them on a refusal.
    private func deliver(_ events: ArraySlice<VisitEvent>, _ progress: inout Progress) async throws {
        let status = try await post(events)
        switch Self.verdict(forStatus: status) {
        case .accepted:
            try queue.removeFirst(progress.heldRefusals + events.count)
            progress.dropped += progress.heldRefusals
            progress.heldRefusals = 0
            progress.uploaded += events.count
            progress.collectorAccepted = true
        case .refusedBatch:
            progress.refusals += 1
            progress.lastRefusalStatus = status
            if progress.refusals > maxRefusalsPerFlush {
                // Held refusals stay queued; anything already dropped
                // was dropped after an acceptance, so that stands.
                throw UploaderError.batchRejected(statusCode: status)
            }
            if events.count > 1 {
                let middle = events.startIndex + events.count / 2
                try await deliver(events[events.startIndex..<middle], &progress)
                try await deliver(events[middle..<events.endIndex], &progress)
            } else if progress.collectorAccepted {
                try queue.removeFirst(1)
                progress.dropped += 1
            } else {
                progress.heldRefusals += 1
            }
        case .refusedDevice:
            throw UploaderError.deviceRejected(statusCode: status)
        case .retryLater:
            throw UploaderError.unexpectedResponse(statusCode: status)
        }
    }

    /// POSTs one batch and returns the HTTP status, or -1 if the
    /// response wasn't HTTP at all.
    private func post(_ events: ArraySlice<VisitEvent>) async throws -> Int {
        var body = Data()
        for event in events {
            body.append(try encoder.encode(event))
            body.append(UInt8(ascii: "\n"))
        }

        let url = config.collectorURL.appendingPathComponent("v1/devices/\(config.deviceID)/events")
        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.setValue("Bearer \(config.token)", forHTTPHeaderField: "Authorization")
        request.httpBody = body

        let (_, response) = try await session.data(for: request)
        return (response as? HTTPURLResponse)?.statusCode ?? -1
    }
}

/// Internally thread-safe (`DurableQueue`'s own `NSLock`, `URLSession`'s
/// own concurrency contract) even though nothing here proves it to the
/// compiler -- same posture as `KarstSentryDNSProxy`'s
/// `UncheckedSendableBox`, needed so `KarstSentryReporter`'s `main.swift`
/// can capture an `Uploader` into a `Task { }` under Swift 6 strict
/// concurrency.
extension Uploader: @unchecked Sendable {}
