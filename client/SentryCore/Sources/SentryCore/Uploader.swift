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

public enum UploaderError: Error {
    case unexpectedResponse(statusCode: Int)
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
            return "collector responded with HTTP \(statusCode), expected 202"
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
    private let reportedLog: DurableQueue<VisitEvent>?
    private let reportedLogCap: Int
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

    public init(
        config: UploaderConfig,
        queue: DurableQueue<VisitEvent>,
        reportedLog: DurableQueue<VisitEvent>? = nil,
        reportedLogCap: Int = 200,
        session: URLSession = .shared,
        maxBatchSize: Int = 500
    ) {
        self.config = config
        self.queue = queue
        self.reportedLog = reportedLog
        self.reportedLogCap = reportedLogCap
        self.session = session
        self.maxBatchSize = maxBatchSize
    }

    /// Uploads whatever is currently pending, `maxBatchSize` events at a
    /// time, removing each batch from the queue only once the collector
    /// has acknowledged it -- so a failure partway through a large
    /// backlog still keeps whatever progress the earlier, already-
    /// acknowledged batches made; the next `flush()` picks up where this
    /// one left off rather than re-sending everything from the start.
    /// Returns the total number of events uploaded across every batch
    /// (0 if the queue was empty).
    @discardableResult
    public func flush() async throws -> Int {
        // Checked before looking at the queue, so a misconfigured
        // `collector_url` fails loudly on every pass, backlog or not,
        // rather than only once there's something to send.
        guard config.collectorURL.scheme?.lowercased() == "https" else {
            throw UploaderError.insecureCollectorURL(config.collectorURL.absoluteString)
        }
        var totalUploaded = 0
        while true {
            let pending = try queue.pending()
            guard !pending.isEmpty else { break }
            let events = Array(pending.prefix(maxBatchSize))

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
            guard let http = response as? HTTPURLResponse, http.statusCode == 202 else {
                let status = (response as? HTTPURLResponse)?.statusCode ?? -1
                throw UploaderError.unexpectedResponse(statusCode: status)
            }

            try queue.removeFirst(events.count)
            // Best-effort mirror of what was just confirmed uploaded, into a
            // capped, world-readable log purely for `KarstSentryStatus`'s
            // "Recent activity" menu -- never worth failing an otherwise
            // successful upload over.
            try? reportedLog?.appendCapped(events, maxCount: reportedLogCap)
            totalUploaded += events.count

            if events.count < maxBatchSize { break }
        }
        return totalUploaded
    }
}

/// Internally thread-safe (`DurableQueue`'s own `NSLock`, `URLSession`'s
/// own concurrency contract) even though nothing here proves it to the
/// compiler -- same posture as `KarstSentryDNSProxy`'s
/// `UncheckedSendableBox`, needed so `KarstSentryReporter`'s `main.swift`
/// can capture an `Uploader` into a `Task { }` under Swift 6 strict
/// concurrency.
extension Uploader: @unchecked Sendable {}
