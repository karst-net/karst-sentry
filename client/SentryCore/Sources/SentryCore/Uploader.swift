// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the karst-sentry contributors.

import Foundation

public struct UploaderConfig: Sendable {
    /// The collector's base URL, e.g. `https://sentry.example.com`. Plain
    /// HTTPS -- no Karst dependency. If Karst happens to be installed and
    /// its mesh DNS resolves this same hostname internally, that's
    /// incidental to this code, not something it branches on.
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

    public init(
        config: UploaderConfig,
        queue: DurableQueue<VisitEvent>,
        reportedLog: DurableQueue<VisitEvent>? = nil,
        reportedLogCap: Int = 200,
        session: URLSession = .shared
    ) {
        self.config = config
        self.queue = queue
        self.reportedLog = reportedLog
        self.reportedLogCap = reportedLogCap
        self.session = session
    }

    /// Uploads whatever is currently pending, in one batch, and removes
    /// it from the queue only once the collector has acknowledged it.
    /// Returns the number of events uploaded (0 if the queue was empty).
    @discardableResult
    public func flush() async throws -> Int {
        let events = try queue.pending()
        guard !events.isEmpty else { return 0 }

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
        return events.count
    }
}

/// Internally thread-safe (`DurableQueue`'s own `NSLock`, `URLSession`'s
/// own concurrency contract) even though nothing here proves it to the
/// compiler -- same posture as `KarstSentryDNSProxy`'s
/// `UncheckedSendableBox`, needed so `KarstSentryFilter`'s
/// `ReportingTimer` can capture an `Uploader` into a `Task { }` under
/// Swift 6 strict concurrency.
extension Uploader: @unchecked Sendable {}
