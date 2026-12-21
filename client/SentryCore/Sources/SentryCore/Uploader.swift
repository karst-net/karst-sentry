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
public final class Uploader {
    private let config: UploaderConfig
    private let queue: DurableQueue<VisitEvent>
    private let session: URLSession
    private let encoder = JSONEncoder()

    public init(config: UploaderConfig, queue: DurableQueue<VisitEvent>, session: URLSession = .shared) {
        self.config = config
        self.queue = queue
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
        return events.count
    }
}
