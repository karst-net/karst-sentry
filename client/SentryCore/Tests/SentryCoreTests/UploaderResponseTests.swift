// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the karst-sentry contributors.

import Foundation
import Testing
@testable import SentryCore

/// Answers the Uploader's POSTs in-process. Each test registers a
/// handler under its own device ID (the Uploader puts it in the URL
/// path), since swift-testing runs tests in parallel and they all share
/// this one URLProtocol class.
final class StubCollector: URLProtocol {
    typealias Handler = @Sendable (_ batch: [VisitEvent]) -> Int

    private static let lock = NSLock()
    nonisolated(unsafe) private static var handlers: [String: Handler] = [:]
    nonisolated(unsafe) private static var received: [String: [[VisitEvent]]] = [:]

    static func register(deviceID: String, _ handler: @escaping Handler) {
        lock.lock()
        defer { lock.unlock() }
        handlers[deviceID] = handler
    }

    /// Every batch POSTed for deviceID so far, in order.
    static func batches(for deviceID: String) -> [[VisitEvent]] {
        lock.lock()
        defer { lock.unlock() }
        return received[deviceID] ?? []
    }

    private static func record(_ batch: [VisitEvent], for deviceID: String) -> Handler? {
        lock.lock()
        defer { lock.unlock() }
        received[deviceID, default: []].append(batch)
        return handlers[deviceID]
    }

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

    override func startLoading() {
        let url = request.url!
        // /v1/devices/{id}/events
        let deviceID = url.pathComponents.count >= 4 ? url.pathComponents[3] : ""
        let batch = Self.decode(Self.body(of: request))
        let handler = Self.record(batch, for: deviceID)
        let status = handler?(batch) ?? 500
        let response = HTTPURLResponse(url: url, statusCode: status, httpVersion: "HTTP/1.1", headerFields: nil)!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: Data())
        client?.urlProtocolDidFinishLoading(self)
    }

    override func stopLoading() {}

    private static func body(of request: URLRequest) -> Data {
        if let body = request.httpBody { return body }
        guard let stream = request.httpBodyStream else { return Data() }
        stream.open()
        defer { stream.close() }
        var data = Data()
        var buffer = [UInt8](repeating: 0, count: 4096)
        while stream.hasBytesAvailable {
            let n = stream.read(&buffer, maxLength: buffer.count)
            if n <= 0 { break }
            data.append(buffer, count: n)
        }
        return data
    }

    private static func decode(_ data: Data) -> [VisitEvent] {
        let decoder = JSONDecoder()
        return data.split(separator: UInt8(ascii: "\n")).compactMap {
            try? decoder.decode(VisitEvent.self, from: Data($0))
        }
    }
}

struct UploaderResponseTests {
    let deviceID = UUID().uuidString

    func makeQueue(_ timestamps: ClosedRange<Int64>) throws -> DurableQueue<VisitEvent> {
        let url = FileManager.default.temporaryDirectory
            .appendingPathComponent("karst-sentry-uploader-response-test-\(UUID().uuidString).jsonl")
        let queue = DurableQueue<VisitEvent>(fileURL: url)
        for ts in timestamps {
            try queue.append(VisitEvent(ts: ts, domain: "example.com", remoteIP: "93.184.216.34", port: 443, proto: "TCP", clientApp: nil, bytesIn: 1, bytesOut: 1, durationMS: 1))
        }
        return queue
    }

    func makeUploader(_ queue: DurableQueue<VisitEvent>, maxBatchSize: Int = 500, maxRefusals: Int = 50) -> Uploader {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.protocolClasses = [StubCollector.self]
        return Uploader(
            config: UploaderConfig(collectorURL: URL(string: "https://sentry.example.test")!, deviceID: deviceID, token: "secret"),
            queue: queue,
            session: URLSession(configuration: configuration),
            maxBatchSize: maxBatchSize,
            maxRefusalsPerFlush: maxRefusals
        )
    }

    @Test func acceptedBatchesDrainTheQueue() async throws {
        StubCollector.register(deviceID: deviceID) { _ in 202 }
        let queue = try makeQueue(1...5)

        let summary = try await makeUploader(queue, maxBatchSize: 2).flush()

        #expect(summary == FlushSummary(uploaded: 5, dropped: 0))
        #expect(try queue.pending().isEmpty)
        #expect(StubCollector.batches(for: deviceID).map(\.count) == [2, 2, 1])
    }

    @Test func oneBadEventIsDroppedAndTheRestStillUpload() async throws {
        StubCollector.register(deviceID: deviceID) { batch in
            batch.contains { $0.ts == 3 } ? 400 : 202
        }
        let queue = try makeQueue(1...8)

        let summary = try await makeUploader(queue).flush()

        #expect(summary == FlushSummary(uploaded: 7, dropped: 1))
        #expect(try queue.pending().isEmpty)
        let accepted = StubCollector.batches(for: deviceID).filter { !$0.contains { $0.ts == 3 } }.flatMap { $0 }.map(\.ts)
        #expect(accepted == [1, 2, 4, 5, 6, 7, 8])
    }

    @Test func aBadEventAtTheHeadIsDroppedOnceALaterOneIsAccepted() async throws {
        StubCollector.register(deviceID: deviceID) { batch in
            batch.contains { $0.ts == 1 } ? 400 : 202
        }
        let queue = try makeQueue(1...4)

        let summary = try await makeUploader(queue).flush()

        #expect(summary == FlushSummary(uploaded: 3, dropped: 1))
        #expect(try queue.pending().isEmpty)
    }

    @Test func tooLargeBatchesAreSplitWithoutDroppingAnything() async throws {
        StubCollector.register(deviceID: deviceID) { batch in batch.count > 2 ? 413 : 202 }
        let queue = try makeQueue(1...7)

        let summary = try await makeUploader(queue).flush()

        #expect(summary == FlushSummary(uploaded: 7, dropped: 0))
        #expect(try queue.pending().isEmpty)
    }

    @Test func aCollectorThatRefusesEverythingDropsNothing() async throws {
        StubCollector.register(deviceID: deviceID) { _ in 400 }
        let queue = try makeQueue(1...6)

        do {
            try await makeUploader(queue).flush()
            Issue.record("expected flush() to throw when every event is refused")
        } catch UploaderError.batchRejected(let status) {
            #expect(status == 400)
        }
        #expect(try queue.pending().map(\.ts) == [1, 2, 3, 4, 5, 6])
    }

    @Test func refusalsAreCappedPerPass() async throws {
        StubCollector.register(deviceID: deviceID) { _ in 400 }
        let queue = try makeQueue(1...500)

        do {
            try await makeUploader(queue, maxRefusals: 20).flush()
            Issue.record("expected flush() to throw when every event is refused")
        } catch UploaderError.batchRejected {
            // expected
        }
        #expect(StubCollector.batches(for: deviceID).count == 21)
        #expect(try queue.pending().count == 500)
    }

    @Test(arguments: [401, 403, 404])
    func deviceRefusalsKeepTheBacklogAndDoNotSplit(status: Int) async throws {
        StubCollector.register(deviceID: deviceID) { _ in status }
        let queue = try makeQueue(1...4)

        do {
            try await makeUploader(queue).flush()
            Issue.record("expected flush() to throw on HTTP \(status)")
        } catch UploaderError.deviceRejected(let got) {
            #expect(got == status)
        }
        #expect(StubCollector.batches(for: deviceID).count == 1)
        #expect(try queue.pending().count == 4)
    }

    @Test(arguments: [500, 503, 429, 408])
    func transientFailuresKeepTheBacklogForTheNextPass(status: Int) async throws {
        StubCollector.register(deviceID: deviceID) { _ in status }
        let queue = try makeQueue(1...4)

        do {
            try await makeUploader(queue).flush()
            Issue.record("expected flush() to throw on HTTP \(status)")
        } catch UploaderError.unexpectedResponse(let got) {
            #expect(got == status)
        }
        #expect(StubCollector.batches(for: deviceID).count == 1)
        #expect(try queue.pending().count == 4)
    }

    @Test func aTransientFailureMidSplitKeepsWhatWasNotAccepted() async throws {
        // The full batch of 4 is refused; its first half [1, 2] is
        // accepted; then the collector goes away before the second half.
        StubCollector.register(deviceID: deviceID) { batch in
            if batch.count == 4 { return 400 }
            return batch.first?.ts == 1 ? 202 : 503
        }
        let queue = try makeQueue(1...4)

        do {
            try await makeUploader(queue).flush()
            Issue.record("expected flush() to throw on the 503")
        } catch UploaderError.unexpectedResponse(let got) {
            #expect(got == 503)
        }
        #expect(try queue.pending().map(\.ts) == [3, 4])
    }
}
