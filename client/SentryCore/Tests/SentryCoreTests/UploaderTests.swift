// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the karst-sentry contributors.

import Foundation
import Testing
@testable import SentryCore

struct UploaderTests {
    func makeQueue() -> DurableQueue<VisitEvent> {
        let url = FileManager.default.temporaryDirectory
            .appendingPathComponent("karst-sentry-uploader-test-\(UUID().uuidString).jsonl")
        return DurableQueue<VisitEvent>(fileURL: url)
    }

    func sampleEvent() -> VisitEvent {
        VisitEvent(ts: 1_700_000_000, domain: "example.com", remoteIP: "93.184.216.34", port: 443, proto: "TCP", clientApp: nil, bytesIn: 1, bytesOut: 1, durationMS: 1)
    }

    func expectInsecureURLRefused(_ uploader: Uploader) async {
        do {
            _ = try await uploader.flush()
            Issue.record("expected flush() to refuse a non-https collector URL")
        } catch UploaderError.insecureCollectorURL {
            // expected
        } catch {
            Issue.record("expected UploaderError.insecureCollectorURL, got \(error)")
        }
    }

    // Port 9 (discard) on loopback: if the scheme check were missing,
    // flush() would attempt a real request and fail with a connection
    // error instead of insecureCollectorURL, and the event would still
    // have been offered to the network with the bearer token attached.
    @Test func refusesPlainHTTPCollectorAndKeepsTheBacklog() async throws {
        let queue = makeQueue()
        try queue.append(sampleEvent())
        let uploader = Uploader(
            config: UploaderConfig(collectorURL: URL(string: "http://127.0.0.1:9")!, deviceID: "dev", token: "secret"),
            queue: queue
        )

        await expectInsecureURLRefused(uploader)
        #expect(try queue.pending().count == 1)
    }

    @Test func refusesPlainHTTPCollectorEvenWithAnEmptyQueue() async {
        let uploader = Uploader(
            config: UploaderConfig(collectorURL: URL(string: "http://shannon.homelab:8085")!, deviceID: "dev", token: "secret"),
            queue: makeQueue()
        )

        await expectInsecureURLRefused(uploader)
    }

    @Test func acceptsHTTPSCollectorWithNothingToSend() async throws {
        let uploader = Uploader(
            config: UploaderConfig(collectorURL: URL(string: "https://sentry.example.com")!, deviceID: "dev", token: "secret"),
            queue: makeQueue()
        )

        #expect(try await uploader.flush() == FlushSummary(uploaded: 0, dropped: 0))
    }
}
