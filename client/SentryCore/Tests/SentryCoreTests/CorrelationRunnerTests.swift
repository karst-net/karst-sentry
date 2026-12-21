// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the karst-sentry contributors.

import XCTest
@testable import SentryCore

final class CorrelationRunnerTests: XCTestCase {
    func testDrainsBothQueuesIntoUploadQueue() throws {
        let dir = FileManager.default.temporaryDirectory
        let unique = UUID().uuidString
        let dnsQueue = DurableQueue<DNSRecord>(fileURL: dir.appendingPathComponent("dns-\(unique).jsonl"))
        let flowQueue = DurableQueue<FlowRecord>(fileURL: dir.appendingPathComponent("flow-\(unique).jsonl"))
        let uploadQueue = DurableQueue<VisitEvent>(fileURL: dir.appendingPathComponent("upload-\(unique).jsonl"))

        let now = Date()
        try dnsQueue.append(DNSRecord(ts: now, qname: "example.com", resolvedIPs: ["93.184.216.34"]))
        try flowQueue.append(FlowRecord(
            ts: now.addingTimeInterval(1), remoteIP: "93.184.216.34", port: 443, proto: "TCP",
            bytesIn: 100, bytesOut: 50, durationMS: 10
        ))

        let runner = CorrelationRunner(dnsQueue: dnsQueue, flowQueue: flowQueue, uploadQueue: uploadQueue)
        let correlated = try runner.run()

        XCTAssertEqual(correlated, 1)
        XCTAssertEqual(try dnsQueue.pending().count, 0, "dns queue should be drained after a pass")
        XCTAssertEqual(try flowQueue.pending().count, 0, "flow queue should be drained after a pass")

        let uploaded = try uploadQueue.pending()
        XCTAssertEqual(uploaded.count, 1)
        XCTAssertEqual(uploaded.first?.domain, "example.com")
    }

    func testRunningTwiceWithNoNewDataIsANoOp() throws {
        let dir = FileManager.default.temporaryDirectory
        let unique = UUID().uuidString
        let runner = CorrelationRunner(
            dnsQueue: DurableQueue(fileURL: dir.appendingPathComponent("dns-\(unique).jsonl")),
            flowQueue: DurableQueue(fileURL: dir.appendingPathComponent("flow-\(unique).jsonl")),
            uploadQueue: DurableQueue(fileURL: dir.appendingPathComponent("upload-\(unique).jsonl"))
        )
        XCTAssertEqual(try runner.run(), 0)
        XCTAssertEqual(try runner.run(), 0)
    }
}
