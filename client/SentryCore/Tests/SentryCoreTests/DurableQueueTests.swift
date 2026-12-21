// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the karst-sentry contributors.

import XCTest
@testable import SentryCore

final class DurableQueueTests: XCTestCase {
    func makeQueue() -> DurableQueue<VisitEvent> {
        let dir = FileManager.default.temporaryDirectory
        let url = dir.appendingPathComponent("karst-sentry-test-\(UUID().uuidString).jsonl")
        return DurableQueue<VisitEvent>(fileURL: url)
    }

    func sampleEvent(remoteIP: String = "93.184.216.34") -> VisitEvent {
        VisitEvent(ts: 1_700_000_000, domain: "example.com", remoteIP: remoteIP, port: 443, proto: "TCP", bytesIn: 1, bytesOut: 1, durationMS: 1)
    }

    func testAppendAndPendingRoundTrip() throws {
        let queue = makeQueue()
        try queue.append(sampleEvent(remoteIP: "1.1.1.1"))
        try queue.append(sampleEvent(remoteIP: "2.2.2.2"))

        let pending = try queue.pending()
        XCTAssertEqual(pending.count, 2)
        XCTAssertEqual(pending[0].remoteIP, "1.1.1.1")
        XCTAssertEqual(pending[1].remoteIP, "2.2.2.2")
    }

    func testRemoveFirstLeavesRemainderIntact() throws {
        let queue = makeQueue()
        try queue.append(sampleEvent(remoteIP: "1.1.1.1"))
        try queue.append(sampleEvent(remoteIP: "2.2.2.2"))
        try queue.append(sampleEvent(remoteIP: "3.3.3.3"))

        try queue.removeFirst(2)

        let remaining = try queue.pending()
        XCTAssertEqual(remaining.count, 1)
        XCTAssertEqual(remaining[0].remoteIP, "3.3.3.3")
    }

    func testEmptyQueueHasNoPendingEvents() throws {
        let queue = makeQueue()
        XCTAssertEqual(try queue.pending().count, 0)
    }

    func testGenericOverDNSRecordAndFlowRecord() throws {
        let dir = FileManager.default.temporaryDirectory
        let dnsQueue = DurableQueue<DNSRecord>(fileURL: dir.appendingPathComponent("dns-\(UUID().uuidString).jsonl"))
        let flowQueue = DurableQueue<FlowRecord>(fileURL: dir.appendingPathComponent("flow-\(UUID().uuidString).jsonl"))

        try dnsQueue.append(DNSRecord(ts: Date(), qname: "example.com", resolvedIPs: ["93.184.216.34"]))
        try flowQueue.append(FlowRecord(ts: Date(), remoteIP: "93.184.216.34", port: 443, proto: "TCP", bytesIn: 1, bytesOut: 1, durationMS: 1))

        XCTAssertEqual(try dnsQueue.pending().first?.qname, "example.com")
        XCTAssertEqual(try flowQueue.pending().first?.remoteIP, "93.184.216.34")
    }
}
