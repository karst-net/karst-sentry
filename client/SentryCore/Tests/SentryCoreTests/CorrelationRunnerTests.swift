// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the karst-sentry contributors.

import Foundation
import Testing
@testable import SentryCore

struct CorrelationRunnerTests {
    @Test func drainsBothQueuesIntoUploadQueue() throws {
        let dir = FileManager.default.temporaryDirectory
        let unique = UUID().uuidString
        let dnsQueue = DurableQueue<DNSRecord>(fileURL: dir.appendingPathComponent("dns-\(unique).jsonl"))
        let flowQueue = DurableQueue<FlowRecord>(fileURL: dir.appendingPathComponent("flow-\(unique).jsonl"))
        let uploadQueue = DurableQueue<VisitEvent>(fileURL: dir.appendingPathComponent("upload-\(unique).jsonl"))

        let now = Date()
        try dnsQueue.append(DNSRecord(ts: now, qname: "example.com", resolvedIPs: ["93.184.216.34"]))
        try flowQueue.append(FlowRecord(
            ts: now.addingTimeInterval(1), remoteIP: "93.184.216.34", port: 443, proto: "TCP", clientApp: nil,
            bytesIn: 100, bytesOut: 50, durationMS: 10
        ))

        let runner = CorrelationRunner(dnsQueue: dnsQueue, flowQueue: flowQueue, uploadQueue: uploadQueue)
        let correlated = try runner.run()

        #expect(correlated == 1)
        #expect(try dnsQueue.pending().count == 0, "dns queue should be drained after a pass")
        #expect(try flowQueue.pending().count == 0, "flow queue should be drained after a pass")

        let uploaded = try uploadQueue.pending()
        #expect(uploaded.count == 1)
        #expect(uploaded.first?.domain == "example.com")
    }

    /// Reproduces what real hardware showed on 2026-12-21/22: a 5-minute
    /// batch of DNS records (this timer only runs every 300s, per
    /// `ReportingTimer`), with the one that matters near the start and a
    /// stream of unrelated background noise (mDNS/STUN/ad-tech sync
    /// lookups, all real on-device) continuing for the rest of the
    /// window. `Correlator.observe` prunes relative to *each record it
    /// sees*, not relative to "now" -- so by the time the last of a wide
    /// batch is observed, anything more than the 30s window behind *it*
    /// is already gone, even though the flow being resolved happened
    /// well within 30s of its own matching DNS answer.
    @Test func correlatesAFlowNearTheStartOfAWideDNSBatch() throws {
        let dir = FileManager.default.temporaryDirectory
        let unique = UUID().uuidString
        let dnsQueue = DurableQueue<DNSRecord>(fileURL: dir.appendingPathComponent("dns-\(unique).jsonl"))
        let flowQueue = DurableQueue<FlowRecord>(fileURL: dir.appendingPathComponent("flow-\(unique).jsonl"))
        let uploadQueue = DurableQueue<VisitEvent>(fileURL: dir.appendingPathComponent("upload-\(unique).jsonl"))

        let batchStart = Date()
        try dnsQueue.append(DNSRecord(ts: batchStart, qname: "pixel.rubiconproject.com", resolvedIPs: ["191.215.78.2"]))
        try flowQueue.append(FlowRecord(
            ts: batchStart.addingTimeInterval(2), remoteIP: "191.215.78.2", port: 443, proto: "TCP", clientApp: nil,
            bytesIn: 100, bytesOut: 50, durationMS: 10
        ))
        // Five minutes of ordinary background DNS noise, one query every
        // 5 seconds, the same shape as the mDNS/STUN/tailscale lookups
        // seen in dns-queue.jsonl on real hardware.
        var t = batchStart.addingTimeInterval(5)
        while t < batchStart.addingTimeInterval(300) {
            try dnsQueue.append(DNSRecord(ts: t, qname: "unrelated.example", resolvedIPs: ["10.0.0.1"]))
            t = t.addingTimeInterval(5)
        }

        let runner = CorrelationRunner(dnsQueue: dnsQueue, flowQueue: flowQueue, uploadQueue: uploadQueue)
        _ = try runner.run()

        let uploaded = try uploadQueue.pending()
        #expect(uploaded.count == 1)
        #expect(
            uploaded.first?.domain == "pixel.rubiconproject.com",
            "flow was within its own matching DNS answer's 30s window, so it should resolve regardless of how much later, unrelated DNS traffic the same 5-minute batch also contains"
        )
    }

    @Test func runningTwiceWithNoNewDataIsANoOp() throws {
        let dir = FileManager.default.temporaryDirectory
        let unique = UUID().uuidString
        let runner = CorrelationRunner(
            dnsQueue: DurableQueue(fileURL: dir.appendingPathComponent("dns-\(unique).jsonl")),
            flowQueue: DurableQueue(fileURL: dir.appendingPathComponent("flow-\(unique).jsonl")),
            uploadQueue: DurableQueue(fileURL: dir.appendingPathComponent("upload-\(unique).jsonl"))
        )
        #expect(try runner.run() == 0)
        #expect(try runner.run() == 0)
    }
}
