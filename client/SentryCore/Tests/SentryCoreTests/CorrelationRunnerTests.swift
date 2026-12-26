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

    // Review of 2026-12-24: with the upload queue capped, a full upload
    // queue (collector unreachable) must not stop the two input queues
    // draining. Throwing out of `run()` would leave them undrained, so
    // every later run re-appended the batch's earlier events as
    // duplicates while the input queues filled up behind it.
    @Test func fullUploadQueueStillDrainsBothInputQueues() throws {
        let dir = FileManager.default.temporaryDirectory
        let unique = UUID().uuidString
        let dnsQueue = DurableQueue<DNSRecord>(fileURL: dir.appendingPathComponent("dns-\(unique).jsonl"))
        let flowQueue = DurableQueue<FlowRecord>(fileURL: dir.appendingPathComponent("flow-\(unique).jsonl"))
        // Room for one event (about 140 bytes), not two.
        let uploadQueue = DurableQueue<VisitEvent>(
            fileURL: dir.appendingPathComponent("upload-\(unique).jsonl"), maxPendingBytes: 200
        )

        let now = Date()
        try dnsQueue.append(DNSRecord(ts: now, qname: "example.com", resolvedIPs: ["93.184.216.34"]))
        for i in 1...3 {
            try flowQueue.append(FlowRecord(
                ts: now.addingTimeInterval(Double(i)), remoteIP: "93.184.216.34", port: 443, proto: "TCP",
                clientApp: nil, bytesIn: 100, bytesOut: 50, durationMS: 10
            ))
        }

        let runner = CorrelationRunner(dnsQueue: dnsQueue, flowQueue: flowQueue, uploadQueue: uploadQueue)
        let appended = try runner.run()

        #expect(appended == 1)
        #expect(try uploadQueue.pending().count == 1)
        #expect(try dnsQueue.pending().isEmpty)
        #expect(try flowQueue.pending().isEmpty)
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

    /// Drives records built exactly the way `FilterDataProvider` builds
    /// them (`FlowRecord.closed`) through the real queues and
    /// `CorrelationRunner`, rather than hand-picking `ts`. Every other
    /// test here picks `ts` itself, which is how the filter's
    /// start-time stamp and `Correlator`'s close-time assumption
    /// disagreed without any test noticing (review, 2026-12-24): with
    /// `ts` set to the start time, the long-lived flow below computes an
    /// "open time" 75s before it really opened, ahead of its own DNS
    /// answer, and comes back as a bare IP.
    @Test func filterShapedFlowsResolveThroughTheRunner() throws {
        let dir = FileManager.default.temporaryDirectory
        let unique = UUID().uuidString
        let dnsQueue = DurableQueue<DNSRecord>(fileURL: dir.appendingPathComponent("dns-\(unique).jsonl"))
        let flowQueue = DurableQueue<FlowRecord>(fileURL: dir.appendingPathComponent("flow-\(unique).jsonl"))
        let uploadQueue = DurableQueue<VisitEvent>(fileURL: dir.appendingPathComponent("upload-\(unique).jsonl"))

        let t0 = Date()
        try dnsQueue.append(DNSRecord(ts: t0, qname: "one.one.one.one", resolvedIPs: ["1.1.1.1"]))
        try dnsQueue.append(DNSRecord(ts: t0.addingTimeInterval(1), qname: "example.com", resolvedIPs: ["93.184.216.34"]))
        // Background DNS noise for the rest of the batch, as on real
        // hardware, so the runner's merge and the correlator's pruning
        // both get exercised.
        var t = t0.addingTimeInterval(5)
        while t < t0.addingTimeInterval(120) {
            try dnsQueue.append(DNSRecord(ts: t, qname: "unrelated.example", resolvedIPs: ["10.0.0.1"]))
            t = t.addingTimeInterval(5)
        }

        // Two flows, appended in the order the filter would append them
        // (the order they close in): a short one that opens and closes
        // just after its DNS answer, then a long-lived (75s keep-alive)
        // one that opened 50ms after its own DNS answer.
        let shortStart = t0.addingTimeInterval(1.05)
        let shortClose = shortStart.addingTimeInterval(0.03)
        let longStart = t0.addingTimeInterval(0.05)
        let longClose = longStart.addingTimeInterval(75)
        let short = FlowRecord.closed(
            startedAt: shortStart, closedAt: shortClose, remoteIP: "93.184.216.34", port: 443, proto: "TCP",
            clientApp: nil, bytesIn: 100, bytesOut: 50
        )
        let long = FlowRecord.closed(
            startedAt: longStart, closedAt: longClose, remoteIP: "1.1.1.1", port: 443, proto: "TCP",
            clientApp: nil, bytesIn: 1000, bytesOut: 1000
        )
        #expect(long.ts == longClose, "filter records are stamped at close")
        #expect(abs(long.durationMS - 75_000) <= 1, "duration is close minus start")
        try flowQueue.append(short)
        try flowQueue.append(long)

        let runner = CorrelationRunner(dnsQueue: dnsQueue, flowQueue: flowQueue, uploadQueue: uploadQueue)
        #expect(try runner.run() == 2)

        let uploaded = try uploadQueue.pending()
        #expect(uploaded.count == 2)
        #expect(uploaded.first?.domain == "example.com")
        #expect(uploaded.last?.domain == "one.one.one.one", "a long-lived flow should still match the DNS answer it opened with")
        // Whole seconds on the wire, so allow for the truncation landing
        // either side of a second boundary.
        let uploadedTS = try #require(uploaded.last?.ts)
        #expect(abs(uploadedTS - Int64(longClose.timeIntervalSince1970)) <= 1, "the event carries the close time")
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
