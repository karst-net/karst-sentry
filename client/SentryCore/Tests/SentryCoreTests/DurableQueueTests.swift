// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the karst-sentry contributors.

import Foundation
import Testing
@testable import SentryCore
#if canImport(Darwin)
import Darwin
#else
import Glibc
#endif

struct DurableQueueTests {
    func makeQueue() -> DurableQueue<VisitEvent> {
        let dir = FileManager.default.temporaryDirectory
        let url = dir.appendingPathComponent("karst-sentry-test-\(UUID().uuidString).jsonl")
        return DurableQueue<VisitEvent>(fileURL: url)
    }

    func sampleEvent(remoteIP: String = "93.184.216.34") -> VisitEvent {
        VisitEvent(ts: 1_700_000_000, domain: "example.com", remoteIP: remoteIP, port: 443, proto: "TCP", clientApp: nil, bytesIn: 1, bytesOut: 1, durationMS: 1)
    }

    @Test func appendAndPendingRoundTrip() throws {
        let queue = makeQueue()
        try queue.append(sampleEvent(remoteIP: "1.1.1.1"))
        try queue.append(sampleEvent(remoteIP: "2.2.2.2"))

        let pending = try queue.pending()
        #expect(pending.count == 2)
        #expect(pending[0].remoteIP == "1.1.1.1")
        #expect(pending[1].remoteIP == "2.2.2.2")
    }

    @Test func removeFirstLeavesRemainderIntact() throws {
        let queue = makeQueue()
        try queue.append(sampleEvent(remoteIP: "1.1.1.1"))
        try queue.append(sampleEvent(remoteIP: "2.2.2.2"))
        try queue.append(sampleEvent(remoteIP: "3.3.3.3"))

        try queue.removeFirst(2)

        let remaining = try queue.pending()
        #expect(remaining.count == 1)
        #expect(remaining[0].remoteIP == "3.3.3.3")
    }

    @Test func emptyQueueHasNoPendingEvents() throws {
        let queue = makeQueue()
        #expect(try queue.pending().count == 0)
    }

    // karst-net/karst-sentry#41 split uploadQueue's writer
    // (KarstSentryFilter's correlation pass) and its reader/remover
    // (KarstSentryReporter) into two separate processes -- each with
    // its own DurableQueue instance, and so its own, mutually-unaware
    // `NSLock`. This test stands in for that: `queue` below is a
    // *second*, independent instance on the same file as the raw file
    // descriptor it's racing against (an `NSLock` from a third instance
    // would be just as irrelevant to it as an entirely different
    // process's would be). If cross-process locking weren't actually
    // taking effect, `append` would return immediately, indifferent to
    // the file being held locked elsewhere.
    @Test func appendWaitsForAnotherHolderOfTheFileLock() throws {
        let dir = FileManager.default.temporaryDirectory
        let url = dir.appendingPathComponent("karst-sentry-test-\(UUID().uuidString).jsonl")
        FileManager.default.createFile(atPath: url.path, contents: nil)
        let queue = DurableQueue<VisitEvent>(fileURL: url)

        let fd = open(url.path, O_RDONLY)
        #expect(fd >= 0)
        defer { close(fd) }
        #expect(flock(fd, LOCK_EX) == 0)

        let holdSeconds = 0.3
        DispatchQueue.global().asyncAfter(deadline: .now() + holdSeconds) {
            flock(fd, LOCK_UN)
        }

        let started = Date()
        try queue.append(sampleEvent())
        let elapsed = Date().timeIntervalSince(started)

        #expect(elapsed >= holdSeconds * 0.8)
    }

    // Simulates a process restart: a *second*, freshly-constructed
    // `DurableQueue` instance pointed at the same file must pick up
    // exactly where the first instance's offset left off, since the
    // offset is now persisted on disk (karst-net/karst-sentry's
    // removeFirst hardening) rather than implicit in what the file
    // itself still contains.
    @Test func offsetSurvivesAFreshInstanceOnTheSameFile() throws {
        let dir = FileManager.default.temporaryDirectory
        let url = dir.appendingPathComponent("karst-sentry-test-\(UUID().uuidString).jsonl")

        let first = DurableQueue<VisitEvent>(fileURL: url)
        try first.append(sampleEvent(remoteIP: "1.1.1.1"))
        try first.append(sampleEvent(remoteIP: "2.2.2.2"))
        try first.append(sampleEvent(remoteIP: "3.3.3.3"))
        try first.removeFirst(2)

        let second = DurableQueue<VisitEvent>(fileURL: url)
        let remaining = try second.pending()
        #expect(remaining.count == 1)
        #expect(remaining[0].remoteIP == "3.3.3.3")

        try second.append(sampleEvent(remoteIP: "4.4.4.4"))
        #expect(try first.pending().map(\.remoteIP) == ["3.3.3.3", "4.4.4.4"])
    }

    // A file written by code from before this change exists (or simply
    // one with no sidecar yet) has no `.offset` file at all -- must
    // behave exactly as offset 0, i.e. every record in the file is
    // still pending.
    @Test func noOffsetFileIsTreatedAsOffsetZero() throws {
        let dir = FileManager.default.temporaryDirectory
        let url = dir.appendingPathComponent("karst-sentry-test-\(UUID().uuidString).jsonl")
        let line = try JSONEncoder().encode(sampleEvent(remoteIP: "9.9.9.9"))
        try (line + Data("\n".utf8)).write(to: url)

        let queue = DurableQueue<VisitEvent>(fileURL: url)
        let pending = try queue.pending()
        #expect(pending.count == 1)
        #expect(pending[0].remoteIP == "9.9.9.9")
    }

    // Repeated small removeFirst calls against a queue that grows past
    // compactionThreshold must still leave exactly the right records
    // pending -- the actual regression case: this used to mean
    // rewriting the whole remaining file on every call once the backlog
    // was large, which is what the offset/compaction split exists to
    // avoid, but correctness (not just cost) has to hold either way.
    @Test func manyRemoveFirstCallsPastCompactionThresholdStayCorrect() throws {
        let dir = FileManager.default.temporaryDirectory
        let url = dir.appendingPathComponent("karst-sentry-test-\(UUID().uuidString).jsonl")
        // A tiny threshold, so this exercises compaction repeatedly
        // without writing megabytes of fixtures to reach the real one.
        let queue = DurableQueue<VisitEvent>(fileURL: url, compactionThreshold: 2048)
        let totalRecords = 2000
        for i in 0..<totalRecords {
            try queue.append(sampleEvent(remoteIP: "10.0.\(i / 256).\(i % 256)"))
        }

        var removed = 0
        while removed < totalRecords - 10 {
            try queue.removeFirst(37)
            removed += 37
        }

        let remaining = try queue.pending()
        #expect(remaining.count == totalRecords - removed)
        #expect(remaining.first?.remoteIP == "10.0.\((removed) / 256).\((removed) % 256)")
        #expect(remaining.last?.remoteIP == "10.0.\((totalRecords - 1) / 256).\((totalRecords - 1) % 256)")
    }

    // The actual fix's point: once enough has been consumed, the file
    // on disk shrinks instead of permanently retaining every
    // already-removed record forever.
    @Test func compactionActuallyShrinksTheFileOnDisk() throws {
        let dir = FileManager.default.temporaryDirectory
        let url = dir.appendingPathComponent("karst-sentry-test-\(UUID().uuidString).jsonl")
        let queue = DurableQueue<VisitEvent>(fileURL: url, compactionThreshold: 2048)

        for i in 0..<300 {
            try queue.append(sampleEvent(remoteIP: "10.0.\(i / 256).\(i % 256)"))
        }
        let sizeBeforeRemoval = try FileManager.default.attributesOfItem(atPath: url.path)[.size] as? Int ?? 0

        try queue.removeFirst(250)

        let sizeAfterRemoval = try FileManager.default.attributesOfItem(atPath: url.path)[.size] as? Int ?? 0
        #expect(sizeAfterRemoval < sizeBeforeRemoval)
        #expect(try queue.pending().count == 50)
    }

    @Test func genericOverDNSRecordAndFlowRecord() throws {
        let dir = FileManager.default.temporaryDirectory
        let dnsQueue = DurableQueue<DNSRecord>(fileURL: dir.appendingPathComponent("dns-\(UUID().uuidString).jsonl"))
        let flowQueue = DurableQueue<FlowRecord>(fileURL: dir.appendingPathComponent("flow-\(UUID().uuidString).jsonl"))

        try dnsQueue.append(DNSRecord(ts: Date(), qname: "example.com", resolvedIPs: ["93.184.216.34"]))
        try flowQueue.append(FlowRecord(ts: Date(), remoteIP: "93.184.216.34", port: 443, proto: "TCP", clientApp: nil, bytesIn: 1, bytesOut: 1, durationMS: 1))

        #expect(try dnsQueue.pending().first?.qname == "example.com")
        #expect(try flowQueue.pending().first?.remoteIP == "93.184.216.34")
    }
}
