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

    /// A distinct, ordered `remoteIP` per `i`, so a test can tell
    /// exactly which records went missing or came out twice.
    static func numberedEvent(_ i: Int) -> VisitEvent {
        VisitEvent(ts: 1_700_000_000, domain: "example.com", remoteIP: "10.\(i / 65536).\((i / 256) % 256).\(i % 256)", port: 443, proto: "TCP", clientApp: nil, bytesIn: 1, bytesOut: 1, durationMS: 1)
    }

    static func inode(_ path: String) -> UInt64? {
        var info = stat()
        guard stat(path, &info) == 0 else { return nil }
        return UInt64(info.st_ino)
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
    // the file being held locked elsewhere. The lock lives on the
    // `.lock` sidecar, not the data file -- see
    // `lockFileSurvivesCompactionUnchanged` below for why.
    @Test func appendWaitsForAnotherHolderOfTheFileLock() throws {
        let dir = FileManager.default.temporaryDirectory
        let url = dir.appendingPathComponent("karst-sentry-test-\(UUID().uuidString).jsonl")
        FileManager.default.createFile(atPath: url.path, contents: nil)
        let queue = DurableQueue<VisitEvent>(fileURL: url)

        let fd = open(url.path + ".lock", O_RDONLY)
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

    // The review finding this guards against (2026-12-24): `flock` used
    // to be taken on the data file itself, but compaction replaces that
    // file with an atomic write -- a rename, so a new inode. A caller
    // blocked on the old inode and a caller opening the path afresh then
    // both "held" the lock at once. The sidecar must therefore be the
    // same inode before and after a compaction, while the data file is
    // not (which is the whole reason it can't carry the lock).
    @Test func lockFileSurvivesCompactionUnchanged() throws {
        let dir = FileManager.default.temporaryDirectory
        let url = dir.appendingPathComponent("karst-sentry-test-\(UUID().uuidString).jsonl")
        let queue = DurableQueue<VisitEvent>(fileURL: url, compactionThreshold: 512)
        for i in 0..<50 {
            try queue.append(Self.numberedEvent(i))
        }

        let lockBefore = Self.inode(url.path + ".lock")
        let dataBefore = Self.inode(url.path)
        #expect(lockBefore != nil)
        #expect(dataBefore != nil)

        try queue.removeFirst(45)

        #expect(Self.inode(url.path) != dataBefore, "compaction should have replaced the data file")
        #expect(Self.inode(url.path + ".lock") == lockBefore)
        #expect(try queue.pending().count == 5)
    }

    // End-to-end version of the same finding: one instance appending
    // while a second, independent instance on the same file drains it
    // with compaction on nearly every call. Two instances in one
    // process stand in for two processes here the same way
    // `appendWaitsForAnotherHolderOfTheFileLock` does: each has its own
    // `NSLock` and opens its own descriptor, so only `flock` stands
    // between them. With the lock on the data file this lost a handful
    // of appends per few thousand (reproduced with two real processes
    // doing the same lock-then-rename sequence); every appended record
    // must come out exactly once, in order.
    @Test func concurrentAppendAndCompactingDrainLoseNothing() throws {
        let dir = FileManager.default.temporaryDirectory
        let url = dir.appendingPathComponent("karst-sentry-test-\(UUID().uuidString).jsonl")
        let writer = DurableQueue<VisitEvent>(fileURL: url)
        let drainer = DurableQueue<VisitEvent>(fileURL: url, compactionThreshold: 512)
        let total = 5000

        let writerDone = DispatchSemaphore(value: 0)
        let writerErrors = ErrorBox()
        DispatchQueue.global().async {
            for i in 0..<total {
                do {
                    try writer.append(Self.numberedEvent(i))
                } catch {
                    writerErrors.record(error)
                }
            }
            writerDone.signal()
        }

        var drained: [String] = []
        var writerFinished = false
        while true {
            // Checked *before* reading, so once it's seen as finished
            // the read below is guaranteed to include every append.
            if !writerFinished, writerDone.wait(timeout: .now()) == .success {
                writerFinished = true
            }
            let batch = try drainer.pending()
            if batch.isEmpty {
                if writerFinished { break }
                usleep(200)
                continue
            }
            drained.append(contentsOf: batch.map(\.remoteIP))
            try drainer.removeFirst(batch.count)
        }

        #expect(writerErrors.count == 0)
        #expect(drained.count == total)
        #expect(drained == (0..<total).map { Self.numberedEvent($0).remoteIP })
    }

    static func mode(_ path: String) -> Int? {
        var info = stat()
        guard stat(path, &info) == 0 else { return nil }
        return Int(info.st_mode) & 0o777
    }

    // Review of 2026-12-24: the queue files were 0o644, readable by any
    // local account, and they hold every account's DNS and flow
    // history. Every file a queue owns must be owner-only from the start.
    @Test func newQueueFilesAreOwnerOnly() throws {
        let dir = FileManager.default.temporaryDirectory
        let url = dir.appendingPathComponent("karst-sentry-test-\(UUID().uuidString).jsonl")
        let queue = DurableQueue<VisitEvent>(fileURL: url)
        try queue.append(sampleEvent())
        try queue.removeFirst(1)

        #expect(Self.mode(url.path) == 0o600)
        #expect(Self.mode(url.path + ".lock") == 0o600)
        #expect(Self.mode(url.path + ".offset") == 0o600)
    }

    // A device that ran an earlier build already has 0o644 files; a
    // queue opened on them must tighten them rather than only setting
    // the mode on files it creates itself.
    @Test func existingWorldReadableQueueFilesAreTightenedOnInit() throws {
        let dir = FileManager.default.temporaryDirectory
        let url = dir.appendingPathComponent("karst-sentry-test-\(UUID().uuidString).jsonl")
        for path in [url.path, url.path + ".lock", url.path + ".offset"] {
            #expect(FileManager.default.createFile(
                atPath: path, contents: path.hasSuffix(".offset") ? Data("0".utf8) : nil,
                attributes: [.posixPermissions: 0o644]
            ))
            #expect(Self.mode(path) == 0o644)
        }

        _ = DurableQueue<VisitEvent>(fileURL: url)

        #expect(Self.mode(url.path) == 0o600)
        #expect(Self.mode(url.path + ".lock") == 0o600)
        #expect(Self.mode(url.path + ".offset") == 0o600)
    }

    // Compaction and the offset both finish with an `.atomic` write,
    // which renames a brand-new file into place; that file's mode comes
    // from the umask, not from the file it replaces. Forcing a
    // permissive umask here makes sure the queue puts 0o600 back itself
    // rather than relying on the umask happening to be strict.
    @Test func compactionAndOffsetWritesStayOwnerOnly() throws {
        let previousUmask = umask(0o022)
        defer { umask(previousUmask) }

        let dir = FileManager.default.temporaryDirectory
        let url = dir.appendingPathComponent("karst-sentry-test-\(UUID().uuidString).jsonl")
        let queue = DurableQueue<VisitEvent>(fileURL: url, compactionThreshold: 512)
        for i in 0..<50 {
            try queue.append(Self.numberedEvent(i))
        }
        let dataBefore = Self.inode(url.path)

        try queue.removeFirst(45)

        #expect(Self.inode(url.path) != dataBefore, "compaction should have replaced the data file")
        #expect(Self.mode(url.path) == 0o600)
        #expect(Self.mode(url.path + ".offset") == 0o600)
        #expect(try queue.pending().count == 5)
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

/// Collects errors thrown on a background queue for a test to check
/// afterwards; `@unchecked Sendable` for the same reason as
/// `DurableQueue`'s own conformance -- every access takes `lock`.
private final class ErrorBox: @unchecked Sendable {
    private let lock = NSLock()
    private var errors: [Error] = []

    func record(_ error: Error) {
        lock.lock()
        defer { lock.unlock() }
        errors.append(error)
    }

    var count: Int {
        lock.lock()
        defer { lock.unlock() }
        return errors.count
    }
}
