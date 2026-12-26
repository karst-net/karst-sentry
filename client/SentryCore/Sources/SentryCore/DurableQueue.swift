// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the karst-sentry contributors.

import Foundation
// `os.Logger` is Darwin-only -- guarded the same way `DNSMessage.swift`
// guards `Darwin` vs `Glibc`, since this package is deliberately plain
// Foundation code so it stays buildable/testable on Linux (see that
// file's own doc comment). `timed` below no-ops the logging on any
// platform without it, rather than that file failing to compile there.
#if canImport(os)
import os
#endif
// `flock` (below, in `timed`), same Darwin/Glibc split as DNSMessage.swift.
#if canImport(Darwin)
import Darwin
#else
import Glibc
#endif

public enum DurableQueueError: Error, Equatable {
    /// `append` refused a record because the queue's pending bytes would
    /// have passed `maxPendingBytes`. See `DurableQueue`'s doc comment.
    case full(maxPendingBytes: Int)
}

/// An append-only on-disk queue of pending `Record`s, one JSON object per
/// line. Durable across a process restarting, the Mac sleeping, or a
/// crash between consuming a batch and acknowledging it: nothing is
/// removed until `removeFirst` is called with the count actually
/// confirmed consumed.
///
/// This is the only way data crosses between the DNS proxy extension, the
/// filter extension, and the main app: System Extensions each run as
/// their own OS process (no shared memory), so a file in the shared App
/// Group container -- not an in-memory object -- is what connects them.
/// Three queues exist, all this same generic type with a different
/// `Record`:
///
/// - `DurableQueue<DNSRecord>`, written by the DNS proxy extension.
/// - `DurableQueue<FlowRecord>`, written by the filter extension.
/// - `DurableQueue<VisitEvent>`, written by the main app after it
///   correlates the two queues above, and drained by `Uploader`.
///
/// `lock` only ever synchronizes callers that share *this* instance --
/// found on real hardware (2026-12-22): `SharedStorage` used to hand out
/// a brand-new `DurableQueue` (and so a brand-new, uncoordinated `lock`)
/// on every call, so `FilterDataProvider`'s own queue and
/// `ReportingTimer`'s -- both backed by the same on-disk file, both
/// running in the same `KarstSentryFilter` process -- had zero actual
/// mutual exclusion between them: an `append` and a `removeFirst` could
/// race on the same file with neither lock knowing the other existed.
/// Fixed in `SharedStorage`, which now hands out one shared instance per
/// file; this type's own `lock` still only covers same-instance callers,
/// which is why that fix had to live there and not here.
///
/// `lock` alone stopped being enough once `uploadQueue` got a second
/// process touching it (karst-net/karst-sentry's move of uploading out
/// of `KarstSentryFilter` into its own `net.karst.sentry.reporter`
/// LaunchDaemon, to get past a Network Extension provider's own
/// networking being unable to reach anything off the local network):
/// `KarstSentryFilter`'s correlator appends to `uploadQueue` from its own
/// process, the reporter daemon's `removeFirst` reads and rewrites it
/// from a *different* process, with a different `lock` instance that
/// knows nothing about the first one. `removeFirst`'s rewrite reads the
/// whole file, then atomically replaces it with everything but the first
/// `count` lines -- if an `append` from the other process lands between
/// that read and that replace, the replace's atomic write is still based
/// on the stale pre-append read, and silently discards the freshly
/// appended, never-uploaded record when it overwrites the file. `timed`
/// below closes that gap with `flock` (an OS-level, cross-process lock,
/// unlike `lock`, taken on the sidecar `lockURL` -- see below for why not
/// on the data file itself), held for exactly the same span `lock`
/// already was -- same reasoning either way: a process-local `NSLock`
/// has nothing to say about what a different process's file descriptor
/// is doing to the same path.
///
/// That `flock` has to be taken on `lockURL`, a sidecar file nothing
/// ever replaces, not on `fileURL` itself: `removeFirst`'s compaction
/// finishes with an `.atomic` write, which renames a new file -- a new
/// inode -- over `fileURL`. A lock taken on
/// the data file's own descriptor is a lock on whichever inode that
/// descriptor happened to open, so once one of those renames lands, a
/// caller already blocked on the old inode and a caller that opens the
/// path afresh each get "their" lock at the same time, and the second
/// can append to the new file after the first read it but before the
/// first replaces it -- the exact lost append the `flock` existed to
/// prevent (review of 2026-12-24). The sidecar's inode never changes,
/// so every caller in every process contends on the same one.
///
/// Two more things the review of 2026-12-24 found:
///
/// - **Torn lines.** A writer that crashes, or a Mac that loses power,
///   partway through `append`'s write leaves half a line at the end of
///   the file. The next `append` used to write straight after it,
///   gluing the fragment and the new record into one undecodable line,
///   and `pending()` decoded every line with `try`, so that one line
///   made every later `pending()` throw: the queue was stuck for good,
///   and nothing behind it was ever delivered. Now `append` ends an
///   unterminated fragment with a newline before it writes, so only the
///   fragment is lost and never the new record; `pending()` skips a
///   line that doesn't decode instead of throwing; and `removeFirst`
///   copies each skipped line into the `.quarantine` sidecar (capped at
///   `maxQuarantineBytes`) as it moves past it, so it can still be
///   looked at but never blocks anything again. A final fragment with
///   no newline is left where it is unless it decodes: under `flock`
///   nothing else can be mid-write, so it can only be a crashed
///   writer's leftovers, which the next `append` terminates.
/// - **No size cap.** With the collector unreachable, every queue grew
///   until the disk filled. `append` now refuses a record, throwing
///   `DurableQueueError.full`, once the pending bytes (everything after
///   the read offset) would pass `maxPendingBytes`. It refuses the
///   newest record rather than dropping the oldest on purpose: dropping
///   from the front would move the read offset under a consumer that
///   has already called `pending()` but not yet `removeFirst`, whose
///   `removeFirst(n)` would then remove `n` records it never saw. The
///   first refusal, and the number refused once there's room again, are
///   both logged, so a gap is never silent. The file itself can reach
///   about twice the cap, since compaction only reclaims the consumed
///   prefix once it is at least half the file.
///
/// `pending(limit:)` and `removeFirst` read forward from the offset in
/// chunks rather than loading the whole file, so draining a large
/// backlog a batch at a time costs each batch only what it reads.
public final class DurableQueue<Record: Codable> {
    private let fileURL: URL
    private let offsetURL: URL
    private let lockURL: URL
    private let quarantineURL: URL
    private let lock = NSLock()
    private let encoder = JSONEncoder()
    private let decoder = JSONDecoder()
    #if canImport(os)
    private let logger = Logger(subsystem: "net.karst.sentry", category: "DurableQueue")
    #endif

    /// Below this many consumed-but-not-yet-reclaimed bytes, `removeFirst`
    /// never bothers compacting the file -- not worth even the small risk
    /// described on `removeFirst` for a queue that's barely grown. An
    /// instance-level `let` with a default, not a shared static: Swift
    /// doesn't allow a stored `static var` on a generic type at all, and
    /// a mutable global would need its own concurrency-safety story for
    /// no real benefit here -- the only reason to vary it is a test
    /// constructing its own instance.
    private let compactionThreshold: Int

    /// The most pending bytes (everything after the read offset) `append`
    /// lets the queue hold; see the type's doc comment. 64 MiB is a few
    /// hundred thousand records, weeks of an ordinary Mac's DNS or flow
    /// traffic, so only a long outage ever reaches it. Instance-level for
    /// the same reason as `compactionThreshold`.
    private let maxPendingBytes: Int

    /// How many records `append` has refused since the queue last had
    /// room, so the first refusal and the total can each be logged once
    /// instead of once per record. Only touched under `lock`.
    private var refusedWhileFull = 0

    public init(fileURL: URL, compactionThreshold: Int = 1 << 20, maxPendingBytes: Int = 64 << 20) {
        self.fileURL = fileURL
        self.offsetURL = fileURL.deletingLastPathComponent()
            .appendingPathComponent(fileURL.lastPathComponent + ".offset")
        self.lockURL = fileURL.deletingLastPathComponent()
            .appendingPathComponent(fileURL.lastPathComponent + ".lock")
        self.quarantineURL = fileURL.deletingLastPathComponent()
            .appendingPathComponent(fileURL.lastPathComponent + ".quarantine")
        self.compactionThreshold = compactionThreshold
        self.maxPendingBytes = maxPendingBytes
        // Explicit 0o600, not whatever the creating process's umask
        // would otherwise leave: `SharedStorage`'s queues hold every
        // account's DNS and flow history, so only their owner (root, for
        // the real queues) may read them, whichever root process
        // happens to create a file first. The lock file never holds
        // data, but nothing unprivileged has any reason to open it, and
        // one that can open it can `flock` it and stall every writer.
        // Re-asserted on files that already exist too, so a device that
        // ran an earlier 0o644 build is tightened on upgrade.
        for url in [lockURL, fileURL] {
            if !FileManager.default.fileExists(atPath: url.path) {
                FileManager.default.createFile(
                    atPath: url.path, contents: nil,
                    attributes: [.posixPermissions: Self.fileMode]
                )
            }
            Self.restrictToOwner(url)
        }
        for url in [offsetURL, quarantineURL] where FileManager.default.fileExists(atPath: url.path) {
            Self.restrictToOwner(url)
        }
    }

    /// The most the `.quarantine` sidecar grows to. Lines that would take
    /// it past this are logged and dropped rather than kept: it exists to
    /// show what went wrong, and the first megabyte of bad lines shows
    /// that as well as any more would.
    static var maxQuarantineBytes: Int { 1 << 20 }

    /// How much `forEachLine` reads at a time.
    static var readChunkSize: Int { 64 << 10 }

    /// The mode every file this queue owns is kept at: owner read/write
    /// only. See `init`. Computed, not stored: Swift has no stored
    /// static properties on a generic type.
    static var fileMode: Int { 0o600 }

    /// Puts `url` back to `fileMode`. Needed after every `.atomic` write
    /// as well as in `init`: an atomic write renames a freshly created
    /// file over the old one, and that new file gets the umask's mode
    /// (0o644 for root's usual 022), not the mode the old one had.
    private static func restrictToOwner(_ url: URL) {
        _ = chmod(url.path, mode_t(fileMode))
    }

    /// Runs `body` under `lock`, timing both how long it took to acquire
    /// the lock and how long the locked work itself took, and logging
    /// either separately if it's slow enough to matter (0.5s -- nothing
    /// legitimate here should ever approach that on real hardware).
    ///
    /// Exists so that the *next* time something like karst-sentry#18
    /// happens -- flow/query delivery silently stopping for a long
    /// stretch -- there's actual evidence of where the time went
    /// (waiting for a lock already held elsewhere vs. slow disk I/O
    /// once it had the lock), instead of only "it stopped for a while"
    /// with nothing to show why.
    private func timed<T>(_ operation: String, _ body: () throws -> T) rethrows -> T {
        let waitStart = Date()
        lock.lock()
        defer { lock.unlock() }

        // A separate, independently-opened file descriptor purely for
        // `flock` -- not reused for the actual read/write `body` below
        // does on its own, since `flock`'s cross-process exclusion comes
        // from holding this descriptor's lock for `body`'s whole
        // duration, not from which descriptor the I/O itself happens
        // through. Opened on `lockURL`, never `fileURL`: see the type's
        // own doc comment for why a lock on the data file stops
        // excluding anything the moment compaction replaces it.
        let fd = openLockDescriptor()
        if fd >= 0 {
            flock(fd, LOCK_EX)
        } else {
            #if canImport(os)
            logger.error(
                "\(operation, privacy: .public) on \(self.fileURL.lastPathComponent, privacy: .public): could not open \(self.lockURL.lastPathComponent, privacy: .public) (errno \(errno)), proceeding without the cross-process lock"
            )
            #endif
        }
        defer {
            if fd >= 0 {
                flock(fd, LOCK_UN)
                close(fd)
            }
        }

        let acquired = Date()
        let result = try body()
        let finished = Date()

        let waitTime = acquired.timeIntervalSince(waitStart)
        let workTime = finished.timeIntervalSince(acquired)
        #if canImport(os)
        if waitTime > 0.5 || workTime > 0.5 {
            logger.warning(
                "\(operation, privacy: .public) on \(self.fileURL.lastPathComponent, privacy: .public): waited \(waitTime, format: .fixed(precision: 3))s for the lock, worked \(workTime, format: .fixed(precision: 3))s"
            )
        }
        #endif
        return result
    }

    /// Opens `lockURL` for `flock`. `init` normally created it already;
    /// this only creates it itself if something removed it since, and
    /// then re-asserts 0o600 explicitly (as `init` does via
    /// `FileManager`), since `open`'s own mode is filtered through the
    /// caller's umask. `O_EXCL` so only the process that actually
    /// created the file touches its mode; anyone who loses that race
    /// just opens the winner's. Returns -1 if it can't be opened at all
    /// (e.g. a process that isn't root finding it missing in a
    /// directory it can't write to).
    private func openLockDescriptor() -> Int32 {
        let path = lockURL.path
        let existing = open(path, O_RDONLY | O_CLOEXEC)
        if existing >= 0 || errno != ENOENT {
            return existing
        }
        let created = open(path, O_RDONLY | O_CLOEXEC | O_CREAT | O_EXCL, mode_t(Self.fileMode))
        if created >= 0 {
            _ = fchmod(created, mode_t(Self.fileMode))
            return created
        }
        return open(path, O_RDONLY | O_CLOEXEC)
    }

    public func append(_ record: Record) throws {
        try timed("append") {
            var data = try encoder.encode(record)
            data.append(UInt8(ascii: "\n"))

            let handle = try FileHandle(forUpdating: fileURL)
            defer { try? handle.close() }
            let size = Int(try handle.seekToEnd())

            // A torn last line (see the type's doc comment): end it here,
            // so it becomes one bad line of its own rather than the start
            // of this record's line.
            var bytes = Data()
            if size > 0 {
                try handle.seek(toOffset: UInt64(size - 1))
                if try handle.read(upToCount: 1)?.first != UInt8(ascii: "\n") {
                    bytes.append(UInt8(ascii: "\n"))
                    #if canImport(os)
                    logger.error(
                        "append on \(self.fileURL.lastPathComponent, privacy: .public): ended a torn last line left by an interrupted write"
                    )
                    #endif
                }
                try handle.seekToEnd()
            }
            bytes.append(data)

            // Only read the offset when the file alone is big enough for
            // the cap to matter: pending bytes never exceed the file size.
            if size + bytes.count > maxPendingBytes {
                let offset = min(try readOffset(), size)
                if size + bytes.count - offset > maxPendingBytes {
                    if refusedWhileFull == 0 {
                        #if canImport(os)
                        logger.error(
                            "append on \(self.fileURL.lastPathComponent, privacy: .public): queue is full (\(self.maxPendingBytes) pending bytes), refusing new records until it drains"
                        )
                        #endif
                    }
                    refusedWhileFull += 1
                    throw DurableQueueError.full(maxPendingBytes: maxPendingBytes)
                }
            }

            try handle.write(contentsOf: bytes)

            if refusedWhileFull > 0 {
                #if canImport(os)
                let refused = refusedWhileFull
                logger.error(
                    "append on \(self.fileURL.lastPathComponent, privacy: .public): queue has room again after refusing \(refused) record(s) while full"
                )
                #endif
                refusedWhileFull = 0
            }
        }
    }

    /// The pending records currently on disk, oldest first: all of them,
    /// or only the first `limit`. Lines that don't decode are skipped,
    /// never thrown on; see the type's doc comment. `removeFirst(n)`
    /// afterwards removes exactly the `n` records this returned first,
    /// along with any skipped lines among or right after them.
    public func pending(limit: Int = .max) throws -> [Record] {
        try timed("pending") {
            var records: [Record] = []
            guard limit > 0 else { return records }
            var skipped = 0
            let start = min(try readOffset(), try fileSize())
            try forEachLine(from: start) { line, _, terminated in
                if line.isEmpty { return true }
                if let record = try? decoder.decode(Record.self, from: line) {
                    records.append(record)
                    return records.count < limit
                }
                if terminated { skipped += 1 }
                return true
            }
            #if canImport(os)
            if skipped > 0 {
                logger.error(
                    "pending on \(self.fileURL.lastPathComponent, privacy: .public): skipped \(skipped) line(s) that don't decode; removeFirst moves them to \(self.quarantineURL.lastPathComponent, privacy: .public)"
                )
            }
            #endif
            return records
        }
    }

    /// Removes the first `count` pending records -- the first `count` that
    /// `pending()` returns -- together with any undecodable lines before,
    /// among, or right after them, which are copied to the `.quarantine`
    /// sidecar first. Call only after a batch of exactly those records
    /// has been fully consumed (correlated, or uploaded, depending on
    /// which queue this is).
    ///
    /// Tracks a read offset into the file rather than rewriting the whole
    /// remainder on every call, which used to cost O(remaining backlog)
    /// *per batch* -- fine normally, but found in production
    /// (2026-12-23) to rewrite over 2GB in under 10 minutes while
    /// draining a large backlog that built up during an outage (the
    /// reporter daemon crash-looping on a mid-deploy code-signature
    /// mismatch), an entirely avoidable cost on top of an already-bad
    /// situation. The common case now only touches `offsetURL`, a tiny
    /// file, and reads only the lines it removes, no matter how large
    /// the backlog is.
    ///
    /// The file itself is only physically rewritten -- to reclaim the
    /// consumed prefix's disk space -- once consumed-but-unreclaimed
    /// bytes cross `compactionThreshold` *and* amount to at least half
    /// the file, so the cost of a compaction amortizes across every
    /// `removeFirst` call since the last one (same reasoning as a
    /// growable array that doubles), rather than happening every call.
    ///
    /// That compaction's two writes (the shrunk file, the offset reset
    /// to 0) can't be made atomic as a pair with plain POSIX files, so
    /// the offset reset is written *first* on purpose: a crash between
    /// the two leaves offset 0 paired with the *old*, not-yet-shrunk
    /// file, so already-consumed records reappear as pending and get
    /// reprocessed once more (a duplicate upload, a duplicate dashboard
    /// row -- loud, self-evident, and already an accepted possibility
    /// of this queue's at-least-once design, per its own doc comment).
    /// The other ordering would instead leave a stale, too-large offset
    /// paired with the *new*, already-shrunk file -- silently skipping
    /// genuinely pending records. Given a choice between a rare loud
    /// duplicate and a rare silent gap, a project built around reporting
    /// honestly rather than guessing takes the loud one every time.
    public func removeFirst(_ count: Int) throws {
        guard count > 0 else { return }
        try timed("removeFirst") {
            let size = try fileSize()
            let offset = min(try readOffset(), size)
            var newOffset = offset
            var remaining = count
            var quarantined: [Data] = []
            try forEachLine(from: offset) { line, end, terminated in
                if line.isEmpty {
                    newOffset = end
                    return true
                }
                if (try? decoder.decode(Record.self, from: line)) != nil {
                    guard remaining > 0 else { return false }
                    remaining -= 1
                    newOffset = end
                    return true
                }
                // A torn last line stays put until `append` ends it.
                guard terminated else { return false }
                quarantined.append(line)
                newOffset = end
                return true
            }
            if !quarantined.isEmpty {
                quarantine(quarantined)
            }
            guard newOffset != offset else { return }

            guard newOffset >= compactionThreshold, newOffset * 2 >= size else {
                try writeOffset(newOffset)
                return
            }
            try writeOffset(0)
            try readToEnd(from: newOffset).write(to: fileURL, options: .atomic)
            Self.restrictToOwner(fileURL)
        }
    }

    private func readOffset() throws -> Int {
        guard let data = FileManager.default.contents(atPath: offsetURL.path),
              let text = String(data: data, encoding: .utf8),
              let value = Int(text.trimmingCharacters(in: .whitespacesAndNewlines))
        else {
            return 0
        }
        return max(0, value)
    }

    private func writeOffset(_ offset: Int) throws {
        try Data(String(offset).utf8).write(to: offsetURL, options: .atomic)
        Self.restrictToOwner(offsetURL)
    }

    private func fileSize() throws -> Int {
        let handle = try FileHandle(forReadingFrom: fileURL)
        defer { try? handle.close() }
        return Int(try handle.seekToEnd())
    }

    private func readToEnd(from offset: Int) throws -> Data {
        let handle = try FileHandle(forReadingFrom: fileURL)
        defer { try? handle.close() }
        try handle.seek(toOffset: UInt64(offset))
        return try handle.readToEnd() ?? Data()
    }

    /// Calls `body` with each line of the file from byte `start` on,
    /// without its newline, along with the file offset just past it and
    /// whether it ended in a newline (only the file's last line can
    /// not), until `body` returns false or the file ends. Reads
    /// `readChunkSize` at a time, so stopping early never reads the rest.
    private func forEachLine(
        from start: Int, _ body: (_ line: Data, _ end: Int, _ terminated: Bool) throws -> Bool
    ) throws {
        let handle = try FileHandle(forReadingFrom: fileURL)
        defer { try? handle.close() }
        try handle.seek(toOffset: UInt64(start))

        let newline = UInt8(ascii: "\n")
        var buffer = Data()
        var bufferOffset = start // file offset of buffer's first byte
        while let chunk = try handle.read(upToCount: Self.readChunkSize), !chunk.isEmpty {
            buffer.append(chunk)
            var lineStart = buffer.startIndex
            while let lineEnd = buffer[lineStart...].firstIndex(of: newline) {
                let end = bufferOffset + (lineEnd - buffer.startIndex) + 1
                guard try body(Data(buffer[lineStart..<lineEnd]), end, true) else { return }
                lineStart = lineEnd + 1
            }
            bufferOffset += lineStart - buffer.startIndex
            buffer = Data(buffer[lineStart...])
        }
        if !buffer.isEmpty {
            _ = try body(buffer, bufferOffset + buffer.count, false)
        }
    }

    /// Appends `lines` to the `.quarantine` sidecar, up to
    /// `maxQuarantineBytes`. Best effort: a failure here is logged, never
    /// thrown, since the lines are already being skipped and nothing
    /// should stop the queue draining past them.
    private func quarantine(_ lines: [Data]) {
        var data = Data()
        for line in lines {
            data.append(line)
            data.append(UInt8(ascii: "\n"))
        }
        let fm = FileManager.default
        let existing = (try? fm.attributesOfItem(atPath: quarantineURL.path)[.size] as? Int) ?? 0
        let kept = existing + data.count <= Self.maxQuarantineBytes
        #if canImport(os)
        logger.error(
            "removeFirst on \(self.fileURL.lastPathComponent, privacy: .public): moved past \(lines.count) undecodable line(s) (\(data.count) bytes), \(kept ? "copied to" : "not kept: over the size cap of", privacy: .public) \(self.quarantineURL.lastPathComponent, privacy: .public)"
        )
        #endif
        guard kept else { return }
        if !fm.fileExists(atPath: quarantineURL.path) {
            fm.createFile(
                atPath: quarantineURL.path, contents: nil,
                attributes: [.posixPermissions: Self.fileMode]
            )
        }
        Self.restrictToOwner(quarantineURL)
        guard let handle = try? FileHandle(forWritingTo: quarantineURL) else { return }
        defer { try? handle.close() }
        _ = try? handle.seekToEnd()
        try? handle.write(contentsOf: data)
    }
}

/// See `CorrelationRunner`'s identical conformance and comment -- same
/// reasoning: every mutating operation here already takes `lock`, so
/// concurrent use from multiple tasks/threads is safe regardless of what
/// the type system can prove on its own.
extension DurableQueue: @unchecked Sendable {}
