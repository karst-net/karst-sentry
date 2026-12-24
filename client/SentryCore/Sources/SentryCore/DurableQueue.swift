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
/// and `appendCapped`'s trim both finish with an `.atomic` write, which
/// renames a new file -- a new inode -- over `fileURL`. A lock taken on
/// the data file's own descriptor is a lock on whichever inode that
/// descriptor happened to open, so once one of those renames lands, a
/// caller already blocked on the old inode and a caller that opens the
/// path afresh each get "their" lock at the same time, and the second
/// can append to the new file after the first read it but before the
/// first replaces it -- the exact lost append the `flock` existed to
/// prevent (review of 2026-12-24). The sidecar's inode never changes,
/// so every caller in every process contends on the same one.
public final class DurableQueue<Record: Codable> {
    private let fileURL: URL
    private let offsetURL: URL
    private let lockURL: URL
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

    public init(fileURL: URL, compactionThreshold: Int = 1 << 20) {
        self.fileURL = fileURL
        self.offsetURL = fileURL.deletingLastPathComponent()
            .appendingPathComponent(fileURL.lastPathComponent + ".offset")
        self.lockURL = fileURL.deletingLastPathComponent()
            .appendingPathComponent(fileURL.lastPathComponent + ".lock")
        self.compactionThreshold = compactionThreshold
        // Same explicit 0o644 as the data file below, for the same
        // reason, and so the host app (which only reads) can still open
        // it to take the lock. It never holds any data, only an inode
        // for `flock` to lock -- see `timed`.
        if !FileManager.default.fileExists(atPath: lockURL.path) {
            FileManager.default.createFile(
                atPath: lockURL.path, contents: nil,
                attributes: [.posixPermissions: 0o644]
            )
        }
        if !FileManager.default.fileExists(atPath: fileURL.path) {
            // Explicit 0o644, not whatever the creating process's umask
            // would otherwise leave: `SharedStorage`'s privileged queues
            // are meant to be world-readable but root-write-only
            // regardless of which root process (DNS proxy extension,
            // filter extension) happens to create the file first.
            FileManager.default.createFile(
                atPath: fileURL.path, contents: nil,
                attributes: [.posixPermissions: 0o644]
            )
        }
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
    /// then re-asserts 0o644 explicitly (as `init` does via
    /// `FileManager`), since `open`'s own mode is filtered through the
    /// caller's umask. `O_EXCL` so only the process that actually
    /// created the file touches its mode; anyone who loses that race
    /// just opens the winner's. Returns -1 if it can't be opened at all
    /// (e.g. the unprivileged host app finding it missing in a
    /// directory it can't write to).
    private func openLockDescriptor() -> Int32 {
        let path = lockURL.path
        let existing = open(path, O_RDONLY | O_CLOEXEC)
        if existing >= 0 || errno != ENOENT {
            return existing
        }
        let created = open(path, O_RDONLY | O_CLOEXEC | O_CREAT | O_EXCL, mode_t(0o644))
        if created >= 0 {
            _ = fchmod(created, mode_t(0o644))
            return created
        }
        return open(path, O_RDONLY | O_CLOEXEC)
    }

    public func append(_ record: Record) throws {
        try timed("append") {
            var data = try encoder.encode(record)
            data.append(UInt8(ascii: "\n"))

            let handle = try FileHandle(forWritingTo: fileURL)
            defer { try? handle.close() }
            try handle.seekToEnd()
            try handle.write(contentsOf: data)
        }
    }

    /// All pending records currently on disk, oldest first.
    public func pending() throws -> [Record] {
        try timed("pending") {
            let data = try Data(contentsOf: fileURL)
            let offset = min(try readOffset(), data.count)
            return try parse(data.suffix(from: offset))
        }
    }

    /// Removes the first `count` pending records. Call only after a batch
    /// of exactly those records has been fully consumed (correlated, or
    /// uploaded, depending on which queue this is).
    ///
    /// Tracks a read offset into the file rather than rewriting the whole
    /// remainder on every call, which used to cost O(remaining backlog)
    /// *per batch* -- fine normally, but found in production
    /// (2026-12-23) to rewrite over 2GB in under 10 minutes while
    /// draining a large backlog that built up during an outage (the
    /// reporter daemon crash-looping on a mid-deploy code-signature
    /// mismatch), an entirely avoidable cost on top of an already-bad
    /// situation. The common case now only touches `offsetURL`, a tiny
    /// file, no matter how large the backlog is.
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
        try timed("removeFirst") {
            let data = try Data(contentsOf: fileURL)
            let offset = min(try readOffset(), data.count)
            let consumed = Self.byteLength(ofFirstLines: count, in: data.suffix(from: offset))
            let newOffset = offset + consumed

            guard newOffset >= compactionThreshold, newOffset * 2 >= data.count else {
                try writeOffset(newOffset)
                return
            }
            try writeOffset(0)
            try data.suffix(from: newOffset).write(to: fileURL, options: .atomic)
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
    }

    /// The byte length of the first `count` newline-terminated lines in
    /// data, or data's whole length if it holds fewer than `count` lines
    /// -- matching `dropFirst(count)` on parsed lines' own behavior when
    /// asked to drop more lines than exist.
    private static func byteLength(ofFirstLines count: Int, in data: Data) -> Int {
        guard count > 0 else { return 0 }
        var linesSeen = 0
        var index = data.startIndex
        while index < data.endIndex {
            if data[index] == UInt8(ascii: "\n") {
                linesSeen += 1
                if linesSeen == count {
                    return data.distance(from: data.startIndex, to: index) + 1
                }
            }
            index = data.index(after: index)
        }
        return data.count
    }

    /// Appends `records`, then trims from the front if the queue now
    /// holds more than `maxCount` -- for a queue meant as a bounded,
    /// rolling display log (see `SharedStorage.reportedLog`), never as
    /// the durable source of truth plain `removeFirst`-driven draining
    /// already guards elsewhere. Self-contained rather than calling
    /// `append`/`removeFirst` in turn: both already take `lock` (via
    /// `timed`), which is not reentrant.
    ///
    /// Deliberately ignores `offsetURL` entirely, unlike `removeFirst` --
    /// correct only as long as a given file is drained by *either*
    /// `removeFirst` or `appendCapped`, never both (true today: this is
    /// only ever called on `reportedLog`, which no other method touches).
    /// Fine to stay a full rewrite every call regardless: bounded by
    /// `maxCount`, not by backlog size, so it was never the thing that
    /// needed fixing in `removeFirst`'s own doc comment above.
    public func appendCapped(_ records: [Record], maxCount: Int) throws {
        guard !records.isEmpty else { return }
        try timed("appendCapped") {
            let handle = try FileHandle(forWritingTo: fileURL)
            try handle.seekToEnd()
            for record in records {
                var data = try encoder.encode(record)
                data.append(UInt8(ascii: "\n"))
                try handle.write(contentsOf: data)
            }
            try handle.close()

            let lines = try parseLines(Data(contentsOf: fileURL))
            guard lines.count > maxCount else { return }
            var out = Data()
            for line in lines.suffix(maxCount) {
                out.append(contentsOf: line)
                out.append(UInt8(ascii: "\n"))
            }
            try out.write(to: fileURL, options: .atomic)
        }
    }

    private func parseLines(_ data: Data) throws -> [Data] {
        data.split(separator: UInt8(ascii: "\n"), omittingEmptySubsequences: true).map { Data($0) }
    }

    private func parse(_ data: Data) throws -> [Record] {
        try parseLines(data).map { try decoder.decode(Record.self, from: $0) }
    }
}

/// See `CorrelationRunner`'s identical conformance and comment -- same
/// reasoning: every mutating operation here already takes `lock`, so
/// concurrent use from multiple tasks/threads is safe regardless of what
/// the type system can prove on its own.
extension DurableQueue: @unchecked Sendable {}
