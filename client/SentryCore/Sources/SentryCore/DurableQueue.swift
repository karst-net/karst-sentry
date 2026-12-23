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
/// below closes that gap with `flock` (an OS-level, cross-process lock on
/// the file itself, unlike `lock`), held for exactly the same span `lock`
/// already was -- same reasoning either way: a process-local `NSLock`
/// has nothing to say about what a different process's file descriptor
/// is doing to the same path.
public final class DurableQueue<Record: Codable> {
    private let fileURL: URL
    private let lock = NSLock()
    private let encoder = JSONEncoder()
    private let decoder = JSONDecoder()
    #if canImport(os)
    private let logger = Logger(subsystem: "net.karst.sentry", category: "DurableQueue")
    #endif

    public init(fileURL: URL) {
        self.fileURL = fileURL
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
        // through. `O_RDONLY`/no-create: `init` already guarantees the
        // file exists before any `DurableQueue` method can be called.
        let fd = open(fileURL.path, O_RDONLY)
        if fd >= 0 {
            flock(fd, LOCK_EX)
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
            try parse(Data(contentsOf: fileURL))
        }
    }

    /// Removes the first `count` pending records. Call only after a batch
    /// of exactly those records has been fully consumed (correlated, or
    /// uploaded, depending on which queue this is).
    public func removeFirst(_ count: Int) throws {
        try timed("removeFirst") {
            let lines = try parseLines(Data(contentsOf: fileURL))
            let remaining = lines.dropFirst(count)

            var out = Data()
            for line in remaining {
                out.append(contentsOf: line)
                out.append(UInt8(ascii: "\n"))
            }
            try out.write(to: fileURL, options: .atomic)
        }
    }

    /// Appends `records`, then trims from the front if the queue now
    /// holds more than `maxCount` -- for a queue meant as a bounded,
    /// rolling display log (see `SharedStorage.reportedLog`), never as
    /// the durable source of truth plain `removeFirst`-driven draining
    /// already guards elsewhere. Self-contained rather than calling
    /// `append`/`removeFirst` in turn: both already take `lock` (via
    /// `timed`), which is not reentrant.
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
