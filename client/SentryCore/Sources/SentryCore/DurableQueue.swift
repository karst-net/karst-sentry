// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the karst-sentry contributors.

import Foundation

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
public final class DurableQueue<Record: Codable> {
    private let fileURL: URL
    private let lock = NSLock()
    private let encoder = JSONEncoder()
    private let decoder = JSONDecoder()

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

    public func append(_ record: Record) throws {
        lock.lock()
        defer { lock.unlock() }
        var data = try encoder.encode(record)
        data.append(UInt8(ascii: "\n"))

        let handle = try FileHandle(forWritingTo: fileURL)
        defer { try? handle.close() }
        try handle.seekToEnd()
        try handle.write(contentsOf: data)
    }

    /// All pending records currently on disk, oldest first.
    public func pending() throws -> [Record] {
        lock.lock()
        defer { lock.unlock() }
        return try parse(Data(contentsOf: fileURL))
    }

    /// Removes the first `count` pending records. Call only after a batch
    /// of exactly those records has been fully consumed (correlated, or
    /// uploaded, depending on which queue this is).
    public func removeFirst(_ count: Int) throws {
        lock.lock()
        defer { lock.unlock() }
        let lines = try parseLines(Data(contentsOf: fileURL))
        let remaining = lines.dropFirst(count)

        var out = Data()
        for line in remaining {
            out.append(contentsOf: line)
            out.append(UInt8(ascii: "\n"))
        }
        try out.write(to: fileURL, options: .atomic)
    }

    /// Appends `records`, then trims from the front if the queue now
    /// holds more than `maxCount` -- for a queue meant as a bounded,
    /// rolling display log (see `SharedStorage.reportedLog`), never as
    /// the durable source of truth plain `removeFirst`-driven draining
    /// already guards elsewhere. Self-contained rather than calling
    /// `append`/`removeFirst` in turn: both already take `lock`, which
    /// is not reentrant.
    public func appendCapped(_ records: [Record], maxCount: Int) throws {
        guard !records.isEmpty else { return }
        lock.lock()
        defer { lock.unlock() }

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
