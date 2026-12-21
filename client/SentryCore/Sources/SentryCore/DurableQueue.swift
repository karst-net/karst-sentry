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
            FileManager.default.createFile(atPath: fileURL.path, contents: nil)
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

    private func parseLines(_ data: Data) throws -> [Data] {
        data.split(separator: UInt8(ascii: "\n"), omittingEmptySubsequences: true).map { Data($0) }
    }

    private func parse(_ data: Data) throws -> [Record] {
        try parseLines(data).map { try decoder.decode(Record.self, from: $0) }
    }
}
