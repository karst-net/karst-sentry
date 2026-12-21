// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the karst-sentry contributors.

import Foundation

/// The on-disk queues that connect the DNS proxy extension, the filter
/// extension, and the reporting pass that correlates and uploads them --
/// see docs/ARCHITECTURE.md.
public enum SharedStorage {
    /// The App Group container -- still used for `AgentConfig`'s
    /// `config.json` (see that file's own doc comment on why a standard
    /// user being able to read, but not meaningfully abuse, its own
    /// device token is fine), but no longer for the three queues below.
    public static func containerURL(appGroup: String) -> URL? {
        FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: appGroup)
    }

    /// Root-owned, not the App Group container: found on real hardware
    /// (2026-12-21) that `containerURL(appGroup:)` resolves under the
    /// console user's own home directory -- fully writable there by the
    /// very standard-user account this tool exists to keep from
    /// tampering with its own capture history, no admin rights needed to
    /// delete or truncate those `.jsonl` files directly. World-readable
    /// (0o755 on the directory, 0o644 on each file via `DurableQueue`'s
    /// own `init`/`appendCapped`) rather than root-only, though: the
    /// host app reads `reportedLog()` to show what's been reported,
    /// which is an intentional design choice, not an oversight -- read
    /// access for the monitored user is wanted here, write access is
    /// not. Only the two System Extensions, which run as root, ever
    /// write to this directory.
    public static let privilegedDirectory = URL(
        fileURLWithPath: "/Library/Application Support/net.karst.sentry", isDirectory: true
    )

    /// Creates `privilegedDirectory` with the right permissions if it
    /// doesn't exist yet, and re-asserts them if it does. Only ever
    /// succeeds run as root -- both extensions call this on startup; the
    /// host app never does, since creating a directory under
    /// `/Library/Application Support` needs root it doesn't have (nor
    /// should it: it has no business writing here at all, only reading
    /// `reportedLog()`).
    public static func ensurePrivilegedDirectory() {
        let fm = FileManager.default
        if !fm.fileExists(atPath: privilegedDirectory.path) {
            try? fm.createDirectory(at: privilegedDirectory, withIntermediateDirectories: true)
        }
        try? fm.setAttributes([.posixPermissions: 0o755], ofItemAtPath: privilegedDirectory.path)
    }

    /// Written by `KarstSentryDNSProxy`, read and drained by
    /// `KarstSentryFilter`'s `ReportingTimer`.
    public static func dnsQueue() -> DurableQueue<DNSRecord> {
        DurableQueue(fileURL: privilegedDirectory.appendingPathComponent("dns-queue.jsonl"))
    }

    /// Written by `KarstSentryFilter`, read and drained by that same
    /// process's own `ReportingTimer`.
    public static func flowQueue() -> DurableQueue<FlowRecord> {
        DurableQueue(fileURL: privilegedDirectory.appendingPathComponent("flow-queue.jsonl"))
    }

    /// Written by `ReportingTimer`'s correlation pass, drained by
    /// `Uploader`.
    public static func uploadQueue() -> DurableQueue<VisitEvent> {
        DurableQueue(fileURL: privilegedDirectory.appendingPathComponent("upload-queue.jsonl"))
    }

    /// A bounded, rolling log of events `Uploader` has already
    /// successfully uploaded -- not a durable source of truth anything
    /// drains in order the way `uploadQueue` is, purely so
    /// `KarstSentryStatus` has something real to show in its "Recent
    /// activity" menu. Per the explicit design choice that the
    /// monitored user *can* see what's been reported here -- only the
    /// collector's own dashboard shows more than this log's cap.
    public static func reportedLog() -> DurableQueue<VisitEvent> {
        DurableQueue(fileURL: privilegedDirectory.appendingPathComponent("reported-log.jsonl"))
    }
}
