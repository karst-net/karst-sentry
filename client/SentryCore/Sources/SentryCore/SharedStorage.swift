// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the karst-sentry contributors.

import Foundation

/// The on-disk queues that connect the DNS proxy extension, the filter
/// extension, and the reporting pass that correlates and uploads them --
/// see docs/ARCHITECTURE.md.
public enum SharedStorage {
    /// Root-owned, not the App Group container: found on real hardware
    /// (2026-12-21) that `containerURL(appGroup:)` resolves under the
    /// console user's own home directory -- fully writable there by the
    /// very standard-user account this tool exists to keep from
    /// tampering with its own capture history, no admin rights needed to
    /// delete or truncate those `.jsonl` files directly.
    ///
    /// Root-only, too (0o700 on the directory, 0o600 on each file via
    /// `DurableQueue`): these files hold every DNS query and flow on the
    /// device, for every account that uses it, so world-readable meant
    /// any local account could read every other account's browsing
    /// history (review of 2026-12-24). The only readers and writers are
    /// the two System Extensions and `KarstSentryReporter`, all root.
    /// It used to be 0o755/0o644 so the host app could show a
    /// "Recent activity" list from a `reportedLog` queue here, but the
    /// host app stopped showing that, so nothing unprivileged has any
    /// reason to read this directory any more.
    public static let privilegedDirectory = URL(
        fileURLWithPath: "/Library/Application Support/net.karst.sentry", isDirectory: true
    )

    /// Creates `privilegedDirectory` with the right permissions if it
    /// doesn't exist yet, and re-asserts them if it does (so a device
    /// that ran an earlier, 0o755 build is tightened on upgrade). Only
    /// ever succeeds run as root -- both extensions call this on
    /// startup; the host app never does, and has no business in this
    /// directory at all.
    public static func ensurePrivilegedDirectory() {
        ensureRootOnlyDirectory(privilegedDirectory)
    }

    /// `ensurePrivilegedDirectory`'s body, taking the directory so tests
    /// can run it against a temporary one.
    static func ensureRootOnlyDirectory(_ directory: URL) {
        let fm = FileManager.default
        if !fm.fileExists(atPath: directory.path) {
            try? fm.createDirectory(
                at: directory, withIntermediateDirectories: true,
                attributes: [.posixPermissions: 0o700]
            )
        }
        try? fm.setAttributes([.posixPermissions: 0o700], ofItemAtPath: directory.path)
    }

    // One shared instance per file, not a fresh `DurableQueue` on every
    // call -- found on real hardware (2026-12-22): `FilterDataProvider`
    // and `ReportingTimer` both run in the same `KarstSentryFilter`
    // process and both call `flowQueue()`, but a fresh instance each
    // time meant each held its own, uncoordinated `NSLock` over the same
    // file -- the lock existed, but it never actually excluded the other
    // caller, since they were two different locks. `static let`
    // properties on an enum are themselves lazily initialized exactly
    // once, thread-safe, by Swift's own runtime -- no extra
    // synchronization needed to make this the single shared instance
    // every caller in this process gets back.
    private static let dnsQueueInstance = DurableQueue<DNSRecord>(
        fileURL: privilegedDirectory.appendingPathComponent("dns-queue.jsonl")
    )
    private static let flowQueueInstance = DurableQueue<FlowRecord>(
        fileURL: privilegedDirectory.appendingPathComponent("flow-queue.jsonl")
    )
    private static let uploadQueueInstance = DurableQueue<VisitEvent>(
        fileURL: privilegedDirectory.appendingPathComponent("upload-queue.jsonl")
    )

    /// Written by `KarstSentryDNSProxy`, read and drained by
    /// `KarstSentryFilter`'s `ReportingTimer`. Those are two different
    /// OS processes -- this instance being shared only helps callers
    /// within the same process; see `DurableQueue`'s own doc comment for
    /// why cross-process callers were never covered by its `lock` to
    /// begin with.
    public static func dnsQueue() -> DurableQueue<DNSRecord> { dnsQueueInstance }

    /// Written by `KarstSentryFilter`, read and drained by that same
    /// process's own `ReportingTimer` -- the same-process case this
    /// instance being shared actually fixes.
    public static func flowQueue() -> DurableQueue<FlowRecord> { flowQueueInstance }

    /// Written by `ReportingTimer`'s correlation pass, drained by
    /// `Uploader` -- also both within `KarstSentryFilter`.
    public static func uploadQueue() -> DurableQueue<VisitEvent> { uploadQueueInstance }
}
