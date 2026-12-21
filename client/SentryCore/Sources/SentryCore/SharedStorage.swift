// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the karst-sentry contributors.

import Foundation

/// The three on-disk queues that connect the DNS proxy extension, the
/// filter extension, and the main app -- see docs/ARCHITECTURE.md for why
/// these are files in a shared App Group container rather than an
/// in-memory object. `appGroup` must exactly match the App Group
/// identifier configured in all three targets' entitlements.
public enum SharedStorage {
    public static func containerURL(appGroup: String) -> URL? {
        FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: appGroup)
    }

    /// Written by `KarstSentryDNSProxy`, read and drained by the main app.
    public static func dnsQueue(appGroup: String) -> DurableQueue<DNSRecord>? {
        containerURL(appGroup: appGroup).map {
            DurableQueue(fileURL: $0.appendingPathComponent("dns-queue.jsonl"))
        }
    }

    /// Written by `KarstSentryFilter`, read and drained by the main app.
    public static func flowQueue(appGroup: String) -> DurableQueue<FlowRecord>? {
        containerURL(appGroup: appGroup).map {
            DurableQueue(fileURL: $0.appendingPathComponent("flow-queue.jsonl"))
        }
    }

    /// Written by the main app's correlation pass, drained by `Uploader`.
    public static func uploadQueue(appGroup: String) -> DurableQueue<VisitEvent>? {
        containerURL(appGroup: appGroup).map {
            DurableQueue(fileURL: $0.appendingPathComponent("upload-queue.jsonl"))
        }
    }
}
