// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the karst-sentry contributors.

import Foundation

/// Joins flow records from the filter extension to DNS records from the
/// DNS proxy extension, so what leaves the device is a readable visit
/// (domain, not just an IP) rather than two separate raw streams the
/// collector would have to reconstruct.
///
/// Both extensions run as separate OS-managed processes but share one
/// `Correlator` instance only if they're wired through the same shared
/// state (e.g. a shared App Group container polled by both, or an XPC
/// call between them) -- `Correlator` itself is transport-agnostic: feed
/// it DNS records as they're observed, then ask it to resolve each flow
/// as it closes.
public final class Correlator: @unchecked Sendable {
    private let window: TimeInterval
    private let lock = NSLock()
    private var recent: [DNSRecord] = []

    /// - Parameter window: how far back from a flow's start time to look
    ///   for a DNS answer naming its remote IP. 30s covers the common case
    ///   (resolve, then connect almost immediately) without accumulating
    ///   unbounded history.
    public init(window: TimeInterval = 30) {
        self.window = window
    }

    /// Record a DNS answer so later flows to its resolved IPs can be
    /// attributed to `record.qname`.
    public func observe(_ record: DNSRecord) {
        lock.lock()
        defer { lock.unlock() }
        recent.append(record)
        prune(before: record.ts.addingTimeInterval(-window))
    }

    /// Resolve a closed flow to a `VisitEvent`, with `domain` set to the
    /// most recent matching DNS answer's `qname`, or `nil` if none of the
    /// DNS records observed in the window named this IP -- reported
    /// honestly as unresolved rather than guessed.
    public func resolve(_ flow: FlowRecord) -> VisitEvent {
        lock.lock()
        defer { lock.unlock() }
        prune(before: flow.ts.addingTimeInterval(-window))

        let domain = recent
            .filter { $0.resolvedIPs.contains(flow.remoteIP) && $0.ts <= flow.ts }
            .max(by: { $0.ts < $1.ts })?
            .qname

        return VisitEvent(flow: flow, domain: domain)
    }

    private func prune(before cutoff: Date) {
        recent.removeAll { $0.ts < cutoff }
    }
}
