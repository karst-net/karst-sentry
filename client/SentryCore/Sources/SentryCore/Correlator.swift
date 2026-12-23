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
    private let matchWindow: TimeInterval
    private let retention: TimeInterval
    private let lock = NSLock()
    private var recent: [DNSRecord] = []
    private var horizon: Date = .distantPast

    /// - Parameters:
    ///   - matchWindow: how much slack to allow between a DNS answer and
    ///     the *moment a flow actually opened* -- not when it closed, see
    ///     `resolve` below. This isn't just ordinary connect latency: the
    ///     OS's own resolver caches an answer for its TTL and serves many
    ///     independent, short-lived connections from that cache without
    ///     ever issuing a fresh query `KarstSentryDNSProxy` would see --
    ///     found on real hardware (2026-12-23) that plenty of short flows
    ///     (tens of ms) to common infrastructure IPs still came back
    ///     unresolved even after fixing the open-vs-close-time bug below,
    ///     because their own particular connection opened well outside a
    ///     30s window of the one, much earlier, cached DNS query behind
    ///     it. 300s matches a common real-world DNS TTL (5 minutes,
    ///     Cloudflare's and Google's own default among others) rather
    ///     than an arbitrary round number.
    ///   - maxFlowDuration: how far back from the newest timestamp seen
    ///     so far (a DNS answer or a flow's own close time) to keep DNS
    ///     history around at all, so a flow still open while `observe`
    ///     prunes doesn't lose the DNS answer it'll need once it finally
    ///     closes and gets resolved. Found on real hardware (2026-12-23),
    ///     diagnosing a report that was almost entirely bare IP addresses
    ///     instead of domains (~99% of ~164k events): `FlowRecord.ts` is
    ///     stamped at flow *close*, not open (see that type's own doc
    ///     comment), so matching a DNS answer against it directly, as
    ///     this used to, only ever worked for flows that closed almost
    ///     immediately after opening. Real traffic routinely stays open
    ///     far longer than the old 30s window -- keep-alive HTTP/2,
    ///     WebSockets, streaming -- so the overwhelming majority of real
    ///     flows never had a chance to match, confirmed on the collector's
    ///     own data: requests to the same remote IP (e.g. 1.1.1.1) came
    ///     back domain-resolved when short-lived (~30ms) and bare-IP when
    ///     long-lived (~75s), even though both used the exact same single
    ///     DNS answer. 900s (15 minutes) covers the large majority of
    ///     real flow durations without retaining DNS history indefinitely
    ///     for the rare multi-hour connection, which will still correctly
    ///     report as unresolved rather than attributed to a possibly
    ///     long-stale answer.
    public init(matchWindow: TimeInterval = 300, maxFlowDuration: TimeInterval = 900) {
        self.matchWindow = matchWindow
        self.retention = maxFlowDuration + matchWindow
    }

    /// Record a DNS answer so later flows to its resolved IPs can be
    /// attributed to `record.qname`.
    public func observe(_ record: DNSRecord) {
        lock.lock()
        defer { lock.unlock() }
        recent.append(record)
        advance(to: record.ts)
    }

    /// Resolve a closed flow to a `VisitEvent`, with `domain` set to the
    /// most recent matching DNS answer's `qname`, or `nil` if none of the
    /// DNS records retained named this IP within `matchWindow` of the
    /// flow's own *open* time -- reported honestly as unresolved rather
    /// than guessed.
    ///
    /// Matches against `flow.ts - flow.durationMS`, not `flow.ts` itself:
    /// `flow.ts` is when the flow *closed* (see `FlowRecord`'s own doc
    /// comment), but the DNS lookup that led to it happened at *open*
    /// time -- using the close time directly, as this used to, meant any
    /// flow lasting longer than `matchWindow` could never match its own,
    /// perfectly valid, DNS answer. See this type's own header comment
    /// for how real hardware exposed that.
    public func resolve(_ flow: FlowRecord) -> VisitEvent {
        lock.lock()
        defer { lock.unlock() }
        advance(to: flow.ts)

        let openTime = flow.ts.addingTimeInterval(-Double(flow.durationMS) / 1000)
        let domain = recent
            .filter {
                $0.resolvedIPs.contains(flow.remoteIP)
                    && $0.ts <= openTime
                    && openTime.timeIntervalSince($0.ts) <= matchWindow
            }
            .max(by: { $0.ts < $1.ts })?
            .qname

        return VisitEvent(flow: flow, domain: domain)
    }

    /// Moves `horizon` forward to `ts` and prunes DNS history older than
    /// `retention` behind it -- anchored to the newest timestamp seen so
    /// far across *either* DNS answers or resolved flows' close times,
    /// not to whichever flow happens to be resolved right now. Needed
    /// because `CorrelationRunner` resolves flows in ascending close-time
    /// order: a short flow that closes early must not prune DNS history a
    /// later, much longer-running flow (which opened earlier but closes
    /// later) will still need once it finally closes.
    private func advance(to ts: Date) {
        guard ts > horizon else { return }
        horizon = ts
        prune(before: horizon.addingTimeInterval(-retention))
    }

    private func prune(before cutoff: Date) {
        recent.removeAll { $0.ts < cutoff }
    }
}
