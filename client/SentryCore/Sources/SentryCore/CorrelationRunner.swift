// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the karst-sentry contributors.

/// Drains the DNS and flow queues the two extensions write to, correlates
/// them, and appends the result to the upload queue. Driven by a
/// periodic timer in `KarstSentryFilter`'s own `ReportingTimer` -- moved
/// there from the main app (found on real hardware, 2026-12-21: running
/// this from a standard-user-level process left its queues, and the
/// ability to pause reporting, inside that same standard user's own
/// reach) -- see docs/ARCHITECTURE.md.
public final class CorrelationRunner {
    private let dnsQueue: DurableQueue<DNSRecord>
    private let flowQueue: DurableQueue<FlowRecord>
    private let uploadQueue: DurableQueue<VisitEvent>
    private let correlator: Correlator

    public init(
        dnsQueue: DurableQueue<DNSRecord>,
        flowQueue: DurableQueue<FlowRecord>,
        uploadQueue: DurableQueue<VisitEvent>,
        correlator: Correlator = Correlator()
    ) {
        self.dnsQueue = dnsQueue
        self.flowQueue = flowQueue
        self.uploadQueue = uploadQueue
        self.correlator = correlator
    }

    /// Returns the number of flows correlated and appended to the upload
    /// queue. Safe to call repeatedly; an empty pass is a no-op.
    @discardableResult
    public func run() throws -> Int {
        let dnsRecords = try dnsQueue.pending()
        for record in dnsRecords {
            correlator.observe(record)
        }

        let flows = try flowQueue.pending()
        for flow in flows {
            try uploadQueue.append(correlator.resolve(flow))
        }

        // Safe to drop both queues' contents now: the correlator already
        // retains whatever DNS history falls inside its own matching
        // window (see Correlator), independent of these on-disk queues,
        // which exist only to hand observations across the process
        // boundary, not as the durable record of DNS history.
        try flowQueue.removeFirst(flows.count)
        try dnsQueue.removeFirst(dnsRecords.count)

        return flows.count
    }
}

/// See `Uploader`'s identical conformance and comment -- same reasoning,
/// same reason it's needed (capturing this into `ReportingTimer`'s
/// `Task { }` under Swift 6 strict concurrency).
extension CorrelationRunner: @unchecked Sendable {}
