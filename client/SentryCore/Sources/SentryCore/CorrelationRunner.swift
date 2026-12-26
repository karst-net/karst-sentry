// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the karst-sentry contributors.

/// Drains the DNS and flow queues the two extensions write to, correlates
/// them, and appends the result to the upload queue. Driven by a
/// periodic timer in `KarstSentryFilter`'s own `CorrelationTimer` --
/// moved there from the main app (found on real hardware, 2026-12-21:
/// running this from a standard-user-level process left its queues, and
/// the ability to pause reporting, inside that same standard user's own
/// reach) -- see docs/ARCHITECTURE.md. The upload queue this appends to
/// is drained by a separate process entirely, `net.karst.sentry.reporter`
/// (see `Uploader`'s own doc comment for why).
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
    /// queue (fewer than were drained if a full upload queue refused
    /// some). Safe to call repeatedly; an empty pass is a no-op.
    ///
    /// Found on real hardware (2026-12-21/22): flows uploaded fine but
    /// never once had a domain attached, even ones well within
    /// `Correlator`'s own 30s matching window. Root cause -- observing
    /// every DNS record in the batch before resolving any flow (this
    /// method's previous shape) lets `Correlator.observe()`'s own
    /// pruning, which trims relative to whatever record it was just
    /// given, discard an early flow's matching DNS answer long before
    /// that flow gets resolved, once a batch (built up over this timer's
    /// 300s interval, per `ReportingTimer`) spans more than 30s of
    /// ordinary background DNS traffic -- which it always does. Merging
    /// both queues in timestamp order, and only resolving a flow once
    /// every DNS record at or before it has been observed, replays them
    /// as the single live stream `Correlator` is designed for, instead
    /// of two batches concatenated. Both queues are themselves already
    /// chronological (each extension appends as events happen), so a
    /// merge is enough -- no need to sort.
    @discardableResult
    public func run() throws -> Int {
        let dnsRecords = try dnsQueue.pending()
        let flows = try flowQueue.pending()

        var dnsIndex = 0
        var appended = 0
        for flow in flows {
            while dnsIndex < dnsRecords.count && dnsRecords[dnsIndex].ts <= flow.ts {
                correlator.observe(dnsRecords[dnsIndex])
                dnsIndex += 1
            }
            // A full upload queue (the collector unreachable for a long
            // time) refuses this event, and `DurableQueue` logs it. Carry
            // on regardless: throwing here would leave both input queues
            // undrained, so every later run would re-append this batch's
            // earlier events as duplicates and the input queues would
            // fill up behind it too.
            do {
                try uploadQueue.append(correlator.resolve(flow))
                appended += 1
            } catch DurableQueueError.full {
                continue
            }
        }
        // Any DNS records after the last flow in this batch: not needed
        // to resolve anything here, but still observed so they're
        // available, inside the correlator's own retained history, to
        // whatever flow shows up in a future run().
        while dnsIndex < dnsRecords.count {
            correlator.observe(dnsRecords[dnsIndex])
            dnsIndex += 1
        }

        // Safe to drop both queues' contents now: the correlator already
        // retains whatever DNS history falls inside its own matching
        // window (see Correlator), independent of these on-disk queues,
        // which exist only to hand observations across the process
        // boundary, not as the durable record of DNS history.
        try flowQueue.removeFirst(flows.count)
        try dnsQueue.removeFirst(dnsRecords.count)

        return appended
    }
}

/// See `Uploader`'s identical conformance and comment -- same reasoning,
/// same reason it's needed (capturing this into `ReportingTimer`'s
/// `Task { }` under Swift 6 strict concurrency).
extension CorrelationRunner: @unchecked Sendable {}
