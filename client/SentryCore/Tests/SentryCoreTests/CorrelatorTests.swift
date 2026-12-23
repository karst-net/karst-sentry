// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the karst-sentry contributors.

import Foundation
import Testing
@testable import SentryCore

struct CorrelatorTests {
    @Test func resolvesFlowToMostRecentMatchingDomain() {
        let correlator = Correlator(matchWindow: 30)
        let now = Date()

        correlator.observe(DNSRecord(ts: now, qname: "example.com", resolvedIPs: ["93.184.216.34"]))

        let flow = FlowRecord(
            ts: now.addingTimeInterval(1), remoteIP: "93.184.216.34", port: 443, proto: "TCP", clientApp: nil,
            bytesIn: 100, bytesOut: 50, durationMS: 10
        )
        let event = correlator.resolve(flow)

        #expect(event.domain == "example.com")
        #expect(event.remoteIP == "93.184.216.34")
    }

    @Test func unmatchedFlowReportsNilDomainRatherThanGuessing() {
        let correlator = Correlator(matchWindow: 30)
        let flow = FlowRecord(
            ts: Date(), remoteIP: "203.0.113.9", port: 443, proto: "TCP", clientApp: nil,
            bytesIn: 1, bytesOut: 1, durationMS: 1
        )
        #expect(correlator.resolve(flow).domain == nil)
    }

    @Test func dnsRecordOutsideWindowIsNotUsed() {
        let correlator = Correlator(matchWindow: 30)
        let dnsTime = Date().addingTimeInterval(-60) // 60s ago, window is 30s
        correlator.observe(DNSRecord(ts: dnsTime, qname: "stale.example.com", resolvedIPs: ["198.51.100.1"]))

        let flow = FlowRecord(
            ts: Date(), remoteIP: "198.51.100.1", port: 443, proto: "TCP", clientApp: nil,
            bytesIn: 1, bytesOut: 1, durationMS: 1
        )
        #expect(correlator.resolve(flow).domain == nil)
    }

    @Test func picksMostRecentAnswerWhenMultipleMatch() {
        let correlator = Correlator(matchWindow: 30)
        let now = Date()
        correlator.observe(DNSRecord(ts: now, qname: "old.example.com", resolvedIPs: ["203.0.113.1"]))
        correlator.observe(DNSRecord(ts: now.addingTimeInterval(5), qname: "new.example.com", resolvedIPs: ["203.0.113.1"]))

        let flow = FlowRecord(
            ts: now.addingTimeInterval(6), remoteIP: "203.0.113.1", port: 443, proto: "TCP", clientApp: nil,
            bytesIn: 1, bytesOut: 1, durationMS: 1
        )
        #expect(correlator.resolve(flow).domain == "new.example.com")
    }

    /// Reproduces the real-hardware finding behind this type's own header
    /// comment: a long-lived flow (here, 75s -- an ordinary keep-alive
    /// connection's duration, not an extreme case) whose DNS answer came
    /// in immediately before it *opened*. Matching against `flow.ts`
    /// directly (close time) would put the DNS answer 75s in the past,
    /// well outside a 30s window, and wrongly report this as unresolved.
    @Test func longLivedFlowStillMatchesItsOwnOpenTimeDNSAnswer() {
        let correlator = Correlator(matchWindow: 30)
        let openTime = Date()
        correlator.observe(DNSRecord(ts: openTime, qname: "one.one.one.one", resolvedIPs: ["1.1.1.1"]))

        let flow = FlowRecord(
            ts: openTime.addingTimeInterval(75), remoteIP: "1.1.1.1", port: 443, proto: "TCP", clientApp: nil,
            bytesIn: 1000, bytesOut: 1000, durationMS: 75_000
        )
        #expect(correlator.resolve(flow).domain == "one.one.one.one")
    }

    /// The same shape, but the DNS answer is older than `matchWindow`
    /// even measured from the flow's *open* time -- should still report
    /// unresolved rather than reach for a stale answer.
    @Test func longLivedFlowWithDNSAnswerOutsideWindowOfItsOpenTimeIsUnmatched() {
        let correlator = Correlator(matchWindow: 30)
        let openTime = Date()
        correlator.observe(DNSRecord(ts: openTime.addingTimeInterval(-60), qname: "stale.example.com", resolvedIPs: ["198.51.100.2"]))

        let flow = FlowRecord(
            ts: openTime.addingTimeInterval(75), remoteIP: "198.51.100.2", port: 443, proto: "TCP", clientApp: nil,
            bytesIn: 1000, bytesOut: 1000, durationMS: 75_000
        )
        #expect(correlator.resolve(flow).domain == nil)
    }

    /// A flow whose duration exceeds `maxFlowDuration` entirely: its own
    /// DNS answer has already been pruned by the time it's resolved, by
    /// design -- retaining DNS history indefinitely for an unbounded
    /// connection isn't worth it, and this is reported as unresolved
    /// rather than attributed to what could be a long-stale answer.
    @Test func flowLongerThanMaxFlowDurationIsUnmatchedRatherThanUsingStaleHistory() {
        let correlator = Correlator(matchWindow: 30, maxFlowDuration: 60)
        let openTime = Date()
        correlator.observe(DNSRecord(ts: openTime, qname: "example.com", resolvedIPs: ["93.184.216.34"]))

        // Some unrelated, later DNS traffic moves the correlator's
        // horizon far enough forward for the above to actually get
        // pruned (advance() only prunes relative to the newest
        // timestamp seen so far, not to the flow being resolved).
        correlator.observe(DNSRecord(ts: openTime.addingTimeInterval(200), qname: "unrelated.example", resolvedIPs: ["10.0.0.1"]))

        let flow = FlowRecord(
            ts: openTime.addingTimeInterval(200), remoteIP: "93.184.216.34", port: 443, proto: "TCP", clientApp: nil,
            bytesIn: 1000, bytesOut: 1000, durationMS: 200_000
        )
        #expect(correlator.resolve(flow).domain == nil)
    }
}
