// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the karst-sentry contributors.

import Foundation
import Testing
@testable import SentryCore

struct CorrelatorTests {
    @Test func resolvesFlowToMostRecentMatchingDomain() {
        let correlator = Correlator(window: 30)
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
        let correlator = Correlator(window: 30)
        let flow = FlowRecord(
            ts: Date(), remoteIP: "203.0.113.9", port: 443, proto: "TCP", clientApp: nil,
            bytesIn: 1, bytesOut: 1, durationMS: 1
        )
        #expect(correlator.resolve(flow).domain == nil)
    }

    @Test func dnsRecordOutsideWindowIsNotUsed() {
        let correlator = Correlator(window: 30)
        let dnsTime = Date().addingTimeInterval(-60) // 60s ago, window is 30s
        correlator.observe(DNSRecord(ts: dnsTime, qname: "stale.example.com", resolvedIPs: ["198.51.100.1"]))

        let flow = FlowRecord(
            ts: Date(), remoteIP: "198.51.100.1", port: 443, proto: "TCP", clientApp: nil,
            bytesIn: 1, bytesOut: 1, durationMS: 1
        )
        #expect(correlator.resolve(flow).domain == nil)
    }

    @Test func picksMostRecentAnswerWhenMultipleMatch() {
        let correlator = Correlator(window: 30)
        let now = Date()
        correlator.observe(DNSRecord(ts: now, qname: "old.example.com", resolvedIPs: ["203.0.113.1"]))
        correlator.observe(DNSRecord(ts: now.addingTimeInterval(5), qname: "new.example.com", resolvedIPs: ["203.0.113.1"]))

        let flow = FlowRecord(
            ts: now.addingTimeInterval(6), remoteIP: "203.0.113.1", port: 443, proto: "TCP", clientApp: nil,
            bytesIn: 1, bytesOut: 1, durationMS: 1
        )
        #expect(correlator.resolve(flow).domain == "new.example.com")
    }
}
