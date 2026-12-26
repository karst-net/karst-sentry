// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the karst-sentry contributors.

import Foundation
import Testing
@testable import SentryCore

struct DNSQueryRouterTests {
    static let t0 = Date(timeIntervalSince1970: 1_000_000)

    /// A one-question query for `name`, type `qtype`, class IN.
    static func query(id: UInt16, name: String, qtype: UInt16 = 1) -> Data {
        var bytes: [UInt8] = [
            UInt8(id >> 8), UInt8(id & 0xFF),
            0x01, 0x00, // flags: standard query, recursion desired
            0x00, 0x01, // QDCOUNT = 1
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // AN/NS/AR = 0
        ]
        for label in name.split(separator: ".") {
            bytes.append(UInt8(label.utf8.count))
            bytes.append(contentsOf: label.utf8)
        }
        bytes.append(0)
        bytes += [UInt8(qtype >> 8), UInt8(qtype & 0xFF), 0x00, 0x01]
        return Data(bytes)
    }

    /// The answer a resolver would send to `query(id:name:qtype:)`: same
    /// ID and question, QR set, one A record for 192.0.2.1.
    static func response(id: UInt16, name: String, qtype: UInt16 = 1) -> Data {
        var bytes = [UInt8](query(id: id, name: name, qtype: qtype))
        bytes[2] = 0x81 // QR + RD
        bytes[3] = 0x80 // RA
        bytes[7] = 0x01 // ANCOUNT = 1
        bytes += [
            0xC0, 0x0C, // NAME: pointer to the question's QNAME
            0x00, 0x01, 0x00, 0x01, // TYPE A, CLASS IN
            0x00, 0x00, 0x00, 0x3C, // TTL 60
            0x00, 0x04, 192, 0, 2, 1,
        ]
        return Data(bytes)
    }

    static func id(of packet: Data) -> UInt16 {
        UInt16(packet[packet.startIndex]) << 8 | UInt16(packet[packet.startIndex + 1])
    }

    /// A generator that hands out `ids` in order, then repeats the last.
    final class FixedIDs: @unchecked Sendable {
        private var ids: [UInt16]
        init(_ ids: [UInt16]) { self.ids = ids }
        func next() -> UInt16 { ids.count > 1 ? ids.removeFirst() : ids[0] }
    }

    @Test func routesAnswerBackWithTheClientsOriginalID() throws {
        let ids = FixedIDs([0xBEEF])
        var router = DNSQueryRouter<String>(timeout: 10, randomID: ids.next)

        let outgoingRouted = router.route(query: Self.query(id: 0x1234, name: "example.com"), from: "flow-a", now: Self.t0)
        let outgoing = try #require(outgoingRouted)
        #expect(Self.id(of: outgoing) == 0xBEEF)

        let result = router.match(response: Self.response(id: 0xBEEF, name: "example.com"), now: Self.t0)
        let match = try result.get()
        #expect(match.token == "flow-a")
        #expect(Self.id(of: match.response) == 0x1234)
        #expect(DNSMessage(packet: match.response)?.answerAddresses == ["192.0.2.1"])
        #expect(router.isEmpty)
    }

    @Test func defaultIDsAreNotSequential() throws {
        var router = DNSQueryRouter<Int>(timeout: 10)
        var assigned: [UInt16] = []
        for i in 0..<64 {
            let outgoingRouted = router.route(query: Self.query(id: 0, name: "n\(i).example"), from: i, now: Self.t0)
            let outgoing = try #require(outgoingRouted)
            assigned.append(Self.id(of: outgoing))
        }
        #expect(Set(assigned).count == assigned.count)
        let steps = zip(assigned, assigned.dropFirst()).filter { $1 == $0 &+ 1 }.count
        // Sequential allocation would make all 63 steps +1; random IDs
        // make even one such step a 1-in-65,536 event.
        #expect(steps < 4)
    }

    @Test func collidingRandomDrawStillGetsAFreeID() throws {
        let ids = FixedIDs([7])
        var router = DNSQueryRouter<String>(timeout: 10, randomID: ids.next)
        let firstRouted = router.route(query: Self.query(id: 1, name: "a.example"), from: "a", now: Self.t0)
        let first = try #require(firstRouted)
        let secondRouted = router.route(query: Self.query(id: 1, name: "b.example"), from: "b", now: Self.t0)
        let second = try #require(secondRouted)
        #expect(Self.id(of: first) == 7)
        #expect(Self.id(of: second) != 7)
        #expect(router.pendingCount == 2)
    }

    @Test func responseNamingAnotherQuestionIsRejectedAndTheRealAnswerStillRoutes() throws {
        let ids = FixedIDs([42])
        var router = DNSQueryRouter<String>(timeout: 10, randomID: ids.next)
        let routed = router.route(query: Self.query(id: 9, name: "bank.example"), from: "flow", now: Self.t0)
        #expect(routed != nil)

        let forged = router.match(response: Self.response(id: 42, name: "evil.example"), now: Self.t0)
        #expect(forged.failureValue == .questionMismatch)
        #expect(router.pendingCount == 1)

        let real = try router.match(response: Self.response(id: 42, name: "bank.example"), now: Self.t0).get()
        #expect(real.token == "flow")
    }

    @Test func responseForAnotherTypeIsRejected() throws {
        let ids = FixedIDs([42])
        var router = DNSQueryRouter<String>(timeout: 10, randomID: ids.next)
        let routed = router.route(query: Self.query(id: 9, name: "example.com", qtype: 1), from: "flow", now: Self.t0)
        #expect(routed != nil)
        let result = router.match(response: Self.response(id: 42, name: "example.com", qtype: 28), now: Self.t0)
        #expect(result.failureValue == .questionMismatch)
    }

    @Test func nameComparisonIgnoresLetterCase() throws {
        let ids = FixedIDs([42])
        var router = DNSQueryRouter<String>(timeout: 10, randomID: ids.next)
        let routed = router.route(query: Self.query(id: 9, name: "Example.COM"), from: "flow", now: Self.t0)
        #expect(routed != nil)
        let match = try router.match(response: Self.response(id: 42, name: "eXAMPLE.com"), now: Self.t0).get()
        #expect(match.token == "flow")
    }

    @Test func unknownIDAndEchoedQueryAreRejected() throws {
        let ids = FixedIDs([42])
        var router = DNSQueryRouter<String>(timeout: 10, randomID: ids.next)
        let outgoingRouted = router.route(query: Self.query(id: 9, name: "example.com"), from: "flow", now: Self.t0)
        let outgoing = try #require(outgoingRouted)

        let wrongID = router.match(response: Self.response(id: 43, name: "example.com"), now: Self.t0)
        let echoedQuery = router.match(response: outgoing, now: Self.t0)
        let tooShort = router.match(response: Data([0, 42, 0x81]), now: Self.t0)
        #expect(wrongID.failureValue == .unknownID)
        #expect(echoedQuery.failureValue == .notAResponse)
        #expect(tooShort.failureValue == .malformed)
        #expect(router.pendingCount == 1)
    }

    @Test func expiredQueryNoLongerMatches() throws {
        let ids = FixedIDs([42])
        var router = DNSQueryRouter<String>(timeout: 10, randomID: ids.next)
        let routed = router.route(query: Self.query(id: 9, name: "example.com"), from: "flow", now: Self.t0)
        #expect(routed != nil)
        let late = router.match(response: Self.response(id: 42, name: "example.com"), now: Self.t0.addingTimeInterval(11))
        #expect(late.failureValue == .unknownID)
        #expect(router.isEmpty)
    }

    @Test func pruneFreesExpiredIDs() throws {
        var router = DNSQueryRouter<String>(timeout: 10)
        let routed = router.route(query: Self.query(id: 9, name: "example.com"), from: "flow", now: Self.t0)
        #expect(routed != nil)
        router.pruneExpired(now: Self.t0.addingTimeInterval(5))
        #expect(router.pendingCount == 1)
        router.pruneExpired(now: Self.t0.addingTimeInterval(10))
        #expect(router.isEmpty)
    }

    @Test func queryWithoutASingleQuestionIsNotRouted() {
        var router = DNSQueryRouter<String>(timeout: 10)
        var bytes = [UInt8](Self.query(id: 9, name: "example.com"))
        bytes[5] = 0x00 // QDCOUNT = 0
        let noQuestion = router.route(query: Data(bytes), from: "flow", now: Self.t0)
        bytes[5] = 0x01
        let truncated = router.route(query: Data(bytes.prefix(14)), from: "flow", now: Self.t0)
        #expect(noQuestion == nil)
        #expect(truncated == nil)
        #expect(router.isEmpty)
        #expect(router.queriesRouted == 0)
    }

    @Test func routesQueriesHandedOverAsDataSlices() throws {
        let ids = FixedIDs([42])
        var router = DNSQueryRouter<String>(timeout: 10, randomID: ids.next)
        let padded = Data([0xFF, 0xFF]) + Self.query(id: 9, name: "example.com")
        let slice = padded[2...]
        let outgoingRouted = router.route(query: slice, from: "flow", now: Self.t0)
        let outgoing = try #require(outgoingRouted)
        #expect(Self.id(of: outgoing) == 42)
        let responseSlice = (Data([0xFF]) + Self.response(id: 42, name: "example.com"))[1...]
        let match = try router.match(response: responseSlice, now: Self.t0).get()
        #expect(Self.id(of: match.response) == 9)
    }

    @Test func rotationPolicyRotatesOnCountOrAge() {
        let policy = DNSConnectionRotationPolicy(maxQueries: 50, maxAge: 30)
        #expect(!policy.shouldRotate(queriesRouted: 49, createdAt: Self.t0, now: Self.t0.addingTimeInterval(29)))
        #expect(policy.shouldRotate(queriesRouted: 50, createdAt: Self.t0, now: Self.t0))
        #expect(policy.shouldRotate(queriesRouted: 1, createdAt: Self.t0, now: Self.t0.addingTimeInterval(30)))
    }
}

extension Result {
    var failureValue: Failure? {
        if case .failure(let failure) = self { return failure }
        return nil
    }
}
