// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the karst-sentry contributors.

import Foundation
import Testing
@testable import SentryCore

struct DNSMessageTests {
    /// Hand-built query for "example.com", type A, class IN.
    static let queryPacket: [UInt8] = [
        0x12, 0x34, // ID
        0x01, 0x00, // flags: standard query, recursion desired
        0x00, 0x01, // QDCOUNT = 1
        0x00, 0x00, // ANCOUNT = 0
        0x00, 0x00, // NSCOUNT = 0
        0x00, 0x00, // ARCOUNT = 0
        // question: QNAME "example.com"
        0x07, 0x65, 0x78, 0x61, 0x6D, 0x70, 0x6C, 0x65, // "example"
        0x03, 0x63, 0x6F, 0x6D, // "com"
        0x00, // root
        0x00, 0x01, // QTYPE A
        0x00, 0x01, // QCLASS IN
    ]

    /// Same as `queryPacket` but with ANCOUNT set to 1 in the header,
    /// since this is a response carrying one answer -- `queryPacket`'s
    /// header has ANCOUNT = 0, which is correct for a query but would
    /// silently make the parser skip the answer section entirely if
    /// reused unchanged here.
    static let responseHeader: [UInt8] = {
        var header = Array(queryPacket[0..<12])
        header[7] = 0x01 // ANCOUNT = 1 (bytes 6-7 of the header)
        return header
    }()

    /// Response header + the same question + one answer RR, with the
    /// answer's NAME as a compression pointer back to the question's
    /// QNAME at offset 12.
    static let responsePacket: [UInt8] = responseHeader + queryPacket[12...] + [
        0xC0, 0x0C, // NAME: pointer to offset 12
        0x00, 0x01, // TYPE A
        0x00, 0x01, // CLASS IN
        0x00, 0x00, 0x00, 0x3C, // TTL 60
        0x00, 0x04, // RDLENGTH 4
        93, 184, 216, 34, // RDATA: 93.184.216.34
    ]

    @Test func parsesQuestionNameFromQuery() {
        let message = DNSMessage(packet: Data(Self.queryPacket))
        #expect(message?.qname == "example.com")
        #expect(message?.answerAddresses == [])
    }

    @Test func parsesAnswerAddressFromCompressedResponse() {
        let message = DNSMessage(packet: Data(Self.responsePacket))
        #expect(message?.qname == "example.com")
        #expect(message?.answerAddresses == ["93.184.216.34"])
    }

    @Test func tooShortPacketReturnsNil() {
        #expect(DNSMessage(packet: Data([0x00, 0x01])) == nil)
    }

    /// Response header + question + one AAAA answer RR for
    /// 2606:4700:0:0:0:0:6812:b07e -- a real Cloudflare-fronted address
    /// seen on real hardware (2026-12-22), chosen because its middle
    /// zero groups are exactly what RFC 5952 compresses to `::` and
    /// what the uncompressed formatter this test guards against got
    /// wrong.
    static let aaaaResponsePacket: [UInt8] = responseHeader + queryPacket[12...] + [
        0xC0, 0x0C, // NAME: pointer to offset 12
        0x00, 0x1C, // TYPE AAAA (28)
        0x00, 0x01, // CLASS IN
        0x00, 0x00, 0x00, 0x3C, // TTL 60
        0x00, 0x10, // RDLENGTH 16
        0x26, 0x06, 0x47, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x68, 0x12, 0xb0, 0x7e,
    ]

    @Test func parsesAAAAAnswerInRFC5952CanonicalForm() {
        let message = DNSMessage(packet: Data(Self.aaaaResponsePacket))
        #expect(message?.answerAddresses == ["2606:4700::6812:b07e"])
    }
}
