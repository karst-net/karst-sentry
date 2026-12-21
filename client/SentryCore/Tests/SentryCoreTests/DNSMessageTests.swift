// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the karst-sentry contributors.

import XCTest
@testable import SentryCore

final class DNSMessageTests: XCTestCase {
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

    /// Same query plus one answer RR, with the answer's NAME as a
    /// compression pointer back to the question's QNAME at offset 12.
    static let responsePacket: [UInt8] = queryPacket + [
        0xC0, 0x0C, // NAME: pointer to offset 12
        0x00, 0x01, // TYPE A
        0x00, 0x01, // CLASS IN
        0x00, 0x00, 0x00, 0x3C, // TTL 60
        0x00, 0x04, // RDLENGTH 4
        93, 184, 216, 34, // RDATA: 93.184.216.34
    ]

    func testParsesQuestionNameFromQuery() {
        let message = DNSMessage(packet: Data(Self.queryPacket))
        XCTAssertEqual(message?.qname, "example.com")
        XCTAssertEqual(message?.answerAddresses, [])
    }

    func testParsesAnswerAddressFromCompressedResponse() {
        let message = DNSMessage(packet: Data(Self.responsePacket))
        XCTAssertEqual(message?.qname, "example.com")
        XCTAssertEqual(message?.answerAddresses, ["93.184.216.34"])
    }

    func testTooShortPacketReturnsNil() {
        XCTAssertNil(DNSMessage(packet: Data([0x00, 0x01])))
    }
}
