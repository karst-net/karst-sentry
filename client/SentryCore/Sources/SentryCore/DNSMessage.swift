// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the karst-sentry contributors.

import Foundation
#if canImport(Darwin)
import Darwin
#else
import Glibc
#endif

/// A minimal DNS message parser (RFC 1035 §4.1), covering exactly what
/// the DNS proxy extension needs: the queried name, and any A/AAAA
/// addresses in a response's answer section. Deliberately not a full
/// resolver or validator -- it does not need to be, since this proxy
/// forwards the real bytes to the real upstream resolver unmodified and
/// only *observes* them for correlation.
///
/// This lives in SentryCore (not the extension target) specifically so
/// it's plain Foundation code, unit-testable without Xcode or a Mac.
public struct DNSMessage {
    /// The message header's 16-bit ID (RFC 1035 §4.1.1) -- a resolver's
    /// response carries the same ID as the query it answers, which is
    /// what lets a single shared upstream connection, multiplexing many
    /// concurrent flows' queries, match each response back to the flow
    /// that sent it.
    public let transactionID: UInt16
    /// The question section's name, if the message has exactly one
    /// question (the overwhelmingly common case for both queries and the
    /// matching response).
    public let qname: String?
    /// Every A (type 1) and AAAA (type 28) address in the answer section.
    public let answerAddresses: [String]

    public init?(packet: Data) {
        let bytes = [UInt8](packet)
        guard bytes.count >= 12 else { return nil }

        self.transactionID = UInt16(bytes[0]) << 8 | UInt16(bytes[1])

        let qdcount = Int(bytes[4]) << 8 | Int(bytes[5])
        let ancount = Int(bytes[6]) << 8 | Int(bytes[7])

        var offset = 12
        var name: String?
        if qdcount >= 1 {
            guard let (qn, next) = Self.readName(bytes, at: offset) else { return nil }
            name = qn
            offset = next
            offset += 4 // QTYPE + QCLASS
        }
        self.qname = name

        var addresses: [String] = []
        var remainingAnswers = ancount
        while remainingAnswers > 0, offset < bytes.count {
            guard let (_, afterName) = Self.readName(bytes, at: offset) else { break }
            offset = afterName
            guard offset + 10 <= bytes.count else { break }

            let type = Int(bytes[offset]) << 8 | Int(bytes[offset + 1])
            let rdlength = Int(bytes[offset + 8]) << 8 | Int(bytes[offset + 9])
            offset += 10

            guard offset + rdlength <= bytes.count else { break }
            let rdata = bytes[offset..<(offset + rdlength)]

            switch type {
            case 1 where rdlength == 4: // A
                addresses.append(rdata.map(String.init).joined(separator: "."))
            case 28 where rdlength == 16: // AAAA
                addresses.append(Self.formatIPv6(Array(rdata)))
            default:
                break
            }

            offset += rdlength
            remainingAnswers -= 1
        }
        self.answerAddresses = addresses
    }

    /// Reads a (possibly compressed) domain name starting at `offset`.
    /// Returns the decoded name and the offset immediately following the
    /// name's encoding *at the call site* (i.e. after a pointer, not
    /// inside the jumped-to location) -- callers resume parsing fields
    /// after the name from the second element, per RFC 1035 §4.1.4.
    private static func readName(_ bytes: [UInt8], at start: Int) -> (String, Int)? {
        guard let (labels, next) = readLabels(bytes, at: start) else { return nil }
        let name = labels.map { String(decoding: $0, as: UTF8.self) }.joined(separator: ".")
        return (name, next)
    }

    /// Same walk as `readName`, but returning each label's raw bytes
    /// instead of a dot-joined string, for callers that need to compare
    /// names exactly (`DNSQuestion`): a label can itself contain a `.`
    /// byte, so two different names can join to the same string.
    static func readLabels(_ bytes: [UInt8], at start: Int) -> ([[UInt8]], Int)? {
        var labels: [[UInt8]] = []
        var offset = start
        var afterFirstPointer: Int?
        var hops = 0

        while offset < bytes.count {
            hops += 1
            if hops > 128 { return nil } // guard against a pointer loop

            let length = Int(bytes[offset])
            if length == 0 {
                offset += 1
                if afterFirstPointer == nil { afterFirstPointer = offset }
                break
            }
            if length & 0xC0 == 0xC0 {
                guard offset + 1 < bytes.count else { return nil }
                let pointer = (length & 0x3F) << 8 | Int(bytes[offset + 1])
                if afterFirstPointer == nil { afterFirstPointer = offset + 2 }
                offset = pointer
                continue
            }
            guard offset + 1 + length <= bytes.count else { return nil }
            labels.append(Array(bytes[(offset + 1)...(offset + length)]))
            offset += 1 + length
        }

        return (labels, afterFirstPointer ?? offset)
    }

    /// RFC 5952 canonical form (zero-compressed, via `inet_ntop` rather
    /// than hand-rolled grouping). Found on real hardware (2026-12-22):
    /// `Correlator` matches IPv6 addresses by exact string equality, and
    /// an earlier version of this function joined each 16-bit group as
    /// plain hex with no `::` compression -- the OS's own endpoint
    /// strings (what a flow's remote IP is compared against, built from
    /// `Network.NWEndpoint.Host`'s own description, itself backed by
    /// `inet_ntop`) are canonical, so almost every real IPv6 flow failed
    /// to correlate even when its address had appeared in a DNS answer
    /// moments before -- confirmed on-device: the dashboard showed raw
    /// IP addresses for nearly everything rather than the domains they
    /// actually resolved from. `inet_ntop` is what produces the same
    /// canonical form the OS itself does, rather than re-deriving the
    /// compression rule by hand and risking it not matching exactly.
    private static func formatIPv6(_ bytes: [UInt8]) -> String {
        var addr = in6_addr()
        withUnsafeMutableBytes(of: &addr) { dest in
            dest.copyBytes(from: bytes)
        }
        var buf = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
        guard inet_ntop(AF_INET6, &addr, &buf, socklen_t(INET6_ADDRSTRLEN)) != nil else {
            // Can't happen for a fixed 16-byte address, but fall back to
            // the old, merely-uncompressed-not-wrong representation
            // rather than silently dropping the address.
            return bytes.map { String(format: "%02x", $0) }.joined()
        }
        let nullIndex = buf.firstIndex(of: 0) ?? buf.count
        return String(decoding: buf[..<nullIndex].map { UInt8(bitPattern: $0) }, as: UTF8.self)
    }
}
