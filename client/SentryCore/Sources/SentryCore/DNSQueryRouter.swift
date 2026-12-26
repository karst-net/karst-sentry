// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the karst-sentry contributors.

import Foundation

/// The one question a DNS query asks (RFC 1035 §4.1.2), in the form a
/// response has to repeat for it to count as that query's answer.
///
/// Names compare case-insensitively (RFC 4343), so `labels` holds each
/// label ASCII-lowercased; a resolver that echoes the question with
/// different letter case (DNS 0x20 randomization) still matches.
public struct DNSQuestion: Equatable, Sendable {
    public let labels: [[UInt8]]
    public let qtype: UInt16
    public let qclass: UInt16

    /// Parses the question section of a query or response. Requires
    /// exactly one question: that is what every stub resolver sends and
    /// every resolver echoes back, and with zero or several there is no
    /// single question to hold a response to.
    public init?(packet: Data) {
        let bytes = [UInt8](packet)
        guard bytes.count >= 12 else { return nil }
        let qdcount = Int(bytes[4]) << 8 | Int(bytes[5])
        guard qdcount == 1 else { return nil }
        guard let (labels, next) = DNSMessage.readLabels(bytes, at: 12), next + 4 <= bytes.count else {
            return nil
        }
        self.labels = labels.map { $0.map(Self.asciiLowercased) }
        self.qtype = UInt16(bytes[next]) << 8 | UInt16(bytes[next + 1])
        self.qclass = UInt16(bytes[next + 2]) << 8 | UInt16(bytes[next + 3])
    }

    private static func asciiLowercased(_ byte: UInt8) -> UInt8 {
        byte >= 0x41 && byte <= 0x5A ? byte | 0x20 : byte
    }
}

/// Routes answers read off one shared upstream UDP socket back to the
/// queries that asked for them, for `DNSProxyProvider`, which multiplexes
/// many flows' queries onto one connection per resolver.
///
/// Each outbound query gets a fresh transaction ID chosen at random from
/// the IDs not already pending, and the query's question is remembered
/// next to it. A response is routed only if its ID is pending *and* it
/// repeats that question (name, type and class) -- the checks RFC 5452
/// §9.1 asks of a resolver accepting an answer. An earlier version
/// allocated IDs sequentially from one fixed source port and matched on
/// ID alone, so an off-path sender who could guess the next ID could
/// answer any lookup on the machine; random IDs make the guess 1 in
/// 65,536, the question check means a guessed ID still has to name the
/// right query, and `DNSConnectionRotationPolicy` moves the source port.
///
/// Not thread-safe: the caller serializes access (`DNSProxyProvider`
/// does so under its own `stateLock`).
public struct DNSQueryRouter<Token> {
    public struct Match {
        /// Whatever the caller registered the query with -- the flow to
        /// relay the answer to.
        public let token: Token
        /// The response with the client's own original ID restored, ready
        /// to relay unchanged otherwise.
        public let response: Data
    }

    public enum Rejection: Error, Equatable {
        /// Shorter than a DNS header.
        case malformed
        /// The QR bit is clear: a query, not a response.
        case notAResponse
        /// No pending query carries this ID (never sent, already
        /// answered, or expired).
        case unknownID
        /// The ID is pending but the response's question differs from the
        /// query's, or can't be parsed. The pending query is kept, so a
        /// forged packet can't stop the real answer from being routed.
        case questionMismatch
    }

    private struct Pending {
        let token: Token
        let originalID: UInt16
        let question: DNSQuestion
        let sentAt: Date
    }

    private var pendingByOurID: [UInt16: Pending] = [:]
    private let timeout: TimeInterval
    private let randomID: () -> UInt16

    /// How many queries this router has routed, for
    /// `DNSConnectionRotationPolicy`.
    public private(set) var queriesRouted = 0

    public var pendingCount: Int { pendingByOurID.count }
    public var isEmpty: Bool { pendingByOurID.isEmpty }

    /// - Parameters:
    ///   - timeout: How long a query waits for its answer before it's
    ///     dropped and its ID freed.
    ///   - randomID: Source of candidate IDs. The default draws from
    ///     `SystemRandomNumberGenerator`, which is cryptographically
    ///     secure on every platform Swift supports; tests inject their
    ///     own to make collisions deterministic.
    public init(timeout: TimeInterval, randomID: @escaping () -> UInt16 = { UInt16.random(in: .min ... .max) }) {
        self.timeout = timeout
        self.randomID = randomID
    }

    /// Registers `query` as sent by `token` and returns it rewritten to
    /// carry a fresh random ID. Returns nil when the query can't be
    /// routed: it has no single parseable question to hold an answer to,
    /// or every ID is in use. The caller can still forward such a query
    /// as is, but no answer to it will ever be routed back.
    public mutating func route(query: Data, from token: Token, now: Date) -> Data? {
        pruneExpired(now: now)
        guard let question = DNSQuestion(packet: query), let ourID = freeRandomID() else { return nil }
        let start = query.startIndex
        let originalID = UInt16(query[start]) << 8 | UInt16(query[start + 1])
        pendingByOurID[ourID] = Pending(token: token, originalID: originalID, question: question, sentAt: now)
        queriesRouted += 1

        var outgoing = query
        outgoing[start] = UInt8(ourID >> 8)
        outgoing[start + 1] = UInt8(ourID & 0xFF)
        return outgoing
    }

    /// Matches a response read off the upstream connection to the query
    /// it answers, removing that query from the pending table only if
    /// the match succeeds.
    public mutating func match(response: Data, now: Date) -> Result<Match, Rejection> {
        guard response.count >= 12 else { return .failure(.malformed) }
        let start = response.startIndex
        guard response[start + 2] & 0x80 != 0 else { return .failure(.notAResponse) }
        let ourID = UInt16(response[start]) << 8 | UInt16(response[start + 1])
        guard let pending = pendingByOurID[ourID] else { return .failure(.unknownID) }
        guard now.timeIntervalSince(pending.sentAt) < timeout else {
            pendingByOurID[ourID] = nil
            return .failure(.unknownID)
        }
        guard DNSQuestion(packet: response) == pending.question else { return .failure(.questionMismatch) }
        pendingByOurID[ourID] = nil

        var restored = response
        restored[start] = UInt8(pending.originalID >> 8)
        restored[start + 1] = UInt8(pending.originalID & 0xFF)
        return .success(Match(token: pending.token, response: restored))
    }

    /// Drops every query that has waited longer than `timeout`.
    public mutating func pruneExpired(now: Date) {
        pendingByOurID = pendingByOurID.filter { now.timeIntervalSince($0.value.sentAt) < timeout }
    }

    /// A few random draws find a free ID almost always (the table holds
    /// at most a few hundred entries in practice, out of 65,536); the
    /// scan from a random start is only there so a nearly full table
    /// still terminates with a free ID, or nil if there is none.
    private func freeRandomID() -> UInt16? {
        for _ in 0..<16 {
            let candidate = randomID()
            if pendingByOurID[candidate] == nil { return candidate }
        }
        guard pendingByOurID.count < 65536 else { return nil }
        var candidate = randomID()
        while pendingByOurID[candidate] != nil {
            candidate = candidate &+ 1
        }
        return candidate
    }
}

/// When `DNSProxyProvider` stops sending new queries on a shared
/// upstream connection and opens a fresh one, so the source port its
/// queries leave from keeps changing instead of staying fixed for the
/// life of the process. A forged answer has to match the port as well as
/// the transaction ID, so a moving port takes that guess well past
/// 16 bits.
///
/// Not a new connection per query, which would move the port most often:
/// one connection per resolver is what fixed the Network.framework
/// path-evaluation CPU spike found on real hardware (2026-12-22; see
/// `DNSProxyProvider.statesByEndpoint`), and that cost grows with how
/// many connections are live at once. Rotating every few dozen queries
/// keeps it to the current connection plus the few retired ones still
/// waiting out their last answers.
public struct DNSConnectionRotationPolicy: Sendable {
    public let maxQueries: Int
    public let maxAge: TimeInterval

    public static let `default` = DNSConnectionRotationPolicy(maxQueries: 50, maxAge: 30)

    public init(maxQueries: Int, maxAge: TimeInterval) {
        self.maxQueries = maxQueries
        self.maxAge = maxAge
    }

    public func shouldRotate(queriesRouted: Int, createdAt: Date, now: Date) -> Bool {
        queriesRouted >= maxQueries || now.timeIntervalSince(createdAt) >= maxAge
    }
}
