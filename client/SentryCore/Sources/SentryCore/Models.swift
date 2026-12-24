// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the karst-sentry contributors.

import Foundation

/// One DNS answer the DNS proxy extension observed, used only to
/// correlate a later flow's remote IP back to a domain name. Only ever
/// serialized to this device's own on-disk queue (never the wire to the
/// collector), so plain default `Codable` (Foundation's reference-date
/// encoding for `Date`) is fine -- no need to match the collector's
/// unix-seconds wire format the way `VisitEvent` does.
public struct DNSRecord: Codable, Sendable {
    public let ts: Date
    public let qname: String
    public let resolvedIPs: [String]

    public init(ts: Date, qname: String, resolvedIPs: [String]) {
        self.ts = ts
        self.qname = qname
        self.resolvedIPs = resolvedIPs
    }
}

/// One network flow the filter extension observed, with its final byte
/// tally. `bytesIn`/`bytesOut` accumulate over the flow's lifetime and
/// this record is only emitted once the flow closes. Like `DNSRecord`,
/// only ever serialized to this device's own on-disk queue.
///
/// `ts` is when the flow *closed*, not when it opened: `Correlator`
/// recovers the open time as `ts - durationMS`, and `CorrelationRunner`
/// merges flows against DNS records assuming the flow queue is in
/// close-time order (which is the order the filter appends in). Build
/// records with `FlowRecord.closed(startedAt:closedAt:...)` rather than
/// picking `ts` by hand -- see that function for how stamping the open
/// time here instead broke domain matching for nearly every flow.
public struct FlowRecord: Codable, Sendable {
    /// When the flow closed. See the type's doc comment.
    public let ts: Date
    public let remoteIP: String
    public let port: Int
    public let proto: String // "TCP" or "UDP"
    /// The originating app's signing identifier (e.g. "com.apple.Safari"),
    /// or `nil` when `FilterDataProvider` couldn't resolve one -- see its
    /// own `sourceAppIdentifier(from:)` for why that's expected for
    /// plain command-line tools, not just a lookup failure worth hiding.
    public let clientApp: String?
    public let bytesIn: Int64
    public let bytesOut: Int64
    public let durationMS: Int64

    public init(ts: Date, remoteIP: String, port: Int, proto: String, clientApp: String?, bytesIn: Int64, bytesOut: Int64, durationMS: Int64) {
        self.ts = ts
        self.remoteIP = remoteIP
        self.port = port
        self.proto = proto
        self.clientApp = clientApp
        self.bytesIn = bytesIn
        self.bytesOut = bytesOut
        self.durationMS = durationMS
    }

    /// The record `KarstSentryFilter`'s `FilterDataProvider` emits when a
    /// flow finishes: `ts` is `closedAt`, and `durationMS` is the time
    /// between `startedAt` and `closedAt`.
    ///
    /// Found in review (2026-12-24): the filter used to stamp `ts` with
    /// the flow's *start* time while `Correlator` (and
    /// docs/ARCHITECTURE.md) treat it as close time and subtract
    /// `durationMS` to get back to the open time. The two together put
    /// the computed "open time" a full flow duration *before* the flow
    /// really opened -- before the DNS answer that led to it -- so any
    /// flow lasting longer than the gap between its DNS lookup and its
    /// connect (i.e. almost all of them) could never match, which is the
    /// ~99% bare-IP report the 2026-12-23 `Correlator` change was trying
    /// to fix from the other side. Building the record here, in
    /// SentryCore, keeps the filter's real record shape under the same
    /// tests that drive `CorrelationRunner`.
    public static func closed(
        startedAt: Date,
        closedAt: Date,
        remoteIP: String,
        port: Int,
        proto: String,
        clientApp: String?,
        bytesIn: Int64,
        bytesOut: Int64
    ) -> FlowRecord {
        FlowRecord(
            ts: closedAt,
            remoteIP: remoteIP,
            port: port,
            proto: proto,
            clientApp: clientApp,
            bytesIn: bytesIn,
            bytesOut: bytesOut,
            durationMS: max(0, Int64(closedAt.timeIntervalSince(startedAt) * 1000))
        )
    }
}

/// A flow record joined with the domain name it most likely belongs to.
/// This is the wire shape the collector's `POST /v1/devices/{id}/events`
/// expects — one JSON object per line (NDJSON), `ts` as unix seconds.
/// Field names and shape must stay in sync with
/// `collector/internal/ingest/ingest.go`'s `eventWire`.
public struct VisitEvent: Codable, Sendable {
    public let ts: Int64
    public let domain: String?
    public let remoteIP: String
    public let port: Int
    public let proto: String
    public let clientApp: String?
    public let bytesIn: Int64
    public let bytesOut: Int64
    public let durationMS: Int64

    enum CodingKeys: String, CodingKey {
        case ts
        case domain
        case remoteIP = "remote_ip"
        case port
        case proto
        case clientApp = "client_app"
        case bytesIn = "bytes_in"
        case bytesOut = "bytes_out"
        case durationMS = "duration_ms"
    }

    public init(ts: Int64, domain: String?, remoteIP: String, port: Int, proto: String, clientApp: String?, bytesIn: Int64, bytesOut: Int64, durationMS: Int64) {
        self.ts = ts
        self.domain = domain
        self.remoteIP = remoteIP
        self.port = port
        self.proto = proto
        self.clientApp = clientApp
        self.bytesIn = bytesIn
        self.bytesOut = bytesOut
        self.durationMS = durationMS
    }

    public init(flow: FlowRecord, domain: String?) {
        self.init(
            ts: Int64(flow.ts.timeIntervalSince1970),
            domain: domain,
            remoteIP: flow.remoteIP,
            port: flow.port,
            proto: flow.proto,
            clientApp: flow.clientApp,
            bytesIn: flow.bytesIn,
            bytesOut: flow.bytesOut,
            durationMS: flow.durationMS
        )
    }
}
