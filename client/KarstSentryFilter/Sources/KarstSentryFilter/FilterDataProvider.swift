// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the karst-sentry contributors.

import Foundation
import Network
import NetworkExtension
import SentryCore
import os.log

/// Observes every new network flow's remote endpoint and protocol, tallies
/// bytes passing in each direction, and emits a `FlowRecord` to the shared
/// flow queue once the flow finishes -- always allowing the traffic
/// through unmodified; this never drops or alters anything.
///
/// Confirmed against the real macOS 15 SDK by
/// .github/workflows/macos-sentryfilter-swift-build.yml (CI, not a local
/// Xcode install): `NEFilterSocketFlow.remoteEndpoint` returns
/// `Network.NWEndpoint` (the modern enum), not NetworkExtension's older
/// `NWHostEndpoint` class -- an earlier version of this file cast to the
/// latter and failed with "cannot find type 'NWHostEndpoint' in scope" /
/// "has no member 'remoteEndpoint'" (the second a cascading diagnostic
/// from the first, not a separate bug). `handleInboundDataComplete`/
/// `handleOutboundDataComplete` return `NEFilterDataVerdict`, not
/// `NEFilterRemediationVerdict` -- the latter doesn't exist on macOS at
/// all ("'NEFilterRemediationVerdict' is unavailable in macOS"), which is
/// an iOS-only remediation-UI concept with no macOS equivalent.
final class FilterDataProvider: NEFilterDataProvider {
    private static let log = OSLog(subsystem: "net.karst.sentry", category: "FilterDataProvider")

    private var flowQueue: DurableQueue<FlowRecord>?
    private var tallies: [ObjectIdentifier: FlowTally] = [:]
    private let lock = NSLock()

    /// `finish()`'s `flowQueue.append` lands here instead of running
    /// synchronously on the completion-callback path. Found on real
    /// hardware (2026-12-22), the same night and the same mistake as
    /// the DNS proxy's relay-latency bug: a page's real browsing load
    /// generates far more flows completing close together than DNS ever
    /// did, and a synchronous, lock-serialized disk write on that path
    /// -- shared across every flow -- compounds under that volume the
    /// same way it did there.
    private let flowLogQueue = DispatchQueue(label: "net.karst.sentry.filter.log")

    /// How many bytes of new data accumulate before this provider is
    /// called again, in each direction. Found on real hardware
    /// (2026-12-22): the first version of this byte-tallying fix asked
    /// to be called back on *every* chunk, however small
    /// (`peekBytes: 0` in both `handleNewFlow`'s initial verdict and
    /// every subsequent `handleInboundData`/`handleOutboundData`
    /// verdict) -- fine for DNS's tiny trickle of traffic, but real web
    /// browsing pushes vastly more data through vastly more concurrent
    /// flows than this provider was ever exercised against before. The
    /// device lost all network connectivity immediately after deploying
    /// that version: NEFilterDataProvider's documented behavior is to
    /// hold a flow's data (and so the flow itself makes no progress)
    /// until the requested peek amount has been seen, and a provider
    /// that can't keep up with a callback volume that high -- plausibly
    /// the actual mechanism here, though this wasn't confirmed by a
    /// live repro before the fix below -- blocks new connections system-
    /// wide rather than let them through uninspected. 16 KiB keeps the
    /// callback rate for a busy flow close to what a modest MTU/page
    /// chunk would already produce on its own, instead of once per
    /// individual read, while adding negligible latency to any real
    /// connection's throughput.
    private static let peekByteCount = 16384

    /// A running count of flows `handleNewFlow` has actually matched as
    /// an `NEFilterSocketFlow`, logged at `.default` (persisted, unlike
    /// `.debug`) every 25th flow -- see karst-net/karst-sentry#18:
    /// flow delivery has twice gone silent on real hardware while this
    /// process stayed alive and the DNS proxy kept working, with no way
    /// after the fact to tell "it was never delivered anything since
    /// activation" from "it stopped partway through." This heartbeat, if
    /// it recurs, lets `log show` (retroactive, unlike `.debug`) show
    /// the last count and its timestamp -- the moment delivery actually
    /// stopped, not just that it eventually had.
    private var flowCount = 0

    private struct FlowTally {
        let startedAt = Date()
        let remoteIP: String
        let port: Int
        let proto: String
        var bytesIn: Int64 = 0
        var bytesOut: Int64 = 0
    }

    override func startFilter(completionHandler: @escaping (Error?) -> Void) {
        SharedStorage.ensurePrivilegedDirectory()
        flowQueue = SharedStorage.flowQueue()
        completionHandler(nil)
    }

    override func stopFilter(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        completionHandler()
    }

    override func handleNewFlow(_ flow: NEFilterFlow) -> NEFilterNewFlowVerdict {
        guard let socketFlow = flow as? NEFilterSocketFlow,
              let remote = socketFlow.remoteFlowEndpoint,
              case let .hostPort(host, port) = remote else {
            return .allow()
        }

        let proto: String
        switch socketFlow.socketProtocol {
        case Int32(IPPROTO_TCP): proto = "TCP"
        case Int32(IPPROTO_UDP): proto = "UDP"
        default: proto = "OTHER"
        }

        lock.lock()
        tallies[ObjectIdentifier(flow)] = FlowTally(remoteIP: "\(host)", port: Int(port.rawValue), proto: proto)
        flowCount += 1
        let count = flowCount
        lock.unlock()

        if count % 25 == 0 {
            os_log("heartbeat: %{public}d flows seen so far", log: Self.log, type: .default, count)
        }

        // Found on real hardware (2026-12-22): every flow registered
        // here, confirmed by the heartbeat above still counting into the
        // thousands, yet every record this provider ever emitted carried
        // bytesIn/bytesOut of exactly 0 -- handleInboundData/
        // handleOutboundData were never actually being called with real
        // data. NEFilterDataProvider.h spells out why directly:
        // handleInboundData/handleOutboundData fire "about data that the
        // filter previously requested access to via the
        // NEFilterFlowDataVerdict or the NEFilterNewFlowVerdict" -- a
        // plain .allow() here requests no such access, so returning it
        // is "let this flow through with no further inspection," not "let
        // it through and keep calling me," regardless of needRules being
        // unavailable on macOS (that's a separate, iOS-only concept; this
        // provider never used it and still doesn't). The actual opt-in,
        // confirmed against the real macOS 15 SDK by
        // .github/workflows/macos-sentryfilter-swift-build.yml: NEFilterProvider.h's
        // +filterDataVerdictWithFilterInbound:peekInboundBytes:filterOutbound:peekOutboundBytes:.
        // peekByteCount, not 0 -- see its own doc comment.
        return .filterDataVerdict(
            withFilterInbound: true, peekInboundBytes: Self.peekByteCount,
            filterOutbound: true, peekOutboundBytes: Self.peekByteCount
        )
    }

    override func handleInboundData(from flow: NEFilterFlow, readBytesStartOffset offset: Int, readBytes: Data) -> NEFilterDataVerdict {
        tally(flow, inboundBytes: readBytes.count)
        // .allow() here has the same "stop inspecting this flow" meaning
        // as it does from handleNewFlow above -- passing the bytes just
        // read and asking to peek `peekByteCount` more is what keeps
        // this provider getting called for the rest of the flow's data,
        // all the way to its handleInboundDataComplete.
        return NEFilterDataVerdict(passBytes: readBytes.count, peekBytes: Self.peekByteCount)
    }

    override func handleOutboundData(from flow: NEFilterFlow, readBytesStartOffset offset: Int, readBytes: Data) -> NEFilterDataVerdict {
        tally(flow, outboundBytes: readBytes.count)
        return NEFilterDataVerdict(passBytes: readBytes.count, peekBytes: Self.peekByteCount)
    }

    override func handleInboundDataComplete(for flow: NEFilterFlow) -> NEFilterDataVerdict {
        finish(flow)
        return .allow()
    }

    override func handleOutboundDataComplete(for flow: NEFilterFlow) -> NEFilterDataVerdict {
        finish(flow)
        return .allow()
    }

    private func tally(_ flow: NEFilterFlow, inboundBytes: Int = 0, outboundBytes: Int = 0) {
        lock.lock()
        defer { lock.unlock() }
        guard var entry = tallies[ObjectIdentifier(flow)] else { return }
        entry.bytesIn += Int64(inboundBytes)
        entry.bytesOut += Int64(outboundBytes)
        tallies[ObjectIdentifier(flow)] = entry
    }

    /// Emits the flow's final record the first time either direction
    /// completes, then forgets it -- a flow that completes both
    /// directions calls this twice; the second call finds nothing left
    /// to emit, which is the intended guard against double-counting.
    private func finish(_ flow: NEFilterFlow) {
        lock.lock()
        let key = ObjectIdentifier(flow)
        guard let entry = tallies.removeValue(forKey: key) else {
            lock.unlock()
            return
        }
        lock.unlock()

        let record = FlowRecord(
            ts: entry.startedAt,
            remoteIP: entry.remoteIP,
            port: entry.port,
            proto: entry.proto,
            bytesIn: entry.bytesIn,
            bytesOut: entry.bytesOut,
            durationMS: Int64(Date().timeIntervalSince(entry.startedAt) * 1000)
        )
        flowLogQueue.async { [flowQueue] in
            try? flowQueue?.append(record)
        }
    }
}
