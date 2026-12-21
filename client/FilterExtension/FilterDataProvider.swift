// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the karst-sentry contributors.

import Foundation
import Network
import NetworkExtension
import SentryCore

/// Observes every new network flow's remote endpoint and protocol, tallies
/// bytes passing in each direction, and emits a `FlowRecord` to the shared
/// flow queue once the flow finishes -- always allowing the traffic
/// through unmodified; this never drops or alters anything.
///
/// IMPORTANT for whoever finishes this in Xcode: `NEFilterNewFlowVerdict`'s
/// factory methods and the exact set/names of the `handle*` callbacks
/// `NEFilterDataProvider` invokes (particularly whatever signals a flow is
/// finished, so a `FlowRecord` can actually be emitted) have shifted
/// across macOS SDK versions, and I can't compile this anywhere to pin
/// the exact signatures down. Treat the structure here -- track-by-flow-
/// identity, tally bytes, emit once on completion -- as the design to
/// keep; treat every `NEFilter*` method name/signature as something to
/// check against the SDK's current headers/autocomplete before trusting.
final class FilterDataProvider: NEFilterDataProvider {
    private var flowQueue: DurableQueue<FlowRecord>?
    private var tallies: [ObjectIdentifier: FlowTally] = [:]
    private let lock = NSLock()

    private struct FlowTally {
        let startedAt = Date()
        let remoteIP: String
        let port: Int
        let proto: String
        var bytesIn: Int64 = 0
        var bytesOut: Int64 = 0
    }

    override func startFilter(completionHandler: @escaping (Error?) -> Void) {
        flowQueue = SharedStorage.flowQueue(appGroup: appGroupIdentifier)
        completionHandler(nil)
    }

    override func stopFilter(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        completionHandler()
    }

    override func handleNewFlow(_ flow: NEFilterFlow) -> NEFilterNewFlowVerdict {
        guard let socketFlow = flow as? NEFilterSocketFlow,
              let remote = socketFlow.remoteEndpoint as? NWHostEndpoint,
              let port = Int(remote.port) else {
            return .allow()
        }

        let proto: String
        switch socketFlow.socketProtocol {
        case Int32(IPPROTO_TCP): proto = "TCP"
        case Int32(IPPROTO_UDP): proto = "UDP"
        default: proto = "OTHER"
        }

        lock.lock()
        tallies[ObjectIdentifier(flow)] = FlowTally(remoteIP: remote.hostname, port: port, proto: proto)
        lock.unlock()

        // .needRules(withDataSize:peekBytes:) below is the shape I'm least
        // sure of across SDK versions -- its purpose is "let data through
        // but keep calling handleInboundData/handleOutboundData so we can
        // tally it," not to inspect or hold up the connection.
        return .needRules(withDataSize: 0, peekBytes: 0)
    }

    override func handleInboundData(from flow: NEFilterFlow, readBytesStartOffset offset: Int, readBytes: Data) -> NEFilterDataVerdict {
        tally(flow, inboundBytes: readBytes.count)
        return .allow()
    }

    override func handleOutboundData(from flow: NEFilterFlow, readBytesStartOffset offset: Int, readBytes: Data) -> NEFilterDataVerdict {
        tally(flow, outboundBytes: readBytes.count)
        return .allow()
    }

    override func handleInboundDataComplete(from flow: NEFilterFlow) -> NEFilterRemediationVerdict {
        finish(flow)
        return .allow()
    }

    override func handleOutboundDataComplete(from flow: NEFilterFlow) -> NEFilterRemediationVerdict {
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
        try? flowQueue?.append(record)
    }
}
