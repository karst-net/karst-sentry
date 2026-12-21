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
        lock.unlock()

        // Explicit type, not leading-dot: CI's "reference to member
        // 'needRules' cannot be resolved without a contextual type"
        // persisted even once every other error on this function was
        // fixed, so the leading-dot form itself is the problem, not a
        // cascading effect -- spelling it out should surface, on the next
        // CI run, whichever part is actually wrong if this still isn't
        // it. Purpose: "let data through but keep calling
        // handleInboundData/handleOutboundData so this can tally it," not
        // to inspect or hold up the connection.
        return NEFilterNewFlowVerdict.needRules(withDataSize: 0, peekBytes: 0)
    }

    override func handleInboundData(from flow: NEFilterFlow, readBytesStartOffset offset: Int, readBytes: Data) -> NEFilterDataVerdict {
        tally(flow, inboundBytes: readBytes.count)
        return .allow()
    }

    override func handleOutboundData(from flow: NEFilterFlow, readBytesStartOffset offset: Int, readBytes: Data) -> NEFilterDataVerdict {
        tally(flow, outboundBytes: readBytes.count)
        return .allow()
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
        try? flowQueue?.append(record)
    }
}
