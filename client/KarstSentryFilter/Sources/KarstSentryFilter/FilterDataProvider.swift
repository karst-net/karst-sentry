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
        let clientApp: String?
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

        // Disabled (karst-net/karst-sentry#33): calling
        // sourceAppIdentifier synchronously here, resolving every flow's
        // signing identity via Security.framework before returning a
        // verdict, correlates exactly with handleInboundDataComplete/
        // handleOutboundDataComplete going silent within ~2 minutes of
        // the build that added it -- handleNewFlow itself kept firing
        // (confirmed via the heartbeat above), but no flow ever finished
        // again, so nothing reached the upload queue. Root cause
        // (NetworkExtension's completion delivery reacting badly to a
        // per-flow synchronous XPC round-trip in handleNewFlow, or
        // something else entirely) isn't nailed down yet -- this just
        // stops the bleeding by not making the call, matching the
        // known-good behavior from before that change.
        let clientApp: String? = nil

        lock.lock()
        tallies[ObjectIdentifier(flow)] = FlowTally(
            remoteIP: "\(host)", port: Int(port.rawValue), proto: proto, clientApp: clientApp
        )
        flowCount += 1
        let count = flowCount
        lock.unlock()

        if count % 25 == 0 {
            os_log("heartbeat: %{public}d flows seen so far", log: Self.log, type: .default, count)
        }

        // needRules doesn't exist on macOS at all, in either form (CI:
        // "'needRules()' is unavailable in macOS", after the
        // withDataSize:peekBytes: form first tried failed the same way).
        // That's an iOS-only opt-in for a mobile/battery-constrained
        // provider that would otherwise not receive handleInboundData/
        // handleOutboundData for flows it hasn't asked to inspect; macOS
        // has no such opt-in because it has no such constraint -- a
        // flow this returns .allow() for still gets those calls, which
        // is exactly what this provider needs to tally bytes.
        return .allow()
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

    /// karst-net/karst-sentry#35: on real hardware, `handleInboundData`/
    /// `handleOutboundData`/their `*Complete` counterparts above
    /// eventually stop being delivered at all (confirmed via the
    /// heartbeat above staying live while `flow-queue.jsonl` goes
    /// quiet), while the framework keeps calling this method -- renamed
    /// by the Swift overlay from its Objective-C selector `handleReport:`,
    /// which is why grepping this file for that selector name finds
    /// nothing and why a first attempt to override `handleReport`
    /// outright fails to compile ("has been renamed to 'handle(_:)'").
    /// `.flowClosed` carries the same `remoteIP`/port/proto this provider
    /// already tracked from `handleNewFlow`, plus authoritative final
    /// byte counts straight from the OS (`bytesInboundCount`/
    /// `bytesOutboundCount`) -- better than this provider's own
    /// `tally(_:)`, which depends on the same data callbacks that are
    /// the problem here. `finish(_:bytesIn:bytesOut:)`'s existing
    /// double-emit guard (removing the tally on first call, finding
    /// nothing on a second) makes it safe to call from both this and the
    /// legacy path without double-counting a flow that both happen to
    /// fire for.
    override func handle(_ report: NEFilterReport) {
        guard report.event == .flowClosed, let flow = report.flow else { return }
        finish(flow, bytesIn: Int64(report.bytesInboundCount), bytesOut: Int64(report.bytesOutboundCount))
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
    /// `bytesIn`/`bytesOut`, when given, override this provider's own
    /// running tally with the OS's authoritative counts from a
    /// `NEFilterReport` (see `handle(_:)` above) -- `tally(_:)`'s counts
    /// are kept as the fallback for whichever completion path fires
    /// first when `handle(_:)`'s report doesn't arrive.
    private func finish(_ flow: NEFilterFlow, bytesIn: Int64? = nil, bytesOut: Int64? = nil) {
        lock.lock()
        let key = ObjectIdentifier(flow)
        guard let entry = tallies.removeValue(forKey: key) else {
            lock.unlock()
            return
        }
        lock.unlock()

        // Stamped at close, not entry.startedAt: Correlator works out the
        // open time as ts - durationMS. See FlowRecord.closed's own doc
        // comment for how stamping the start time here broke matching.
        let record = FlowRecord.closed(
            startedAt: entry.startedAt,
            closedAt: Date(),
            remoteIP: entry.remoteIP,
            port: entry.port,
            proto: entry.proto,
            clientApp: entry.clientApp,
            bytesIn: bytesIn ?? entry.bytesIn,
            bytesOut: bytesOut ?? entry.bytesOut
        )
        try? flowQueue?.append(record)
    }
}
