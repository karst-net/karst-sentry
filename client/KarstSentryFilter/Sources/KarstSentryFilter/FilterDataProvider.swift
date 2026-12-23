// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the karst-sentry contributors.

import Foundation
import Network
import NetworkExtension
import Security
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

        let clientApp = Self.sourceAppIdentifier(from: socketFlow)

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

    /// The flow's originating app, as Security.framework identifies it
    /// from the audit token `NEFilterFlow` hands over -- the only way to
    /// get this on macOS: `sourceAppIdentifier`/`sourceAppUniqueIdentifier`
    /// (which would otherwise be the obvious choice) are both marked
    /// `API_UNAVAILABLE(macos, ...)` in the real SDK, iOS-only despite
    /// being declared right next to `sourceAppAuditToken` on the same
    /// class. `nil` for anything the lookup can't resolve this way --
    /// expected to include plain command-line tools like `curl`, which
    /// have no code-signing identity in the sense this API expects --
    /// reported as unknown rather than guessed, the same policy already
    /// used for a flow with no matching DNS answer.
    private static func sourceAppIdentifier(from flow: NEFilterSocketFlow) -> String? {
        guard let auditToken = flow.sourceAppAuditToken else { return nil }
        var guestCode: SecCode?
        let attributes = [kSecGuestAttributeAudit: auditToken] as CFDictionary
        guard SecCodeCopyGuestWithAttributes(nil, attributes, [], &guestCode) == errSecSuccess,
              let guestCode else { return nil }
        var info: CFDictionary?
        // SecCode is a SecStaticCode at the C level (the header says so),
        // but Swift's importer doesn't carry that over as a subtype
        // relationship -- the force-cast is bridging that gap, not an
        // assumption that could fail here.
        guard SecCodeCopySigningInformation(guestCode as! SecStaticCode, SecCSFlags(rawValue: kSecCSSigningInformation), &info) == errSecSuccess,
              let info = info as? [String: Any] else { return nil }
        return info[kSecCodeInfoIdentifier as String] as? String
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
            clientApp: entry.clientApp,
            bytesIn: entry.bytesIn,
            bytesOut: entry.bytesOut,
            durationMS: Int64(Date().timeIntervalSince(entry.startedAt) * 1000)
        )
        try? flowQueue?.append(record)
    }
}
