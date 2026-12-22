// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the karst-sentry contributors.

import Foundation
import Network
import NetworkExtension
import SentryCore

/// Transparently relays every UDP DNS flow (port 53) to whatever
/// resolver the system was already going to use, observing the query
/// name and any resolved addresses along the way, and appending them to
/// the shared DNS queue for the main app's `CorrelationRunner` to pick up.
///
/// NEDNSProxyProvider only ever receives DNS flows -- the OS has already
/// filtered for that by the time `handleNewFlow` is called, so there's no
/// need to re-check the port here.
///
/// Known limitations (see docs/THREAT-MODEL.md): TCP DNS (used for large
/// responses) is not relayed by this provider -- `handleNewFlow` returns
/// `false` for it, which on NEDNSProxyProvider means "let the system
/// handle this flow normally" (i.e. it still resolves correctly, this
/// provider simply doesn't observe it). DNS over HTTPS/TLS doesn't use
/// port 53 at all and is invisible to this extension entirely.
/// Wraps a value Apple's NetworkExtension overlay hasn't (yet, as of the
/// macOS 15 SDK) audited as `Sendable` -- `NEAppProxyUDPFlow` here -- so
/// it can cross into a `Task { }`'s required-`@Sendable` closure. `@unchecked`
/// because nothing about the type system proves this safe; what does is
/// NetworkExtension's own contract that a flow's methods are safe to call
/// from any queue/thread, same as any other reference type designed for
/// completion-handler-based APIs predating structured concurrency.
private struct UncheckedSendableBox<Value>: @unchecked Sendable {
    let value: Value
}

final class DNSProxyProvider: NEDNSProxyProvider {
    private var dnsQueue: DurableQueue<DNSRecord>?

    /// Every flow's `dnsQueue.append` lands here instead of in a `Task`
    /// of its own. Found on real hardware (2026-12-22): a `Task.detached`
    /// per DNS record, each blocking a real thread on `DurableQueue`'s
    /// `NSLock` plus file I/O, pegged the CPU at ~100% again under a
    /// page's burst of near-simultaneous lookups -- Swift's cooperative
    /// thread pool compensates for every thread it sees block on that
    /// lock by spinning up another one, and a big enough burst of
    /// concurrent detached Tasks turns that compensation itself into
    /// the CPU cost. A single serial queue keeps exactly one thread
    /// doing this work at a time, with the rest of a burst waiting in
    /// GCD's queue (not as live, thread-pool-expanding Tasks), which is
    /// all "off the critical relay path" ever needed to mean.
    private let dnsLogQueue = DispatchQueue(label: "net.karst.sentry.dnsproxy.log")

    override func startProxy(options: [String: Any]?, completionHandler: @escaping (Error?) -> Void) {
        SharedStorage.ensurePrivilegedDirectory()
        dnsQueue = SharedStorage.dnsQueue()
        completionHandler(nil)
    }

    override func stopProxy(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        completionHandler()
    }

    override func handleNewFlow(_ flow: NEAppProxyFlow) -> Bool {
        guard let udpFlow = flow as? NEAppProxyUDPFlow else { return false }

        udpFlow.open(withLocalFlowEndpoint: nil) { [weak self] error in
            guard error == nil else { return }
            self?.relay(udpFlow)
        }
        return true
    }

    /// Opens a connection to the real upstream resolver and pumps
    /// datagrams in both directions, parsing each one through
    /// `DNSMessage` purely for observation -- the bytes themselves pass
    /// through unmodified.
    ///
    /// Confirmed against the real macOS 15 SDK by
    /// .github/workflows/macos-sentrydnsproxy-swift-build.yml: unlike an
    /// earlier version of this file assumed, `NEAppProxyUDPFlow` has no
    /// single upfront `remoteEndpoint` -- UDP is connectionless, so each
    /// datagram `readDatagrams` hands back carries its own destination as
    /// part of a `(Data, Network.NWEndpoint)` tuple (not NetworkExtension's
    /// older `NWHostEndpoint` class, which this SDK doesn't have at all).
    /// The upstream `NWConnection` is therefore created lazily, from the
    /// first datagram's endpoint -- correct for DNS specifically, since a
    /// DNS proxy flow's datagrams all target the one resolver the system
    /// already chose, never a address that varies mid-flow.
    private func relay(_ flow: NEAppProxyUDPFlow) {
        var connection: Network.NWConnection?

        func pumpUpstreamToFlow(_ connection: Network.NWConnection, endpoint: Network.NWEndpoint) {
            connection.receiveMessage { [weak self] data, _, isComplete, error in
                // `isComplete` is how this API signals the connection is
                // done -- same role as `readDatagrams`'s empty array in
                // `pumpFlowToUpstream` below, and the same mistake fixed
                // there recurred here: found on real hardware
                // (2026-12-22), after fixing the dnsQueue.append latency
                // below, the CPU spin came right back under the same
                // kind of DNS burst. `sample` showed ~17 threads all
                // parked in __workq_kernreturn with no Swift frame above
                // it -- not our code spinning visibly, but libdispatch
                // itself churning, consistent with this closure re-
                // arming forever once each one-shot query's single real
                // exchange finished, same as the original bug but one
                // level further down, inside Network.framework's own
                // per-message completion rather than our own named
                // closure, so `sample` couldn't point at a frame of ours
                // for it the way it could for the first bug.
                guard let data, !data.isEmpty, error == nil else { return }
                // Relay first, log after -- found on real hardware
                // (2026-12-22): a page with many near-simultaneous
                // lookups (Wikipedia, dozens of embedded resources) took
                // visibly many seconds to load, with a multi-second CPU
                // spike alongside it. The previous order ran
                // `dnsQueue.append` -- a synchronous, lock-serialized
                // disk write (open/seek/write/close under `DurableQueue`'s
                // single `NSLock`, shared by every flow) -- *before*
                // relaying the reply, so every one of those lookups'
                // real answers sat blocked behind that write, and a
                // burst of them contending for the same lock compounds
                // into exactly this: visible added latency plus a CPU
                // spike from the syscall/lock-contention burst, not from
                // anything that actually needs to be heavy here.
                let flowBox = UncheckedSendableBox(value: flow)
                Task { try? await flowBox.value.writeDatagrams([(data, endpoint)]) }
                if let response = DNSMessage(packet: data), let qname = response.qname,
                   !response.answerAddresses.isEmpty {
                    let record = DNSRecord(ts: Date(), qname: qname, resolvedIPs: response.answerAddresses)
                    self?.dnsLogQueue.async { [dnsQueue = self?.dnsQueue] in
                        try? dnsQueue?.append(record)
                    }
                }
                if !isComplete {
                    pumpUpstreamToFlow(connection, endpoint: endpoint)
                }
            }
        }

        func pumpFlowToUpstream() {
            flow.readDatagrams { datagrams, error in
                // An empty (but non-nil, no-error) batch is how this API
                // signals the flow is done -- the system resolver's
                // ephemeral per-query UDP "session" has nothing more to
                // send, ever, which for a one-shot DNS query is almost
                // immediately after its single exchange. Found on real
                // hardware (2026-12-22): treating that the same as
                // "there's more, call me again" (the previous guard here
                // checked only `error == nil`, not emptiness) span every
                // such flow at ~100% CPU forever once its one real
                // exchange finished -- confirmed via `sample`, which
                // showed nearly all CPU time inside this closure's own
                // immediate re-arming of itself.
                guard let datagrams, !datagrams.isEmpty, error == nil else { return }
                for (datagram, endpoint) in datagrams {
                    if let query = DNSMessage(packet: datagram) {
                        // Observed for completeness; only the matching
                        // answer (with resolved addresses) is worth
                        // recording. Nothing is sent anywhere until the
                        // real response comes back below.
                        _ = query.qname
                    }
                    let upstream: Network.NWConnection
                    if let existing = connection {
                        upstream = existing
                    } else {
                        upstream = Network.NWConnection(to: endpoint, using: .udp)
                        upstream.start(queue: .global(qos: .utility))
                        connection = upstream
                        pumpUpstreamToFlow(upstream, endpoint: endpoint)
                    }
                    upstream.send(content: datagram, completion: .idempotent)
                }
                pumpFlowToUpstream()
            }
        }

        pumpFlowToUpstream()
    }
}
