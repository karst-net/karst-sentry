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

    /// Guards every property below: `handleNewFlow` can be invoked
    /// concurrently for different flows, and both the per-flow send
    /// path and a shared connection's own receive loop touch the same
    /// dictionaries.
    private let stateLock = NSLock()
    /// One long-lived connection per resolver endpoint, shared by every
    /// flow that targets it, instead of one new connection per flow.
    /// Found on real hardware (2026-12-22): even after fixing both CPU
    /// spins above, the spike came right back under the same kind of
    /// DNS burst -- but this time `sample` showed the cost wasn't in our
    /// code at all. The hot thread sat entirely inside Network.framework:
    /// nw_endpoint_handler_path_change, recursing through
    /// nw_association_update_paths's nw_hash_table_apply, which walks
    /// every connection registered for path-change notification on each
    /// one's own path evaluation. Starting a fresh connection per flow
    /// means a page's burst of dozens of near-simultaneous lookups starts
    /// dozens of connections at once, and each one's startup walks every
    /// other's handler -- roughly the square of how many are active
    /// together, which is exactly what a heavy page's burst produces.
    /// One connection per endpoint removes the multiplier regardless of
    /// how many flows arrive together, the same way a one-shot DNS query
    /// never actually needed its own dedicated connection in the first
    /// place -- UDP has no notion of one, and the resolver already
    /// multiplexes every query it receives by the query's own
    /// transaction ID, which is exactly what routes each response here
    /// back to the flow that asked, now that many flows share one
    /// connection's single inbound stream instead of each having their
    /// own.
    private var connectionsByEndpoint: [Network.NWEndpoint: Network.NWConnection] = [:]
    /// A query's own DNS header ID (RFC 1035 §4.1.1) -- the same one its
    /// answer carries back, and the only thing available to route a
    /// shared connection's incoming message to the flow that sent the
    /// matching query.
    private var pendingByTransactionID: [UInt16: PendingQuery] = [:]

    private struct PendingQuery {
        let flow: NEAppProxyUDPFlow
        let endpoint: Network.NWEndpoint
        let ts: Date
    }

    /// Dropped rather than kept forever: a query whose answer never
    /// comes back (lost, or the upstream resolver never responds) would
    /// otherwise sit in `pendingByTransactionID` for the rest of this
    /// long-lived process's life, now that connections -- and so the
    /// pending-query bookkeeping alongside them -- outlive any single
    /// flow instead of being torn down with it.
    private static let pendingQueryTimeout: TimeInterval = 10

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

    /// The header ID every DNS message -- query or response -- carries in
    /// its first two bytes (RFC 1035 §4.1.1), read directly rather than
    /// through `DNSMessage`'s full parse: routing a query to its answer
    /// must not depend on the rest of the message being well-formed, the
    /// same way this proxy relays every byte it's handed regardless of
    /// whether `DNSMessage` can parse it for observation.
    private static func transactionID(of packet: Data) -> UInt16? {
        guard packet.count >= 2 else { return nil }
        let bytes = [UInt8](packet.prefix(2))
        return UInt16(bytes[0]) << 8 | UInt16(bytes[1])
    }

    /// Looks up or creates the shared connection for `endpoint`, starting
    /// its own long-lived receive loop exactly once, the first time any
    /// flow needs it -- not once per flow, the way it was when each flow
    /// had its own connection.
    private func connection(for endpoint: Network.NWEndpoint) -> Network.NWConnection {
        stateLock.lock()
        defer { stateLock.unlock() }
        if let existing = connectionsByEndpoint[endpoint] {
            return existing
        }
        let upstream = Network.NWConnection(to: endpoint, using: .udp)
        upstream.start(queue: .global(qos: .utility))
        connectionsByEndpoint[endpoint] = upstream
        pumpUpstreamResponses(upstream, endpoint: endpoint)
        return upstream
    }

    /// Reads every response off one shared connection for as long as it
    /// stays open, routing each one back to whichever flow's pending
    /// query its transaction ID matches.
    private func pumpUpstreamResponses(_ connection: Network.NWConnection, endpoint: Network.NWEndpoint) {
        connection.receiveMessage { [weak self] data, _, isComplete, error in
            guard let self else { return }
            // `isComplete`/`error` is how this API signals the
            // connection is done -- same role as `readDatagrams`'s
            // empty array in `pumpFlowToUpstream` below, and the same
            // mistake (ignoring it and recursing anyway) pegged the CPU
            // here too before it was fixed.
            guard let data, !data.isEmpty, error == nil else {
                self.forgetConnection(connection, for: endpoint)
                return
            }
            if let transactionID = Self.transactionID(of: data) {
                self.stateLock.lock()
                let pending = self.pendingByTransactionID.removeValue(forKey: transactionID)
                self.stateLock.unlock()

                // Relay first, log after -- found on real hardware
                // (2026-12-22): a page with many near-simultaneous
                // lookups took visibly many seconds to load, with a
                // multi-second CPU spike alongside it, because the
                // previous order ran dnsQueue.append -- a synchronous,
                // lock-serialized disk write -- before relaying the
                // reply, so every one of those lookups' real answers
                // sat blocked behind that write.
                if let pending {
                    let flowBox = UncheckedSendableBox(value: pending.flow)
                    let endpoint = pending.endpoint
                    Task { try? await flowBox.value.writeDatagrams([(data, endpoint)]) }
                }
                if let response = DNSMessage(packet: data), let qname = response.qname,
                   !response.answerAddresses.isEmpty {
                    let record = DNSRecord(ts: Date(), qname: qname, resolvedIPs: response.answerAddresses)
                    self.dnsLogQueue.async { [dnsQueue = self.dnsQueue] in
                        try? dnsQueue?.append(record)
                    }
                }
            }
            if isComplete {
                self.forgetConnection(connection, for: endpoint)
            } else {
                self.pumpUpstreamResponses(connection, endpoint: endpoint)
            }
        }
    }

    private func forgetConnection(_ connection: Network.NWConnection, for endpoint: Network.NWEndpoint) {
        stateLock.lock()
        if connectionsByEndpoint[endpoint] === connection {
            connectionsByEndpoint[endpoint] = nil
        }
        stateLock.unlock()
    }

    /// Reads every outgoing datagram off `flow` and sends each on the
    /// shared connection for its destination, registering it in
    /// `pendingByTransactionID` first so the response, whenever and on
    /// whichever connection it arrives, can find its way back here.
    ///
    /// Confirmed against the real macOS 15 SDK by
    /// .github/workflows/macos-sentrydnsproxy-swift-build.yml: unlike an
    /// earlier version of this file assumed, `NEAppProxyUDPFlow` has no
    /// single upfront `remoteEndpoint` -- UDP is connectionless, so each
    /// datagram `readDatagrams` hands back carries its own destination as
    /// part of a `(Data, Network.NWEndpoint)` tuple (not NetworkExtension's
    /// older `NWHostEndpoint` class, which this SDK doesn't have at all).
    private func relay(_ flow: NEAppProxyUDPFlow) {
        func pumpFlowToUpstream() {
            flow.readDatagrams { [weak self] datagrams, error in
                // An empty (but non-nil, no-error) batch is how this API
                // signals the flow is done -- the system resolver's
                // ephemeral per-query UDP "session" has nothing more to
                // send, ever, which for a one-shot DNS query is almost
                // immediately after its single exchange. Found on real
                // hardware (2026-12-22): treating that the same as
                // "there's more, call me again" (the previous guard here
                // checked only `error == nil`, not emptiness) spun every
                // such flow at ~100% CPU forever once its one real
                // exchange finished -- confirmed via `sample`, which
                // showed nearly all CPU time inside this closure's own
                // immediate re-arming of itself.
                guard let self, let datagrams, !datagrams.isEmpty, error == nil else { return }
                for (datagram, endpoint) in datagrams {
                    if let transactionID = Self.transactionID(of: datagram) {
                        self.stateLock.lock()
                        let now = Date()
                        self.pendingByTransactionID = self.pendingByTransactionID.filter {
                            now.timeIntervalSince($0.value.ts) < Self.pendingQueryTimeout
                        }
                        self.pendingByTransactionID[transactionID] = PendingQuery(flow: flow, endpoint: endpoint, ts: now)
                        self.stateLock.unlock()
                    }
                    // Sent regardless of whether a transaction ID could
                    // be read above -- this proxy relays every byte it's
                    // handed, same as it always has; only the ability to
                    // route back whatever answer comes depends on it.
                    self.connection(for: endpoint).send(content: datagram, completion: .idempotent)
                }
                pumpFlowToUpstream()
            }
        }

        pumpFlowToUpstream()
    }
}
