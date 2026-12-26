// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the karst-sentry contributors.

import Foundation
import Network
import NetworkExtension
import SentryCore
import os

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
    private let logger = Logger(subsystem: "net.karst.sentry", category: "DNSProxyProvider")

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
    /// dictionary.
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
    /// place -- UDP has no notion of one.
    private var statesByEndpoint: [Network.NWEndpoint: EndpointState] = [:]

    /// Everything a shared connection needs to multiplex many flows'
    /// queries onto itself: the connection, and the bookkeeping to route
    /// each response back to the flow whose query it answers.
    ///
    /// Found on real hardware (2026-12-22), first deploy of connection
    /// sharing: matching purely on each query's own client-chosen
    /// transaction ID broke real browsing ("not connected to the
    /// internet" on newly loaded pages) the first time two flows'
    /// queries collided on the same ID -- nothing stops two different
    /// flows (even to two different resolvers, since the first version
    /// of this pooling kept one pending table shared across every
    /// endpoint) from picking the same 16-bit ID, and when they do, the
    /// second registration silently overwrites the first's, so the
    /// first flow's real answer, whenever it arrives, is delivered to
    /// the wrong flow -- and the first flow itself never gets an answer
    /// at all. A real DNS forwarder handles this by never trusting the
    /// client's own ID for matching: it allocates its own ID per
    /// outbound query, guaranteed collision-free because it alone
    /// controls allocation, rewrites the query to carry that ID instead,
    /// and rewrites the response's ID back to the client's original
    /// before relaying -- transparent to the flow, which only ever sees
    /// the ID it itself chose.
    ///
    /// The ID *we* assign is drawn at random from the free ones, and a
    /// response is routed only if it also repeats the query's question
    /// (karst-sentry review, 2026-12-24: sequential IDs from one fixed
    /// source port, matched on ID alone, let an off-path sender answer
    /// any lookup by guessing the next ID). `DNSQueryRouter` in
    /// SentryCore does both, where it can be unit-tested.
    private final class EndpointState {
        let connection: Network.NWConnection
        var router = DNSQueryRouter<NEAppProxyUDPFlow>(timeout: DNSProxyProvider.pendingQueryTimeout)
        let createdAt = Date()
        /// Set once `lockedState(for:)` has rotated this connection out: it
        /// takes no new queries, but keeps reading until its last
        /// pending ones are answered or expire.
        var retired = false
        /// Updated every time this connection actually relays a
        /// response. Starts at creation, not some zero/far-past value,
        /// so a connection that has never answered anything yet reads
        /// as "quiet since creation", not as already-overdue.
        ///
        /// Exists for `lockedState(for:)`'s watchdog check -- see its own doc
        /// comment for why a connection going silently dead needs this
        /// instead of relying on `NWConnection`'s own state reporting.
        var lastResponseAt = Date()

        init(connection: Network.NWConnection) {
            self.connection = connection
        }
    }

    /// Dropped rather than kept forever: a query whose answer never
    /// comes back (lost, or the upstream resolver never responds) would
    /// otherwise sit in the pending table for the rest of this long-lived
    /// process's life, now that connections -- and so the pending-query
    /// bookkeeping alongside them -- outlive any single flow instead of
    /// being torn down with it.
    private static let pendingQueryTimeout: TimeInterval = 10

    /// How long a shared connection can go without relaying any
    /// response, while queries are still outstanding on it, before
    /// `lockedState(for:)` gives up on it and starts a fresh one.
    ///
    /// Found on real hardware (2026-12-22, recurring roughly hourly on
    /// `andersons-macbook-pro`): the whole proxy would silently stop
    /// answering *any* new query system-wide -- `systemextensionsctl`
    /// still showed it `[activated enabled]`, 0% CPU (a hang, not a
    /// crash or a busy loop), and only killing the process (which the
    /// OS then respawned fresh) recovered it. The likely cause:
    /// `pumpUpstreamResponses` only ever re-arms itself from inside
    /// `receiveMessage`'s own completion, so the receive loop depends
    /// entirely on that completion firing again -- but UDP has no
    /// connection to actually fail: if the upstream resolver (or the
    /// path to it) goes quietly unreachable, `NWConnection` can stay
    /// `.ready` indefinitely with nothing to report, since there is no
    /// handshake or ACK for it to notice is missing. `receiveMessage`'s
    /// completion then simply never fires again, and nothing here was
    /// watching for that -- a leaked, permanently-pending receive, not
    /// a retry loop, which is exactly why it costs 0% CPU while broken.
    ///
    /// Root cause confirmed 2026-12-23, once the watchdog's own
    /// replacement decisions were logged (karst-sentry#28): every
    /// single firing was against `fd7a:115c:a1e0::53` or
    /// `100.100.100.100` -- Tailscale's own local MagicDNS listener, not
    /// any real external resolver -- and every one lined up, to the
    /// second, with a `LinkChange: major, rebinding ...
    /// rebind-reason=[time-jumped(...)]` in `tailscaled`'s own log.
    /// `pmset -g log` confirmed the actual trigger: ordinary macOS
    /// "Maintenance Sleep" -- a brief sleep/wake cycle the OS does on
    /// its own every 10-25 minutes even with the lid open and the
    /// machine plugged in, nothing to do with the user's own activity
    /// (so an earlier check here, before this was understood, that
    /// found no *sleep/wake in one narrower window* ruled out the wrong
    /// thing: it just hadn't looked at a window with one of these in
    /// it). Each one makes Tailscale's magicsock treat the apparent
    /// clock jump as a possible network change and rebind, which
    /// transiently takes its local resolver down from this proxy's
    /// point of view. 20s was chosen with no real data behind it, before
    /// any of this was known; lowered to 5s now that it's clear what's
    /// actually being waited out -- a *local* resolver either answers
    /// in milliseconds or it's genuinely down, so there's nothing to
    /// gain by waiting the other 15s before saying so. This also likely
    /// explains #23 itself, not just the "times out, then works" reports
    /// made against this build's own logging: before this watchdog
    /// existed at all, one of these same rebinds landing on a connection
    /// with no detection behind it would have looked exactly like that
    /// issue's permanent, 0%-CPU hang.
    private static let deadConnectionTimeout: TimeInterval = 5

    /// When a shared connection is retired for a fresh one with a new
    /// source port -- see `DNSConnectionRotationPolicy`'s doc comment.
    private static let rotationPolicy = DNSConnectionRotationPolicy.default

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

    /// Looks up or creates the shared state (connection + pending-query
    /// table) for `endpoint`, starting the connection's own long-lived
    /// receive loop exactly once, the first time any flow needs it --
    /// not once per flow, the way it was when each flow had its own
    /// connection.
    ///
    /// Also the watchdog check point: an existing connection that has
    /// gone quiet for `deadConnectionTimeout` despite still having
    /// queries outstanding on it is replaced here rather than reused --
    /// see `deadConnectionTimeout`'s own doc comment for why this can't
    /// instead just wait for `NWConnection` to report the failure
    /// itself. Checked lazily, on the next query that needs this
    /// endpoint, rather than on a timer -- same lazy-cleanup style as
    /// the pending-table pruning in `DNSQueryRouter.route`, and it only matters exactly
    /// when a new query is about to be routed through it.
    ///
    /// Also where a healthy connection is rotated out once
    /// `rotationPolicy` says so, so queries don't all leave from one
    /// fixed source port.
    ///
    /// The caller must hold `stateLock`, and keep holding it while it
    /// routes its query on the returned state, so a rotation on another
    /// flow's thread can't retire the state in between.
    private func lockedState(for endpoint: Network.NWEndpoint) -> EndpointState {
        if let existing = statesByEndpoint[endpoint] {
            let now = Date()
            existing.router.pruneExpired(now: now)
            let quietFor = now.timeIntervalSince(existing.lastResponseAt)
            let isDead = quietFor >= Self.deadConnectionTimeout && !existing.router.isEmpty
            if !isDead {
                guard Self.rotationPolicy.shouldRotate(
                    queriesRouted: existing.router.queriesRouted, createdAt: existing.createdAt, now: now
                ) else {
                    return existing
                }
                retire(existing, for: endpoint)
                return newState(for: endpoint)
            }
            // The one log line this watchdog is actually for: without
            // it, a query that times out while this branch silently
            // replaces the connection underneath it leaves zero trace
            // of why -- found while investigating a real "timed out on
            // first try, worked on retry" report with nothing in the
            // logs to confirm or rule this watchdog in or out.
            let endpointDescription = String(describing: endpoint)
            let abandonedCount = existing.router.pendingCount
            logger.warning(
                "watchdog: \(endpointDescription, privacy: .public) has been quiet for \(quietFor, format: .fixed(precision: 1))s with \(abandonedCount, privacy: .public) quer(ies) still pending on it -- replacing its connection"
            )
            existing.connection.cancel()
            statesByEndpoint[endpoint] = nil
        }
        return newState(for: endpoint)
    }

    /// Caller holds `stateLock`.
    private func newState(for endpoint: Network.NWEndpoint) -> EndpointState {
        let upstream = Network.NWConnection(to: endpoint, using: .udp)
        upstream.start(queue: .global(qos: .utility))
        let newState = EndpointState(connection: upstream)
        statesByEndpoint[endpoint] = newState
        pumpUpstreamResponses(newState, endpoint: endpoint)
        return newState
    }

    /// Takes `state` out of service for new queries. Its receive loop
    /// keeps routing answers to the queries already sent on it and
    /// cancels the connection once none are left; the timer is the
    /// backstop for answers that never come, since by then every
    /// pending query on it has expired anyway. Caller holds `stateLock`.
    private func retire(_ state: EndpointState, for endpoint: Network.NWEndpoint) {
        statesByEndpoint[endpoint] = nil
        state.retired = true
        if state.router.isEmpty {
            state.connection.cancel()
            return
        }
        let connectionBox = UncheckedSendableBox(value: state.connection)
        DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + Self.pendingQueryTimeout) {
            connectionBox.value.cancel()
        }
    }

    /// Reads every response off one shared connection for as long as it
    /// stays open, routing each one back to whichever flow's pending
    /// query it answers -- same ID *and* same question, per
    /// `DNSQueryRouter` -- with the ID rewritten back to that flow's own
    /// original choice. A response that matches nothing is dropped, and
    /// nothing from it is logged: what the DNS queue records drives
    /// correlation, so a forged answer must not reach it either.
    private func pumpUpstreamResponses(_ state: EndpointState, endpoint: Network.NWEndpoint) {
        state.connection.receiveMessage { [weak self] data, _, isComplete, error in
            guard let self else { return }
            // `isComplete`/`error` is how this API signals the
            // connection is done -- same role as `readDatagrams`'s
            // empty array in `pumpFlowToUpstream` below, and the same
            // mistake (ignoring it and recursing anyway) pegged the CPU
            // here too before it was fixed.
            guard let data, !data.isEmpty, error == nil else {
                self.forgetState(state, for: endpoint)
                return
            }
            self.stateLock.lock()
            let now = Date()
            let result = state.router.match(response: data, now: now)
            // Only a routed answer counts as the connection being alive:
            // stray or forged packets shouldn't hold off the watchdog.
            if case .success = result {
                state.lastResponseAt = now
            }
            // Two plain reads, not `a && b`: `&&`'s right side is an
            // autoclosure, and capturing `state` in one inside this
            // @Sendable completion is a Swift 6 error, not a warning.
            let isRetired = state.retired
            let isEmpty = state.router.isEmpty
            let drained = isRetired && isEmpty
            self.stateLock.unlock()

            switch result {
            case .success(let match):
                // Relay first, log after -- found on real hardware
                // (2026-12-22): a page with many near-simultaneous
                // lookups took visibly many seconds to load, with a
                // multi-second CPU spike alongside it, because the
                // previous order ran dnsQueue.append -- a synchronous,
                // lock-serialized disk write -- before relaying the
                // reply, so every one of those lookups' real answers
                // sat blocked behind that write.
                let flowBox = UncheckedSendableBox(value: match.token)
                let response = match.response
                Task { try? await flowBox.value.writeDatagrams([(response, endpoint)]) }
                if let message = DNSMessage(packet: response), let qname = message.qname,
                   !message.answerAddresses.isEmpty {
                    let record = DNSRecord(ts: Date(), qname: qname, resolvedIPs: message.answerAddresses)
                    self.dnsLogQueue.async { [dnsQueue = self.dnsQueue] in
                        try? dnsQueue?.append(record)
                    }
                }
            case .failure(.questionMismatch):
                let endpointDescription = String(describing: endpoint)
                self.logger.notice(
                    "dropped a response from \(endpointDescription, privacy: .public) whose question doesn't match the pending query with its ID"
                )
            case .failure:
                break
            }

            if drained {
                state.connection.cancel()
            } else if isComplete {
                self.forgetState(state, for: endpoint)
            } else {
                self.pumpUpstreamResponses(state, endpoint: endpoint)
            }
        }
    }

    private func forgetState(_ state: EndpointState, for endpoint: Network.NWEndpoint) {
        stateLock.lock()
        if statesByEndpoint[endpoint] === state {
            statesByEndpoint[endpoint] = nil
        }
        stateLock.unlock()
    }

    /// Reads every outgoing datagram off `flow`, rewrites its transaction
    /// ID to a random one *we* allocate (guaranteed free within this
    /// connection's own pending table, so two flows can never collide
    /// the way client-chosen IDs could -- see `EndpointState`'s doc
    /// comment), and sends the rewritten datagram on the shared
    /// connection for its destination.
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
                    self.stateLock.lock()
                    let state = self.lockedState(for: endpoint)
                    let routed = state.router.route(query: datagram, from: flow, now: Date())
                    self.stateLock.unlock()
                    // A query with no single parseable question is still
                    // sent as is -- this proxy relays every byte it's
                    // handed, same as it always has -- but with nothing to
                    // check an answer against, none will be routed back.
                    state.connection.send(content: routed ?? datagram, completion: .idempotent)
                }
                pumpFlowToUpstream()
            }
        }

        pumpFlowToUpstream()
    }
}
