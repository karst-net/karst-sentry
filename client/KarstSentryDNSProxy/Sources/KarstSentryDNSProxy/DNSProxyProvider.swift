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
final class DNSProxyProvider: NEDNSProxyProvider {
    private var dnsQueue: DurableQueue<DNSRecord>?

    override func startProxy(options: [String: Any]?, completionHandler: @escaping (Error?) -> Void) {
        dnsQueue = SharedStorage.dnsQueue(appGroup: appGroupIdentifier)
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
            connection.receiveMessage { [weak self] data, _, _, error in
                guard let data, error == nil else { return }
                if let response = DNSMessage(packet: data), let qname = response.qname,
                   !response.answerAddresses.isEmpty {
                    try? self?.dnsQueue?.append(
                        DNSRecord(ts: Date(), qname: qname, resolvedIPs: response.answerAddresses)
                    )
                }
                Task { try? await flow.writeDatagrams([(data, endpoint)]) }
                pumpUpstreamToFlow(connection, endpoint: endpoint)
            }
        }

        func pumpFlowToUpstream() {
            flow.readDatagrams { datagrams, error in
                guard let datagrams, error == nil else { return }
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
