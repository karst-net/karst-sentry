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
        guard let remote = udpFlow.remoteEndpoint as? NWHostEndpoint else { return false }

        udpFlow.open(withLocalEndpoint: nil) { [weak self] error in
            guard error == nil else { return }
            self?.relay(udpFlow, upstream: remote)
        }
        return true
    }

    /// Opens a connection to the real upstream resolver and pumps
    /// datagrams in both directions, parsing each one through
    /// `DNSMessage` purely for observation -- the bytes themselves pass
    /// through unmodified.
    ///
    /// NOTE for whoever finishes this in Xcode: this uses `Network`
    /// (`NWConnection`) for the upstream leg, deliberately distinct from
    /// `NetworkExtension`'s own `NWEndpoint`/`NWHostEndpoint` classes used
    /// for the flow side -- two different types share the name
    /// `NWEndpoint` across these two frameworks, which is the single
    /// easiest mistake to make wiring this up. Verify the exact
    /// `readDatagrams`/`writeDatagrams` closure signatures against the
    /// SDK you're building against; they've shifted slightly across macOS
    /// versions.
    private func relay(_ flow: NEAppProxyUDPFlow, upstream remote: NWHostEndpoint) {
        // Explicitly qualified: NetworkExtension and Network both export a
        // top-level `NWEndpoint` symbol, and the two are unrelated types.
        guard let port = Network.NWEndpoint.Port(remote.port) else { return }
        let connection = Network.NWConnection(
            host: Network.NWEndpoint.Host(remote.hostname), port: port, using: .udp
        )
        connection.start(queue: .global(qos: .utility))

        func pumpFlowToUpstream() {
            flow.readDatagrams { [weak self] datagrams, _, error in
                guard let datagrams, error == nil else { return }
                for datagram in datagrams {
                    if let query = DNSMessage(packet: datagram) {
                        // Observed for completeness; only the matching
                        // answer (with resolved addresses) is worth
                        // recording. Nothing is sent anywhere until the
                        // real response comes back below.
                        _ = query.qname
                    }
                    connection.send(content: datagram, completion: .idempotent)
                }
                pumpFlowToUpstream()
            }
        }

        func pumpUpstreamToFlow() {
            connection.receiveMessage { [weak self] data, _, _, error in
                guard let data, error == nil else { return }
                if let response = DNSMessage(packet: data), let qname = response.qname,
                   !response.answerAddresses.isEmpty {
                    try? self?.dnsQueue?.append(
                        DNSRecord(ts: Date(), qname: qname, resolvedIPs: response.answerAddresses)
                    )
                }
                flow.writeDatagrams([data], sentBy: [remote]) { _ in }
                pumpUpstreamToFlow()
            }
        }

        pumpFlowToUpstream()
        pumpUpstreamToFlow()
    }
}
