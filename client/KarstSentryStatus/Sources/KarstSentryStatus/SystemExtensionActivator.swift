// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the karst-sentry contributors.

import Foundation
import SystemExtensions

/// Submits and tracks one `OSSystemExtensionRequest`. Adapted directly
/// from karst-net/karst's packaging/macos/KarstStatus/Sources/KarstStatus/
/// SystemExtensionActivator.swift, which that project's own comment notes
/// was "verified end to end on real hardware" -- reused close to verbatim
/// rather than re-derived, since nothing about activation here differs
/// from activating a packet-tunnel extension; only the identifiers passed
/// in differ (`net.karst.sentry.dnsproxy` / `net.karst.sentry.filter`,
/// not yet run on real hardware themselves -- that verification still
/// needs to happen here independently).
///
/// A system extension does not run just because its bundle exists inside
/// the host app -- macOS refuses to launch it until the host app asks,
/// once, and either an MDM profile pre-approves the request or the user
/// clicks through the resulting System Settings prompt.
final class SystemExtensionActivator: NSObject, OSSystemExtensionRequestDelegate {
    /// Held for the request's lifetime -- `OSSystemExtensionManager` does
    /// not retain its delegate.
    private static var current: SystemExtensionActivator?

    private let completion: (Result<OSSystemExtensionRequest.Result, Error>) -> Void

    private init(completion: @escaping (Result<OSSystemExtensionRequest.Result, Error>) -> Void) {
        self.completion = completion
    }

    /// Ask macOS to activate `extensionIdentifier` -- e.g.
    /// `net.karst.sentry.dnsproxy` (`KarstSentryDNSProxy/Info.plist`'s
    /// `CFBundleIdentifier`) or `net.karst.sentry.filter`, once a real
    /// signed build of each exists to pass here.
    static func activate(
        extensionIdentifier: String,
        completion: @escaping (Result<OSSystemExtensionRequest.Result, Error>) -> Void
    ) {
        let activator = SystemExtensionActivator(completion: completion)
        current = activator
        let request = OSSystemExtensionRequest.activationRequest(
            forExtensionWithIdentifier: extensionIdentifier,
            queue: .main
        )
        request.delegate = activator
        OSSystemExtensionManager.shared.submitRequest(request)
    }

    func request(
        _ request: OSSystemExtensionRequest,
        didFinishWithResult result: OSSystemExtensionRequest.Result
    ) {
        completion(.success(result))
        Self.current = nil
    }

    func request(_ request: OSSystemExtensionRequest, didFailWithError error: Error) {
        completion(.failure(error))
        Self.current = nil
    }

    /// Fires once macOS is waiting on the user (or an MDM profile) to
    /// approve the request in System Settings -- this call does not
    /// itself resolve the request; that arrives later via
    /// `didFinishWithResult`/`didFailWithError`.
    func requestNeedsUserApproval(_ request: OSSystemExtensionRequest) {}

    /// Only asked when a different version of this same extension is
    /// already installed. `.replace` unconditionally: a build that ships
    /// a new bundle wants that bundle running, not the one it replaced.
    func request(
        _ request: OSSystemExtensionRequest,
        actionForReplacingExtension existing: OSSystemExtensionProperties,
        withExtension ext: OSSystemExtensionProperties
    ) -> OSSystemExtensionRequest.ReplacementAction {
        .replace
    }
}
