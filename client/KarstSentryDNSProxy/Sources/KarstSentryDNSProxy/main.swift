// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the karst-sentry contributors.

import NetworkExtension

// The entry point an `NEDNSProxyProvider` packaged as a System Extension
// needs, following karst-net/karst's packaging/macos/KarstPacketTunnel/
// Sources/KarstPacketTunnel/main.swift exactly (same shape, different
// provider type -- see that file's own comment for the full reasoning):
// `NEProvider.startSystemExtensionMode()` hands control to the
// NetworkExtension framework's own extension-hosting machinery, which
// instantiates `DNSProxyProvider` (named by `Info.plist`'s
// `NSExtensionPrincipalClass` and `NetworkExtension`/`NEProviderClasses`)
// once the system activates or connects this extension.
// `dispatchMain()` keeps the process alive afterward -- there is no
// `NSApplication.run()` equivalent here to block on instead.
autoreleasepool {
    NEProvider.startSystemExtensionMode()
}
dispatchMain()
