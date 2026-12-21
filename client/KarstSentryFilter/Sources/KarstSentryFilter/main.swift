// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the karst-sentry contributors.

import NetworkExtension

// Same shape as KarstSentryDNSProxy/Sources/KarstSentryDNSProxy/main.swift
// and, before that, karst-net/karst's KarstPacketTunnel/main.swift -- see
// either for the full reasoning. `NEFilterDataProvider` is a `NEProvider`
// too, so the same System-Extension entry point applies.
autoreleasepool {
    NEProvider.startSystemExtensionMode()
}
dispatchMain()
