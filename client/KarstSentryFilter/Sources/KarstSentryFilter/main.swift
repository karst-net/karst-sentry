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

// Runs for as long as this process does, independent of
// `startFilter`/`stopFilter`'s own provider lifecycle -- see
// CorrelationTimer's own doc comment for why this lives here at all
// rather than in the host app. `correlationTimer` is a top-level `let`,
// so it (and the `DispatchSourceTimer` it holds) stays alive for the
// process's lifetime, same as `dispatchMain()` below never returning.
let correlationTimer = CorrelationTimer()
correlationTimer?.start()

dispatchMain()
