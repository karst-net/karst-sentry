// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the karst-sentry contributors.

/// The App Group identifier shared by all three targets (App,
/// KarstSentryDNSProxy, KarstSentryFilter). Must exactly match what's
/// configured in each target's Signing & Capabilities in Xcode -- see
/// client/README.md. Defined once here, in the package all three targets
/// already depend on, so it can't drift between them.
public let appGroupIdentifier = "group.net.karst.sentry"
