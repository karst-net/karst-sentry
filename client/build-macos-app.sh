#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright the karst-sentry contributors.
#
# Stage KarstSentryStatus.app with both system extensions nested inside it,
# sign all three when Apple credentials are present, and notarize +
# staple when notary credentials are present too. Modeled on karst-net/
# karst's scripts/build-macos-pkg.sh — see that script's own header comment
# for the full reasoning behind the pieces copied here unchanged (why
# signing is conditional rather than required, why a provisioning profile
# has to land inside Contents/ before codesign runs and not after, why the
# inner bundles must be signed before the outer one that seals them).
# karst-sentry has no Rust/FFI component and ships one .app, not a .pkg
# (no pkgbuild/productbuild step) — a deliberate, smaller scope than that
# script's, but notarization turned out not to be optional the way that
# script's own header comment assumes for itself: see below.
#
# ## Credentials
#
#   KARST_SENTRY_CODESIGN_IDENTITY           "Developer ID Application: ..."
#   KARST_SENTRY_PROVISION_PROFILE_STATUS    path to KarstSentryStatus.app's
#                                             Developer ID .provisionprofile
#   KARST_SENTRY_PROVISION_PROFILE_DNSPROXY  same, for the DNS proxy extension
#   KARST_SENTRY_PROVISION_PROFILE_FILTER    same, for the filter extension
#   KARST_SENTRY_PROVISION_PROFILE_REPORTER  same, for the reporter LaunchDaemon
#   KARST_SENTRY_NOTARY_KEY     path to the App Store Connect .p8 private key
#   KARST_SENTRY_NOTARY_KEY_ID  its key id
#   KARST_SENTRY_NOTARY_ISSUER  the issuer UUID
#
# Under --require-signing all four profiles are required: a missing one,
# an empty or unreadable file, or a profile for a different App ID than the
# bundle's entitlements name stops the build. Without the flag each of those
# is only a warning, so a local or unsigned build still works.
#
# Each provisioning-profile variable exists for the same reason karst's own
# script's header comment gives: a build signed with a real Developer ID
# certificate still fails AMFI's separate "is this specific restricted
# capability authorized for this specific App ID" check
# (com.apple.developer.networking.networkextension,
# com.apple.developer.system-extension.install) without one. Unlike karst's
# own two profiles, these three were generated via the App Store Connect
# API (2026-12-21) rather than the Developer Portal UI, since the public
# API has no App Groups resource at all (confirmed: GET /v1/appGroups
# 404s, "the path provided does not match a defined resource type") — the
# com.apple.security.application-groups entitlement these three profiles
# actually grant came back as a team-wide wildcard (`<TEAMID>.*`), not the
# literal `group.net.karst.sentry` each entitlements file declares. That
# wildcard turned out fine in practice: codesign embeds the literal value
# from each entitlements file regardless of what the profile itself
# carries, confirmed by reading it back from a real signed build.
#
# karst's own script treats notarization as answering only Gatekeeper's
# question ("is this trustworthy code"), separate from AMFI's ("is this
# restricted capability authorized") — true for *launching* a plain
# Developer ID app, but not for *activating* a System Extension: found on
# real hardware (2026-12-21), not anticipated, that `sysextd` itself
# rejects a correctly signed, correctly provisioned bundle outright with
# `OSSystemExtensionErrorDomain Code=8 "code signature invalid"` until it
# is also notarized and stapled — at which point the exact same bundle's
# activation request is accepted and moves to `[activated waiting for
# user]` in `systemextensionsctl list`. So unlike build-macos-pkg.sh,
# which can genuinely ship an unsigned, unnotarized build and say so
# loudly, an unnotarized build here cannot activate at all, signed or not.
# Still conditional rather than required below, for the same reason that
# script gives (no secrets on a fork's pull requests), but know that
# --require-signing without notary credentials produces a build that
# cannot do the one thing it exists to test.
#
#
# The identity may be left unset and will then be looked up in the keychain.

set -euo pipefail

require_signing=0
while [ $# -gt 0 ]; do
  case "$1" in
    --require-signing)
      require_signing=1
      shift
      ;;
    *)
      echo "usage: $0 [--require-signing]" >&2
      exit 2
      ;;
  esac
done

if [ "$(uname -s)" != "Darwin" ]; then
  echo "error: this stages a macOS .app bundle and needs macOS -- codesign" >&2
  echo "       has no Linux equivalent." >&2
  exit 1
fi

root="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
version="${VERSION:-0.0.0+git.$(git -C "$root" rev-parse --short HEAD 2>/dev/null || echo unknown)}"
# Same split as karst's own script: pkg_version is the strict plain-dotted
# number plutil's CFBundleShortVersionString wants; bundle_version is a
# monotonically increasing build id so sysextd notices a rebuild at all
# (karst#159 -- see that script's own comment on CFBundleVersion for the
# real-hardware failure mode this avoids: silently running the first build
# ever staged, forever, until the extension is removed and the Mac rebooted).
pkg_version="${version%%[-+]*}"
bundle_version="$(date -u +%Y%m%d%H%M%S)"

dist="$root/dist"
rm -rf "$dist"
mkdir -p "$dist"

build_product() {
  local package="$1" product="$2"
  # Every status/log line here must go to stderr, not stdout: the caller
  # captures this function's stdout as the bin path via command
  # substitution, and `swift build`'s own build-log output landing on
  # stdout too silently prepends hundreds of lines of log text onto that
  # path string -- found by running this, not anticipated: `cp` then fails
  # with "No such file or directory" on what looks like a garbled path, and
  # the real bin path is sitting unnoticed on the log's very last line.
  echo "==> building $product (universal: arm64 + x86_64)" >&2
  # Both target Macs seen so far (vm-mac, Apple Silicon; andersons-macbook-pro,
  # Intel) need to run the exact same signed+notarized build -- CI only runs
  # on Apple Silicon runners (GitHub has no Intel macOS runner left to build
  # an x86_64 slice natively), but cross-compiling the other slice from here
  # needs no real Intel hardware: the macOS SDK ships both architectures'
  # standard libraries regardless of which one the host CPU is.
  (cd "$root/$package" && swift build -c release --arch arm64 --arch x86_64 --product "$product") >&2
  local bin_dir
  bin_dir="$(cd "$root/$package" && swift build -c release --arch arm64 --arch x86_64 --product "$product" --show-bin-path 2>/dev/null)"
  local bin="$bin_dir/$product"
  [ -x "$bin" ] || { echo "error: $product build did not produce $bin" >&2; exit 1; }
  echo "$bin"
}

status_bin="$(build_product KarstSentryStatus KarstSentryStatus)"
dnsproxy_bin="$(build_product KarstSentryDNSProxy KarstSentryDNSProxy)"
filter_bin="$(build_product KarstSentryFilter KarstSentryFilter)"
reporter_bin="$(build_product KarstSentryReporter KarstSentryReporter)"

stage_bundle() {
  local bundle="$1" binary_name="$2" binary_path="$3" info_plist="$4"
  mkdir -p "$bundle/Contents/MacOS"
  cp "$binary_path" "$bundle/Contents/MacOS/$binary_name"
  chmod 0755 "$bundle/Contents/MacOS/$binary_name"
  cp "$info_plist" "$bundle/Contents/Info.plist"
  plutil -replace CFBundleShortVersionString -string "$pkg_version" "$bundle/Contents/Info.plist"
  plutil -replace CFBundleVersion -string "$bundle_version" "$bundle/Contents/Info.plist"
}

echo "==> staging KarstSentryStatus.app"
app="$dist/KarstSentryStatus.app"
stage_bundle "$app" KarstSentryStatus "$status_bin" "$root/KarstSentryStatus/Info.plist"

# A system extension ships embedded inside its host app's bundle at
# Contents/Library/SystemExtensions/<bundle-id>.systemextension/ -- Apple's
# own distribution requirement (karst's own build-macos-pkg.sh notes the
# same for its one extension), and the directory name must be the bundle id
# exactly, not merely declared inside the nested Info.plist.
echo "==> staging net.karst.sentry.dnsproxy.systemextension"
dnsproxy_ext="$app/Contents/Library/SystemExtensions/net.karst.sentry.dnsproxy.systemextension"
stage_bundle "$dnsproxy_ext" KarstSentryDNSProxy "$dnsproxy_bin" "$root/KarstSentryDNSProxy/Info.plist"

echo "==> staging net.karst.sentry.filter.systemextension"
filter_ext="$app/Contents/Library/SystemExtensions/net.karst.sentry.filter.systemextension"
stage_bundle "$filter_ext" KarstSentryFilter "$filter_bin" "$root/KarstSentryFilter/Info.plist"

# Not a .systemextension bundle like the two above, but (unlike a plain
# LaunchDaemon helper with no bundle at all, which is what this was
# until real hardware said otherwise -- see
# KarstSentryReporter/Info.plist's own header comment) still staged via
# stage_bundle as a real, minimal net.karst.sentry.reporter.app: amfid's
# embedded-provisioning-profile lookup needs a bundle structure to find
# one at all. Its own launchd plist sits one level up, directly in
# LaunchDaemons/ (not inside the .app), at the exact path
# SMAppService.daemon(plistName:) requires
# (Contents/Library/LaunchDaemons/<label>.plist) inside the OUTER app
# bundle -- ProgramArguments inside it points back down into this one.
echo "==> staging net.karst.sentry.reporter"
reporter_dir="$app/Contents/Library/LaunchDaemons"
mkdir -p "$reporter_dir"
reporter_app="$reporter_dir/net.karst.sentry.reporter.app"
stage_bundle "$reporter_app" net.karst.sentry.reporter "$reporter_bin" "$root/KarstSentryReporter/Info.plist"
cp "$root/KarstSentryReporter/net.karst.sentry.reporter.plist" "$reporter_dir/net.karst.sentry.reporter.plist"

# ── signing ──────────────────────────────────────────────────────────────
# Same two helpers as karst's own build-macos-pkg.sh, unchanged.
find_identity() {
  security find-identity -v -p "$2" 2>/dev/null \
    | grep "$1" | head -1 | sed 's/.*"\(.*\)"/\1/'
}

codesign_with_timestamp() {
  local attempt=1
  local maximum_attempts=3

  while ! codesign --force --options runtime --timestamp "$@"; do
    if [ "$attempt" -ge "$maximum_attempts" ]; then
      echo "error: codesign could not obtain a secure timestamp after $attempt attempts" >&2
      return 1
    fi
    echo "warning: codesign timestamp attempt $attempt failed; retrying" >&2
    attempt=$((attempt + 1))
    sleep 5
  done
}

codesign_identity="${KARST_SENTRY_CODESIGN_IDENTITY:-$(find_identity 'Developer ID Application' codesigning || true)}"

if [ -n "$codesign_identity" ]; then
  # A missing or wrong profile is only a warning on a plain local build, but
  # fatal under --require-signing: CI used to ship a signed app whose
  # reporter had no profile at all, which launchd then refuses to spawn on
  # a managed Mac (Reporter.entitlements' header comment has the detail),
  # and the only sign of it was one warning line in the build log.
  profile_problem() {
    if [ "$require_signing" -eq 1 ]; then
      echo "error: $* (--require-signing)" >&2
      exit 1
    fi
    echo "warning: $*" >&2
  }

  embed_profile() {
    local var_name="$1" bundle="$2" label="$3" entitlements="$4"
    local profile="${!var_name:-}"
    if [ -z "$profile" ]; then
      profile_problem "no \$$var_name: $label's restricted entitlements will" \
        "not validate -- AMFI refuses to launch it even fully signed"
      return 0
    fi
    if [ ! -s "$profile" ]; then
      profile_problem "\$$var_name ($profile) is missing or empty"
      return 0
    fi

    # Check the profile is actually for this bundle's App ID before
    # embedding it, so a swapped or stale secret fails here and not on
    # the target Mac.
    local decoded want got
    decoded="$(mktemp "${TMPDIR:-/tmp}/karst-sentry-profile.XXXXXX")"
    if ! security cms -D -i "$profile" > "$decoded" 2>/dev/null; then
      rm -f "$decoded"
      profile_problem "\$$var_name ($profile) is not a readable provisioning profile"
      return 0
    fi
    want="$(/usr/libexec/PlistBuddy -c 'Print :com.apple.application-identifier' "$entitlements")"
    got="$(/usr/libexec/PlistBuddy -c 'Print :Entitlements:com.apple.application-identifier' "$decoded" 2>/dev/null || true)"
    rm -f "$decoded"
    if [ "$got" != "$want" ]; then
      profile_problem "\$$var_name is for App ID '${got:-<none>}', but $label needs '$want'"
      return 0
    fi

    echo "==> embedding $label's provisioning profile ($got)"
    cp "$profile" "$bundle/Contents/embedded.provisionprofile"
  }

  # Inner bundles first, outer app last: codesign on a bundle seals
  # everything already inside Contents/ at the moment it runs, so a nested
  # bundle signed after its container would leave the container's
  # signature covering an unsigned inner one (Apple's own signing-order
  # requirement, not a karst-sentry convention -- karst's own script notes
  # the same for its one extension).
  embed_profile KARST_SENTRY_PROVISION_PROFILE_DNSPROXY "$dnsproxy_ext" "net.karst.sentry.dnsproxy.systemextension" \
    "$root/KarstSentryDNSProxy/DNSProxy.entitlements"
  echo "==> codesign net.karst.sentry.dnsproxy.systemextension"
  codesign_with_timestamp \
    --entitlements "$root/KarstSentryDNSProxy/DNSProxy.entitlements" \
    --sign "$codesign_identity" "$dnsproxy_ext"
  codesign --verify --strict --verbose=2 "$dnsproxy_ext"

  embed_profile KARST_SENTRY_PROVISION_PROFILE_FILTER "$filter_ext" "net.karst.sentry.filter.systemextension" \
    "$root/KarstSentryFilter/Filter.entitlements"
  echo "==> codesign net.karst.sentry.filter.systemextension"
  codesign_with_timestamp \
    --entitlements "$root/KarstSentryFilter/Filter.entitlements" \
    --sign "$codesign_identity" "$filter_ext"
  codesign --verify --strict --verbose=2 "$filter_ext"

  embed_profile KARST_SENTRY_PROVISION_PROFILE_REPORTER "$reporter_app" "net.karst.sentry.reporter.app" \
    "$root/KarstSentryReporter/Reporter.entitlements"
  echo "==> codesign net.karst.sentry.reporter.app"
  codesign_with_timestamp \
    --entitlements "$root/KarstSentryReporter/Reporter.entitlements" \
    --sign "$codesign_identity" "$reporter_app"
  codesign --verify --strict --verbose=2 "$reporter_app"

  embed_profile KARST_SENTRY_PROVISION_PROFILE_STATUS "$app" "KarstSentryStatus.app" \
    "$root/KarstSentryStatus/Status.entitlements"
  echo "==> codesign KarstSentryStatus.app"
  # One pass over the whole bundle, the two already-signed extensions
  # included -- their nested signatures survive being sealed into this
  # outer one, the same as any other signed nested bundle would.
  codesign_with_timestamp \
    --entitlements "$root/KarstSentryStatus/Status.entitlements" \
    --sign "$codesign_identity" "$app"
  codesign --verify --strict --verbose=2 "$app"
else
  echo "==> no Developer ID Application identity: $app, both extensions, and the reporter daemon will be UNSIGNED"
  [ "$require_signing" -eq 0 ] || { echo "error: --require-signing" >&2; exit 1; }
fi

# ── notarization ─────────────────────────────────────────────────────────
# Not optional here the way it is for karst's own build-macos-pkg.sh -- see
# this script's own header comment: an un-notarized $app's System
# Extensions cannot activate at all (OSSystemExtensionErrorDomain Code=8
# "code signature invalid"), found on real hardware, signed or not.
if [ -n "${KARST_SENTRY_NOTARY_KEY:-}" ] && [ -n "${KARST_SENTRY_NOTARY_KEY_ID:-}" ] \
   && [ -n "${KARST_SENTRY_NOTARY_ISSUER:-}" ]; then
  # notarytool takes a .zip/.pkg/.dmg, not a bare .app -- ditto, not zip,
  # for the same reason the CI workflow that calls this script archives
  # the final output the same way: it preserves the bundle's exact
  # structure and permission bits through the round trip.
  notarize_zip="$dist/KarstSentryStatus.notarize.zip"
  ditto -c -k --keepParent "$app" "$notarize_zip"
  echo "==> notarytool submit (this takes minutes, not seconds)"
  xcrun notarytool submit "$notarize_zip" \
    --key "$KARST_SENTRY_NOTARY_KEY" \
    --key-id "$KARST_SENTRY_NOTARY_KEY_ID" \
    --issuer "$KARST_SENTRY_NOTARY_ISSUER" \
    --wait
  rm -f "$notarize_zip"

  echo "==> stapler"
  xcrun stapler staple "$app"
  xcrun stapler validate "$app"
  spctl --assess --type execute -vv "$app" || true
else
  echo "==> no notarytool credentials: $app is NOT notarized"
  echo "    its System Extensions will not be able to activate even fully signed"
  [ "$require_signing" -eq 0 ] || { echo "error: --require-signing" >&2; exit 1; }
fi

echo "==> $app"
