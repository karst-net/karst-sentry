#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright the karst-sentry contributors.
#
# Stage KarstSentryStatus.app with both system extensions nested inside it,
# and sign all three when Apple credentials are present. Modeled on
# karst-net/karst's scripts/build-macos-pkg.sh — see that script's own
# header comment for the full reasoning behind the pieces copied here
# unchanged (why signing is conditional rather than required, why a
# provisioning profile has to land inside Contents/ before codesign runs
# and not after, why the inner bundles must be signed before the outer one
# that seals them). karst-sentry has no Rust/FFI component and ships one
# .app, not a .pkg (no pkgbuild/productbuild/notarization step) — this is
# a deliberate, smaller scope than that script's: enough to actually test
# real System Extension activation on hardware, not a release pipeline.
#
# ## Credentials
#
#   KARST_SENTRY_CODESIGN_IDENTITY           "Developer ID Application: ..."
#   KARST_SENTRY_PROVISION_PROFILE_STATUS    path to KarstSentryStatus.app's
#                                             Developer ID .provisionprofile
#   KARST_SENTRY_PROVISION_PROFILE_DNSPROXY  same, for the DNS proxy extension
#   KARST_SENTRY_PROVISION_PROFILE_FILTER    same, for the filter extension
#
# Each provisioning-profile variable exists for the same reason karst's own
# script's header comment gives: a build signed with a real Developer ID
# certificate still fails AMFI's separate "is this specific restricted
# capability authorized for this specific App ID" check
# (com.apple.developer.networking.networkextension,
# com.apple.developer.system-extension.install) without one — notarization
# answers Gatekeeper's question, not AMFI's. Unlike karst's own two
# profiles, these three were generated via the App Store Connect API
# (2026-12-21) rather than the Developer Portal UI, since the public API
# has no App Groups resource at all (confirmed: GET /v1/appGroups 404s,
# "the path provided does not match a defined resource type") — the
# com.apple.security.application-groups entitlement these three profiles
# actually grant came back as a team-wide wildcard (`<TEAMID>.*`), not the
# literal `group.net.karst.sentry` each entitlements file declares. Whether
# a wildcarded profile entitlement actually satisfies a literal app-group
# request at runtime is not yet verified on real hardware — flagged here,
# not assumed either way.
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
  echo "==> building $product" >&2
  (cd "$root/$package" && swift build -c release --product "$product") >&2
  local bin_dir
  bin_dir="$(cd "$root/$package" && swift build -c release --product "$product" --show-bin-path 2>/dev/null)"
  local bin="$bin_dir/$product"
  [ -x "$bin" ] || { echo "error: $product build did not produce $bin" >&2; exit 1; }
  echo "$bin"
}

status_bin="$(build_product KarstSentryStatus KarstSentryStatus)"
dnsproxy_bin="$(build_product KarstSentryDNSProxy KarstSentryDNSProxy)"
filter_bin="$(build_product KarstSentryFilter KarstSentryFilter)"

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
  embed_profile() {
    local var_name="$1" bundle="$2" label="$3"
    local profile="${!var_name:-}"
    if [ -n "$profile" ]; then
      echo "==> embedding $label's provisioning profile"
      cp "$profile" "$bundle/Contents/embedded.provisionprofile"
    else
      echo "==> no \$$var_name: $label's restricted entitlements will not" \
        "validate -- AMFI refuses to launch it even fully signed"
    fi
  }

  # Inner bundles first, outer app last: codesign on a bundle seals
  # everything already inside Contents/ at the moment it runs, so a nested
  # bundle signed after its container would leave the container's
  # signature covering an unsigned inner one (Apple's own signing-order
  # requirement, not a karst-sentry convention -- karst's own script notes
  # the same for its one extension).
  embed_profile KARST_SENTRY_PROVISION_PROFILE_DNSPROXY "$dnsproxy_ext" "net.karst.sentry.dnsproxy.systemextension"
  echo "==> codesign net.karst.sentry.dnsproxy.systemextension"
  codesign_with_timestamp \
    --entitlements "$root/KarstSentryDNSProxy/DNSProxy.entitlements" \
    --sign "$codesign_identity" "$dnsproxy_ext"
  codesign --verify --strict --verbose=2 "$dnsproxy_ext"

  embed_profile KARST_SENTRY_PROVISION_PROFILE_FILTER "$filter_ext" "net.karst.sentry.filter.systemextension"
  echo "==> codesign net.karst.sentry.filter.systemextension"
  codesign_with_timestamp \
    --entitlements "$root/KarstSentryFilter/Filter.entitlements" \
    --sign "$codesign_identity" "$filter_ext"
  codesign --verify --strict --verbose=2 "$filter_ext"

  embed_profile KARST_SENTRY_PROVISION_PROFILE_STATUS "$app" "KarstSentryStatus.app"
  echo "==> codesign KarstSentryStatus.app"
  # One pass over the whole bundle, the two already-signed extensions
  # included -- their nested signatures survive being sealed into this
  # outer one, the same as any other signed nested bundle would.
  codesign_with_timestamp \
    --entitlements "$root/KarstSentryStatus/Status.entitlements" \
    --sign "$codesign_identity" "$app"
  codesign --verify --strict --verbose=2 "$app"
else
  echo "==> no Developer ID Application identity: $app and both extensions will be UNSIGNED"
  [ "$require_signing" -eq 0 ] || { echo "error: --require-signing" >&2; exit 1; }
fi

echo "==> $app"
