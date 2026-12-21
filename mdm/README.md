<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# Content filtering via a managed configuration profile

A macOS configuration profile (`.mobileconfig`), deployed through an
MDM (Jamf, in the motivating deployment), that routes every DNS query
on the managed Mac through [Cloudflare's "for Families" resolver][1],
which blocks known malware and adult-content domains by category.
This replaces a previous Cloudflare VPN/Gateway-based filter with the
same kind of category blocking, at the OS level, with zero blocklist
maintenance on karst-sentry's part — Cloudflare's own categorization
is what actually decides what's blocked, same as before.

[1]: https://blog.cloudflare.com/introducing-1-1-1-1-for-families/

## This is not karst-sentry's own DNS proxy

`client/KarstSentryDNSProxy` and `client/KarstSentryFilter` only
*observe* traffic and report it — see docs/THREAT-MODEL.md's "What it
captures" and every provider's own doc comment ("always allowing the
traffic through unmodified"). They do not, and after this change still
do not, block anything. The actual blocking here comes entirely from
Apple's own `com.apple.dnsSettings.managed` payload, pointing the
whole system at a different, filtering-capable upstream resolver — a
mechanism that exists independently of karst-sentry and would work
exactly the same on a Mac that never had karst-sentry installed at
all. The two are complementary, not the same thing: this profile
blocks; karst-sentry still only watches and reports what's left
(which, now, no longer includes most of what this profile blocks,
since the queries never resolve). This has **not** been confirmed on
real hardware whether `KarstSentryDNSProxy`'s own interception still
runs *in addition to* this profile's resolver change (plausible, since
a DNS proxy System Extension intercepts DNS flows independent of which
resolver the system is configured to use, so it would likely just see
the queries' destination upstream resolver changed, same as a normal
process would), or whether the two ever conflict — flag this if you
observe otherwise.

## Why YouTube needs no special exception

Cloudflare's family resolver (1.1.1.3 / `family.cloudflare-dns.com`)
blocks two categories: malware and adult content. It does not block
YouTube, social media, or anything else outside those two categories.
If a previous, separate rule (a Cloudflare Gateway policy, a Screen
Time restriction, anything else) was blocking YouTube specifically,
removing *that* rule — not adding anything to this profile — is what
"allowing YouTube" means here. This profile was written to match
exactly the "block malware and adult content, nothing more" scope; it
was never configured to block YouTube in the first place.

## Tamper resistance

`PayloadRemovalDisallowed: true` matches the same goal
docs/THREAT-MODEL.md already states for the System Extensions: a
standard (non-admin) account shouldn't be able to switch this off.
This is only actually enforced on a **supervised** Mac (ADE/DEP, or
otherwise supervised via Apple Configurator) — on an unsupervised Mac,
anyone with the Mac's own profile-removal password (which, depending
on how the Mac was set up, may just be any local admin password) can
still remove it locally regardless of this key. Removal *through the
MDM itself* — Jamf unassigning or deleting the profile — always works
either way; this key only affects local removal from the device.

## Deploying via Jamf Pro

Jamf Pro's own Configuration Profile editor doesn't have a built-in
"DNS Settings" payload type in its payload library as of this
writing — upload the `.mobileconfig` file directly instead:

1. **Computers → Configuration Profiles → New.**
2. Give it a name/category/scope as usual, but instead of building
   payloads through Jamf's own editor, use **Upload** (or your Jamf
   version's equivalent — sometimes under a "Custom Settings"-style
   payload with an "Upload File" option) and attach the `.mobileconfig`
   XML directly.
3. Scope it to the specific Mac (or a static/smart group containing
   it), not broadly — this is a per-device filtering decision, not an
   organization-wide default.
4. If the Mac is supervised, confirm `PayloadRemovalDisallowed` is
   actually honored in Jamf's own preview before deploying for real.

## Regenerating for a real deployment

`cloudflare-family-dns-filter.mobileconfig` in this directory ships
with placeholder `PayloadUUID`s (`00000000-...-000000000001`/`...002`)
and a placeholder `PayloadOrganization`. Before deploying to any real
device:

```sh
uuidgen  # run once per PayloadUUID in the file (there are two)
```

Replace both UUID values, and `PayloadOrganization` if you want
something other than the placeholder. Two profiles sharing a
`PayloadUUID` can silently fail to both install, or one can overwrite
the other, depending on the MDM — never reuse one across devices or
deployments.
