// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the karst-sentry contributors.

package dashboard

import "strings"

// domainCategories is a static, best-effort domain -> category lookup.
// Deliberately not derived from any live classification service: a
// prototype at personal scale doesn't need one, and a static table keeps
// this fully offline and free of a dependency that could itself leak
// which domains are being looked up. Keyed by registrable domain (the
// last two labels, e.g. "google.com") since that's what categoryFor
// reduces every candidate to before looking up -- a subdomain like
// "mail.google.com" matches via that reduction, not a separate entry.
// Anything not listed here falls back to "Other" rather than guessing.
var domainCategories = map[string]string{
	// Search / portals
	"google.com": "Search", "bing.com": "Search", "duckduckgo.com": "Search",

	// Social media
	"facebook.com": "Social Media", "instagram.com": "Social Media",
	"tiktok.com": "Social Media", "snapchat.com": "Social Media",
	"twitter.com": "Social Media", "x.com": "Social Media",
	"reddit.com": "Social Media", "pinterest.com": "Social Media",
	"linkedin.com": "Social Media", "tumblr.com": "Social Media",

	// Video / streaming
	"youtube.com": "Video", "netflix.com": "Video", "hulu.com": "Video",
	"disneyplus.com": "Video", "twitch.tv": "Video", "vimeo.com": "Video",
	"primevideo.com": "Video", "max.com": "Video",

	// Music / audio
	"spotify.com": "Music", "soundcloud.com": "Music", "music.apple.com": "Music",
	"pandora.com": "Music",

	// Gaming
	"roblox.com": "Gaming", "minecraft.net": "Gaming", "steampowered.com": "Gaming",
	"epicgames.com": "Gaming", "discord.com": "Gaming", "ea.com": "Gaming",
	"xbox.com": "Gaming", "playstation.com": "Gaming", "nintendo.com": "Gaming",

	// Shopping
	"amazon.com": "Shopping", "ebay.com": "Shopping", "costco.com": "Shopping",
	"walmart.com": "Shopping", "target.com": "Shopping", "etsy.com": "Shopping",
	"bestbuy.com": "Shopping", "shopify.com": "Shopping",

	// Communication / email
	"gmail.com": "Communication", "outlook.com": "Communication",
	"zoom.us": "Communication", "slack.com": "Communication",
	"whatsapp.com": "Communication", "teams.microsoft.com": "Communication",
	"icloud.com": "Communication",

	// Education
	"khanacademy.org": "Education", "coursera.org": "Education",
	"duolingo.com": "Education", "wikipedia.org": "Education",
	"quizlet.com": "Education",

	// News
	"cnn.com": "News", "nytimes.com": "News", "foxnews.com": "News",
	"bbc.com": "News", "reuters.com": "News", "apnews.com": "News",

	// Finance
	"paypal.com": "Finance", "venmo.com": "Finance", "chase.com": "Finance",
	"bankofamerica.com": "Finance", "wellsfargo.com": "Finance",

	// Business / corporate (the two the parent originally asked about)
	"oracle.com": "Business", "accenture.com": "Business", "ibm.com": "Business",
	"salesforce.com": "Business", "sap.com": "Business",

	// Technology / developer
	"github.com": "Technology", "stackoverflow.com": "Technology",
	"apple.com": "Technology", "microsoft.com": "Technology",
	"ionq.com": "Technology", "nvidia.com": "Technology",
	"cloudflare.com": "Technology", "anthropic.com": "Technology",
	"openai.com": "Technology",

	// Open-source projects and standards bodies -- the set used while
	// self-reproducing the DNS-proxy watchdog issue (2026-12-23), kept
	// here so that traffic shows as "Reference", not lumped into "Other".
	"icann.org": "Reference", "ietf.org": "Reference", "w3.org": "Reference",
	"debian.org": "Reference", "freebsd.org": "Reference", "apache.org": "Reference",
	"gnu.org": "Reference", "kernel.org": "Reference", "postgresql.org": "Reference",
	"sqlite.org": "Reference", "openssl.org": "Reference", "curl.se": "Reference",
	"nginx.org": "Reference", "redis.io": "Reference", "rust-lang.org": "Reference",
	"ocaml.org": "Reference", "haskell.org": "Reference", "ziglang.org": "Reference",
	"openbsd.org": "Reference", "netbsd.org": "Reference", "illumos.org": "Reference",
	"tcl.tk": "Reference", "lua.org": "Reference", "perl.org": "Reference",
	"php.net": "Reference", "ruby-lang.org": "Reference", "elixir-lang.org": "Reference",
	"erlang.org": "Reference", "clojure.org": "Reference", "scala-lang.org": "Reference",
	"julialang.org": "Reference", "fsharp.org": "Reference", "dlang.org": "Reference",
	"nim-lang.org": "Reference", "crystal-lang.org": "Reference", "elm-lang.org": "Reference",
	"purescript.org": "Reference", "raku.org": "Reference", "factor-language.org": "Reference",
	"forth-standard.org": "Reference", "tiobe.com": "Reference",
	"ecma-international.org": "Reference", "unicode.org": "Reference",
	"whatwg.org": "Reference", "khronos.org": "Reference", "opengroup.org": "Reference",
	"posix.org": "Reference", "linuxfoundation.org": "Reference", "cncf.io": "Reference",
}

// categoryFor returns domain's category, falling back to "Other" for
// anything not in domainCategories -- including a bare IP address (the
// value a domainSummary row uses when nothing resolved it), since there
// is nothing to look up in that case. Matches by registrable domain, so
// "mail.google.com" and "www.google.com" both resolve to whatever
// "google.com" maps to without needing every subdomain spelled out.
func categoryFor(domain string) string {
	domain = strings.ToLower(strings.TrimSuffix(domain, "."))
	labels := strings.Split(domain, ".")
	if len(labels) < 2 {
		return "Other"
	}
	registrable := strings.Join(labels[len(labels)-2:], ".")
	if c, ok := domainCategories[registrable]; ok {
		return c
	}
	return "Other"
}
