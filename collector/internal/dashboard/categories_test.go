// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the karst-sentry contributors.

package dashboard

import "testing"

func TestCategoryForMatchesRegistrableDomainRegardlessOfSubdomain(t *testing.T) {
	cases := map[string]string{
		"google.com":       "Search",
		"www.youtube.com":  "Video",
		"mail.google.com":  "Search",
		"GITHUB.com":       "Technology",
		"icann.org.":       "Reference", // trailing dot, as a fully-qualified name would have
		"unlisted.example": "Other",
		"203.0.113.5":      "Other", // an unresolved flow's domain falls back to its IP
		"a":                "Other", // no dot at all
	}
	for domain, want := range cases {
		if got := categoryFor(domain); got != want {
			t.Errorf("categoryFor(%q) = %q, want %q", domain, got, want)
		}
	}
}
