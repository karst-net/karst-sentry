// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the karst-sentry contributors.

package dashboard

import (
	"net/http"
	"net/url"
	"strings"
)

// sameOrigin refuses cross-site state-changing requests to the
// dashboard. Basic auth alone doesn't stop CSRF: once the admin has
// typed the credential, the browser attaches it to every request to
// this host, including a form POST that another site's page submits.
// Without this check, any page the admin visits could enroll a device
// (POST /devices) under the admin's credential.
//
// Safe methods (GET, HEAD, OPTIONS) always pass; they change nothing.
// For anything else the browser's own headers decide, in the same order
// Go 1.25's http.CrossOriginProtection uses (this module still targets
// Go 1.22, so it can't use that type directly):
//
//  1. Sec-Fetch-Site: "same-origin" or "none" (typed in the address
//     bar) passes; any other value is refused. Browsers send this only
//     to secure origins, so it's absent over the dashboard's plain-HTTP
//     LAN/tailnet listener and step 2 decides there.
//  2. Origin: passes only when its host[:port] matches the request's
//     Host header. "null" (sandboxed frames, some redirects) never
//     matches.
//  3. Neither header: not a browser (curl, a script), which can't be
//     driven cross-site, so it passes. Every browser that the dashboard
//     supports sends Origin on a POST.
func sameOrigin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !isSafeMethod(r.Method) && !sameOriginRequest(r) {
			http.Error(w, "cross-origin request refused", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func isSafeMethod(method string) bool {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return true
	}
	return false
}

func sameOriginRequest(r *http.Request) bool {
	switch r.Header.Get("Sec-Fetch-Site") {
	case "":
		// Fall through to the Origin check.
	case "same-origin", "none":
		return true
	default:
		return false
	}

	origin, present := r.Header["Origin"]
	if !present {
		return true
	}
	if len(origin) != 1 {
		return false
	}
	u, err := url.Parse(origin[0])
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return false
	}
	return strings.EqualFold(u.Host, r.Host)
}
