// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the karst-sentry contributors.

package dashboard

import (
	"net"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"github.com/karst-net/karst-sentry/collector/internal/store"
)

// noiseNets are destination ranges where the OS, not a person, is the
// one generating traffic: gateway/router discovery (a connected UDP
// socket used purely to ask the kernel "what interface would reach
// this," never sending a packet), multicast group joins, and the
// unspecified address. Deliberately not 100.64.0.0/10 (RFC 6598 shared
// address space, the range Tailscale's MagicDNS resolver
// 100.100.100.100 lives in) or fc00::/7 generally (ULA, the range
// Tailscale's own fd7a:115c:a1e0::/48 falls in) -- both stay visible on
// purpose, since they're real third-party traffic this project has
// already found meaningful to look at (karst-net/karst-sentry#29).
var noiseNets = mustParseCIDRs(
	"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", // IPv4 private LAN, where a home gateway lives
	"169.254.0.0/16", // IPv4 link-local
	"224.0.0.0/4",    // IPv4 multicast
	"0.0.0.0/32",     // IPv4 unspecified
	"fe80::/10",      // IPv6 link-local
	"ff00::/8",       // IPv6 multicast
	"::/128",         // IPv6 unspecified
)

func mustParseCIDRs(cidrs ...string) []*net.IPNet {
	nets := make([]*net.IPNet, 0, len(cidrs))
	for _, c := range cidrs {
		_, n, err := net.ParseCIDR(c)
		if err != nil {
			panic("dashboard: bad noise CIDR " + c + ": " + err.Error())
		}
		nets = append(nets, n)
	}
	return nets
}

func isNoiseIP(ip string) bool {
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return false
	}
	for _, n := range noiseNets {
		if n.Contains(parsed) {
			return true
		}
	}
	return false
}

// tailscaleInfraIPs are specific Tailscale-run addresses that are
// always infrastructure, never a real peer: MagicDNS's own stub
// resolver, at a fixed, well-known address on every tailnet. Exact IPs
// deliberately, not the whole 100.64.0.0/10 CGNAT / fc00::/7 ULA
// ranges those two addresses live in -- the rest of each range is a
// real tailnet peer's own address and stays visible, per noiseNets'
// own comment and karst-net/karst-sentry#29.
var tailscaleInfraIPs = map[string]bool{
	"100.100.100.100":    true,
	"fd7a:115c:a1e0::53": true,
}

// isNoiseEvent reports whether e is almost certainly network
// housekeeping rather than something the device's user actually did,
// regardless of byte count: a flow into any of noiseNets' ranges
// (gateway/private-LAN, link-local, multicast, unspecified) or
// Tailscale's own control-plane infrastructure (its MagicDNS resolver,
// by IP, and the DERP relay servers it falls back to when two devices
// can't reach each other directly, caught by a reverse-DNS name match
// since they run on ordinary public IPs noiseNets wouldn't match).
//
// Used to require BytesIn == 0 && BytesOut == 0 as well, on the theory
// that a real address carrying real traffic is more likely to be
// something the user actually did -- true for discovery/multicast
// probes, but wrong for the private-LAN case: adding reverse-DNS
// enrichment (2026-12-23) revealed the single largest source of
// previously-unexplained bare-IP traffic was non-zero-byte chatter
// with a home router and Wi-Fi mesh nodes, which this byte check let
// straight through as if it were a visited site.
func isNoiseEvent(e store.VisitEvent) bool {
	if isNoiseIP(e.RemoteIP) || tailscaleInfraIPs[e.RemoteIP] {
		return true
	}
	if e.ReverseDNS != nil && strings.HasSuffix(*e.ReverseDNS, ".tailscale.com") {
		return true
	}
	return false
}

// clientAppLabel renders a nil ClientApp (the agent couldn't resolve
// one -- e.g. a plain command-line tool like curl) as its own explicit
// label rather than dropping it from a set silently, same policy as an
// unresolved domain falling back to its IP.
func clientAppLabel(e store.VisitEvent) string {
	if e.ClientApp != nil && *e.ClientApp != "" {
		return *e.ClientApp
	}
	return "Unknown"
}

// reportFilters is one request's filter selections: which of the three
// possible protocols to include, which single client app to narrow to
// (empty means every client), and whether to include noise rows that
// are hidden by default. Carried through both the filter form's own
// controls (which submit it) and every sort-column link (via
// carryFilterParams, so clicking a header never silently resets it).
type reportFilters struct {
	ShowNoise bool
	// protoFiltered distinguishes "the filter form was never submitted,
	// so show every protocol" from "it was submitted with every
	// protocol checkbox unchecked, so show none" -- both would
	// otherwise look identical (no proto values present in the query).
	protoFiltered bool
	protocols     map[string]bool
	Client        string
}

func parseFilters(q url.Values) reportFilters {
	f := reportFilters{
		ShowNoise:     q.Get("noise") == "show",
		protoFiltered: q.Get("proto_filter") == "1",
		protocols:     map[string]bool{},
		Client:        q.Get("client"),
	}
	for _, p := range q["proto"] {
		f.protocols[p] = true
	}
	return f
}

func (f reportFilters) keep(e store.VisitEvent) bool {
	if !f.ShowNoise && isNoiseEvent(e) {
		return false
	}
	if f.protoFiltered && !f.protocols[e.Proto] {
		return false
	}
	if f.Client != "" && clientAppLabel(e) != f.Client {
		return false
	}
	return true
}

// applyFilters returns only the events f.keep allows through.
func applyFilters(events []store.VisitEvent, f reportFilters) []store.VisitEvent {
	kept := make([]store.VisitEvent, 0, len(events))
	for _, e := range events {
		if f.keep(e) {
			kept = append(kept, e)
		}
	}
	return kept
}

// countNoise reports how many of events isNoiseEvent would exclude,
// regardless of whether ShowNoise is currently on -- so the toggle can
// say how many rows it's hiding (or would reveal) without the caller
// needing to filter twice.
func countNoise(events []store.VisitEvent) int {
	n := 0
	for _, e := range events {
		if isNoiseEvent(e) {
			n++
		}
	}
	return n
}

// clientOptions returns every distinct client label present in events,
// sorted, for the filter dropdown. Computed from the full date-range
// window regardless of which filters are currently active, so picking
// one filter never changes what the Client dropdown offers to pick
// from next.
func clientOptions(events []store.VisitEvent) []string {
	seen := map[string]bool{}
	for _, e := range events {
		seen[clientAppLabel(e)] = true
	}
	options := make([]string, 0, len(seen))
	for c := range seen {
		options = append(options, c)
	}
	sort.Strings(options)
	return options
}

// carryFilterParams copies every active report-filter query param from
// q into dst, so a link that changes one thing about the report (so
// far, always which column it's sorted by) never silently resets
// another -- the date range, or any of these.
func carryFilterParams(q url.Values, dst url.Values) {
	for _, name := range []string{"start", "end", "noise", "proto_filter", "client", "min_down", "min_up"} {
		if v := q.Get(name); v != "" {
			dst.Set(name, v)
		}
	}
	if protos := q["proto"]; len(protos) > 0 {
		dst["proto"] = protos
	}
}

// minBytesOption is one choice in the Downloaded/Uploaded minimum-size
// filter dropdowns: Value is both the byte count compared against and
// the query-string value that selects it; Label is 1024-based to match
// formatBytes' own units, so "1K" here and "1.0 KiB" in the column it
// filters mean the same amount.
type minBytesOption struct {
	Value int64
	Label string
}

var minBytesOptions = []minBytesOption{
	{0, "0B"},
	{1 << 10, "1K"},
	{10 << 10, "10K"},
	{100 << 10, "100K"},
	{1 << 20, "1M"},
	{10 << 20, "10M"},
}

// parseMinBytes reads name from q as one of minBytesOptions' values,
// defaulting to 0 (no filtering, since a row's bytes are never
// negative) for anything absent or not one of the offered choices --
// so a hand-edited or stale query string can't smuggle in an arbitrary
// threshold the UI never offered.
func parseMinBytes(q url.Values, name string) int64 {
	v := q.Get(name)
	for _, o := range minBytesOptions {
		if strconv.FormatInt(o.Value, 10) == v {
			return o.Value
		}
	}
	return 0
}

// filterMinBytes keeps only rows whose bytesIn/bytesOut both meet their
// respective minimums -- generic over domainSummary/daySummary (via
// accessor funcs, since they share no common interface) the same way
// sortColumn[T] is, since both are "one row type's two byte-count
// fields" problems. A zero minimum always passes (a row's bytes are
// never negative), so callers don't need to special-case "no filter
// selected" themselves.
func filterMinBytes[T any](rows []T, minIn, minOut int64, bytesIn, bytesOut func(T) int64) []T {
	if minIn == 0 && minOut == 0 {
		return rows
	}
	kept := make([]T, 0, len(rows))
	for _, r := range rows {
		if bytesIn(r) >= minIn && bytesOut(r) >= minOut {
			kept = append(kept, r)
		}
	}
	return kept
}
