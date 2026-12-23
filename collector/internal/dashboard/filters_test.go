// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the karst-sentry contributors.

package dashboard

import (
	"net/url"
	"testing"

	"github.com/karst-net/karst-sentry/collector/internal/store"
)

func strPtr(s string) *string { return &s }

func TestIsNoiseEventMatchesInfrastructureRegardlessOfByteCount(t *testing.T) {
	cases := []struct {
		name  string
		event store.VisitEvent
		want  bool
	}{
		{"LAN gateway, zero bytes", store.VisitEvent{RemoteIP: "192.168.68.1", BytesIn: 0, BytesOut: 0}, true},
		{"IPv4 multicast, zero bytes", store.VisitEvent{RemoteIP: "224.0.0.251", BytesIn: 0, BytesOut: 0}, true},
		{"IPv6 multicast, zero bytes", store.VisitEvent{RemoteIP: "ff02::fb", BytesIn: 0, BytesOut: 0}, true},
		{"unspecified IPv4, zero bytes", store.VisitEvent{RemoteIP: "0.0.0.0", BytesIn: 0, BytesOut: 0}, true},
		{
			"LAN gateway with real traffic -- the router/mesh-node chatter this was added for",
			store.VisitEvent{RemoteIP: "192.168.68.1", BytesIn: 100, BytesOut: 0}, true,
		},
		{
			"Tailscale MagicDNS resolver (IPv4), real traffic",
			store.VisitEvent{RemoteIP: "100.100.100.100", BytesIn: 100, BytesOut: 0}, true,
		},
		{
			"Tailscale MagicDNS resolver (IPv6 ULA), real traffic",
			store.VisitEvent{RemoteIP: "fd7a:115c:a1e0::53", BytesIn: 100, BytesOut: 0}, true,
		},
		{
			"Tailscale DERP relay, identified only by reverse DNS since it's a public IP",
			store.VisitEvent{RemoteIP: "203.0.113.50", BytesIn: 100, BytesOut: 50, ReverseDNS: strPtr("derp13b.tailscale.com")}, true,
		},
		{
			"another tailnet peer's own address (not MagicDNS/a relay) -- stays visible per #29",
			store.VisitEvent{RemoteIP: "100.107.194.76", BytesIn: 100, BytesOut: 50}, false,
		},
		{"real external host, zero bytes -- stays visible", store.VisitEvent{RemoteIP: "203.0.113.9", BytesIn: 0, BytesOut: 0}, false},
		{
			"real external host with a reverse DNS name that isn't Tailscale's -- stays visible",
			store.VisitEvent{RemoteIP: "203.0.113.9", BytesIn: 100, BytesOut: 50, ReverseDNS: strPtr("ec2-203-0-113-9.compute-1.amazonaws.com")}, false,
		},
	}
	for _, c := range cases {
		if got := isNoiseEvent(c.event); got != c.want {
			t.Errorf("%s: isNoiseEvent = %v, want %v", c.name, got, c.want)
		}
	}
}

func TestParseFiltersDefaultsToShowingEverythingWhenNeverSubmitted(t *testing.T) {
	f := parseFilters(url.Values{})
	if f.ShowNoise {
		t.Error("expected noise hidden by default")
	}
	events := []store.VisitEvent{
		{RemoteIP: "192.168.68.1", Proto: "UDP", BytesIn: 0, BytesOut: 0},
		{RemoteIP: "203.0.113.9", Proto: "UDP", BytesIn: 10, BytesOut: 0},
		{RemoteIP: "203.0.113.10", Proto: "TCP", BytesIn: 10, BytesOut: 0},
	}
	got := applyFilters(events, f)
	if len(got) != 2 {
		t.Fatalf("expected noise hidden but every protocol kept (never explicitly filtered), got %d events", len(got))
	}
}

func TestParseFiltersAppliesExplicitProtocolSelection(t *testing.T) {
	q := url.Values{"proto_filter": {"1"}, "proto": {"TCP"}}
	f := parseFilters(q)
	events := []store.VisitEvent{
		{RemoteIP: "203.0.113.9", Proto: "UDP", BytesIn: 10},
		{RemoteIP: "203.0.113.10", Proto: "TCP", BytesIn: 10},
	}
	got := applyFilters(events, f)
	if len(got) != 1 || got[0].Proto != "TCP" {
		t.Fatalf("expected only the TCP event kept, got %+v", got)
	}
}

func TestParseFiltersWithProtoFilterAppliedAndNoBoxesCheckedShowsNothing(t *testing.T) {
	// The real "every checkbox unchecked and submitted" case -- proto_filter
	// present, but no proto values at all.
	q := url.Values{"proto_filter": {"1"}}
	f := parseFilters(q)
	events := []store.VisitEvent{{RemoteIP: "203.0.113.9", Proto: "UDP", BytesIn: 10}}
	got := applyFilters(events, f)
	if len(got) != 0 {
		t.Fatalf("expected zero events with every protocol explicitly unchecked, got %d", len(got))
	}
}

func TestParseFiltersAppliesClientSelection(t *testing.T) {
	f := parseFilters(url.Values{"client": {"com.apple.Safari"}})
	events := []store.VisitEvent{
		{RemoteIP: "203.0.113.9", ClientApp: strPtr("com.apple.Safari"), BytesIn: 10},
		{RemoteIP: "203.0.113.10", ClientApp: strPtr("com.google.Chrome"), BytesIn: 10},
		{RemoteIP: "203.0.113.11", ClientApp: nil, BytesIn: 10},
	}
	got := applyFilters(events, f)
	if len(got) != 1 || got[0].RemoteIP != "203.0.113.9" {
		t.Fatalf("expected only the Safari event kept, got %+v", got)
	}
}

func TestShowNoiseRevealsOtherwiseHiddenRows(t *testing.T) {
	f := parseFilters(url.Values{"noise": {"show"}})
	events := []store.VisitEvent{{RemoteIP: "192.168.68.1", Proto: "UDP", BytesIn: 0, BytesOut: 0}}
	got := applyFilters(events, f)
	if len(got) != 1 {
		t.Fatalf("expected the noise row kept when noise=show, got %d", len(got))
	}
}

func TestCountNoiseCountsRegardlessOfShowNoise(t *testing.T) {
	events := []store.VisitEvent{
		{RemoteIP: "192.168.68.1", BytesIn: 0, BytesOut: 0},
		{RemoteIP: "203.0.113.9", BytesIn: 10, BytesOut: 0},
	}
	if got := countNoise(events); got != 1 {
		t.Errorf("expected 1 noise event counted, got %d", got)
	}
}

func TestParseMinBytesAcceptsOnlyOfferedOptions(t *testing.T) {
	cases := []struct {
		raw  string
		want int64
	}{
		{"", 0},
		{"0", 0},
		{"1024", 1024},
		{"10240", 10240},
		{"102400", 102400},
		{"1048576", 1048576},
		{"10485760", 10485760},
		{"999999999", 0}, // not one of minBytesOptions' values
		{"not-a-number", 0},
	}
	for _, c := range cases {
		q := url.Values{}
		if c.raw != "" {
			q.Set("min_down", c.raw)
		}
		if got := parseMinBytes(q, "min_down"); got != c.want {
			t.Errorf("parseMinBytes(%q) = %d, want %d", c.raw, got, c.want)
		}
	}
}

func TestFilterMinBytesKeepsRowsMeetingBothThresholds(t *testing.T) {
	type row struct{ in, out int64 }
	rows := []row{{in: 2000, out: 0}, {in: 0, out: 2000}, {in: 2000, out: 2000}, {in: 0, out: 0}}
	in := func(r row) int64 { return r.in }
	out := func(r row) int64 { return r.out }

	if got := filterMinBytes(rows, 0, 0, in, out); len(got) != 4 {
		t.Fatalf("expected a zero threshold on both to keep every row, got %d", len(got))
	}
	if got := filterMinBytes(rows, 1024, 0, in, out); len(got) != 2 {
		t.Fatalf("expected only rows with in>=1024 kept, got %d: %+v", len(got), got)
	}
	if got := filterMinBytes(rows, 0, 1024, in, out); len(got) != 2 {
		t.Fatalf("expected only rows with out>=1024 kept, got %d: %+v", len(got), got)
	}
	if got := filterMinBytes(rows, 1024, 1024, in, out); len(got) != 1 || got[0].in != 2000 || got[0].out != 2000 {
		t.Fatalf("expected only the row meeting both thresholds kept, got %+v", got)
	}
}

func TestClientOptionsDeduplicatesAndSortsIncludingUnknown(t *testing.T) {
	events := []store.VisitEvent{
		{ClientApp: strPtr("com.google.Chrome")},
		{ClientApp: strPtr("com.apple.Safari")},
		{ClientApp: strPtr("com.apple.Safari")},
		{ClientApp: nil},
	}
	got := clientOptions(events)
	want := []string{"Unknown", "com.apple.Safari", "com.google.Chrome"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("got %v, want %v", got, want)
			break
		}
	}
}
