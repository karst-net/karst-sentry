// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the karst-sentry contributors.

package dashboard

import (
	"net/url"
	"testing"
	"time"

	"github.com/karst-net/karst-sentry/collector/internal/store"
)

func TestResolveTimeRangeDefaultsTo7d(t *testing.T) {
	since, until, sinceStr, untilStr := resolveTimeRange(url.Values{})
	if got := until.Sub(since); got < 6*24*time.Hour || got > 8*24*time.Hour {
		t.Errorf("expected roughly a 7-day window, got %v", got)
	}
	if sinceStr != since.Format(dateTimeLocalLayout) || untilStr != until.Format(dateTimeLocalLayout) {
		t.Errorf("expected formatted bounds to match the resolved times, got %q/%q", sinceStr, untilStr)
	}
}

func TestResolveTimeRangeUsesExplicitStartAndEnd(t *testing.T) {
	since, until, sinceStr, untilStr := resolveTimeRange(url.Values{
		"start": {"2026-12-01T00:00"},
		"end":   {"2026-12-02T12:30"},
	})
	wantSince := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	wantUntil := time.Date(2026, 12, 2, 12, 30, 0, 0, time.UTC)
	if !since.Equal(wantSince) {
		t.Errorf("expected since %v, got %v", wantSince, since)
	}
	if !until.Equal(wantUntil) {
		t.Errorf("expected until %v, got %v", wantUntil, until)
	}
	if sinceStr != "2026-12-01T00:00" || untilStr != "2026-12-02T12:30" {
		t.Errorf("expected formatted bounds to echo the input, got %q/%q", sinceStr, untilStr)
	}
}

func TestResolveTimeRangeIgnoresUnparsableBounds(t *testing.T) {
	since, until, _, _ := resolveTimeRange(url.Values{"start": {"not-a-date"}, "end": {"also-not-a-date"}})
	if got := until.Sub(since); got < 6*24*time.Hour || got > 8*24*time.Hour {
		t.Errorf("expected a fallback to the default ~7-day window, got %v", got)
	}
}

func TestBuildReportFallsBackToRemoteIPWhenUnresolved(t *testing.T) {
	now := time.Now().UTC()
	events := []store.VisitEvent{
		{TS: now, Domain: nil, RemoteIP: "203.0.113.5", BytesIn: 10, BytesOut: 5},
	}

	report := buildReport(store.Device{}, events, 7)

	if len(report.TopDomains) != 1 {
		t.Fatalf("expected 1 domain row, got %d", len(report.TopDomains))
	}
	if got := report.TopDomains[0].Domain; got != "203.0.113.5" {
		t.Errorf("expected the remote IP as the row label, got %q", got)
	}
}

func TestBuildReportKeepsDownloadedAndUploadedSeparate(t *testing.T) {
	now := time.Now().UTC()
	domain := "example.com"
	events := []store.VisitEvent{
		{TS: now, Domain: &domain, RemoteIP: "93.184.216.34", BytesIn: 2048, BytesOut: 512},
		{TS: now, Domain: &domain, RemoteIP: "93.184.216.34", BytesIn: 1024, BytesOut: 256},
	}

	report := buildReport(store.Device{}, events, 7)

	if len(report.TopDomains) != 1 {
		t.Fatalf("expected 1 domain row, got %d", len(report.TopDomains))
	}
	row := report.TopDomains[0]
	if row.BytesIn != 3072 {
		t.Errorf("expected BytesIn 3072 (downloaded), got %d", row.BytesIn)
	}
	if row.BytesOut != 768 {
		t.Errorf("expected BytesOut 768 (uploaded), got %d", row.BytesOut)
	}
}

func TestBuildReportSpansFirstToLastSeen(t *testing.T) {
	domain := "example.com"
	first := time.Date(2026, 12, 14, 9, 2, 0, 0, time.UTC)
	last := time.Date(2026, 12, 14, 18, 45, 0, 0, time.UTC)
	events := []store.VisitEvent{
		{TS: last, Domain: &domain, RemoteIP: "93.184.216.34"},
		{TS: first, Domain: &domain, RemoteIP: "93.184.216.34"},
	}

	report := buildReport(store.Device{}, events, 7)

	row := report.TopDomains[0]
	if !row.FirstSeen.Equal(first) {
		t.Errorf("expected FirstSeen %v, got %v", first, row.FirstSeen)
	}
	if !row.LastSeen.Equal(last) {
		t.Errorf("expected LastSeen %v, got %v", last, row.LastSeen)
	}
}

func TestBuildReportJoinsDistinctProtocolsPerDomain(t *testing.T) {
	now := time.Now().UTC()
	domain := "example.com"
	events := []store.VisitEvent{
		{TS: now, Domain: &domain, RemoteIP: "93.184.216.34", Proto: "TCP"},
		{TS: now, Domain: &domain, RemoteIP: "93.184.216.34", Proto: "UDP"},
		{TS: now, Domain: &domain, RemoteIP: "93.184.216.34", Proto: "TCP"},
	}

	report := buildReport(store.Device{}, events, 7)

	if got := report.TopDomains[0].Protocols; got != "TCP, UDP" {
		t.Errorf("expected deduplicated, sorted protocols \"TCP, UDP\", got %q", got)
	}
}

func TestBuildReportAssignsCategoryFromDomain(t *testing.T) {
	now := time.Now().UTC()
	domain := "www.github.com"
	events := []store.VisitEvent{
		{TS: now, Domain: &domain, RemoteIP: "140.82.114.3"},
	}

	report := buildReport(store.Device{}, events, 7)

	if got := report.TopDomains[0].Category; got != "Technology" {
		t.Errorf("expected github.com's subdomain to resolve to category Technology, got %q", got)
	}
}

func TestBuildReportFallsBackToOtherCategoryForUnknownDomain(t *testing.T) {
	now := time.Now().UTC()
	domain := "some-random-site.example"
	events := []store.VisitEvent{
		{TS: now, Domain: &domain, RemoteIP: "203.0.113.9"},
	}

	report := buildReport(store.Device{}, events, 7)

	if got := report.TopDomains[0].Category; got != "Other" {
		t.Errorf("expected an unlisted domain to fall back to Other, got %q", got)
	}
}

func TestBuildReportJoinsDistinctClientsPerDomainAndReportsUnknown(t *testing.T) {
	now := time.Now().UTC()
	domain := "example.com"
	safari := "com.apple.Safari"
	curl := "com.apple.curl" // placeholder value; curl itself resolves to nil in practice
	events := []store.VisitEvent{
		{TS: now, Domain: &domain, RemoteIP: "93.184.216.34", ClientApp: &safari},
		{TS: now, Domain: &domain, RemoteIP: "93.184.216.34", ClientApp: &curl},
		{TS: now, Domain: &domain, RemoteIP: "93.184.216.34", ClientApp: nil},
	}

	report := buildReport(store.Device{}, events, 7)

	if got := report.TopDomains[0].Clients; got != "Unknown, com.apple.Safari, com.apple.curl" {
		t.Errorf("expected deduplicated, sorted clients with an explicit Unknown for the nil one, got %q", got)
	}
}

func TestApplySortOrdersDomainsByRequestedColumn(t *testing.T) {
	zebra := "zebra.com"
	alpha := "alpha.com"
	events := []store.VisitEvent{
		// zebra.com has more bytes, but comes last alphabetically --
		// chosen so the default sort (bytes) and an explicit domain-name
		// sort disagree on the order, proving which one actually ran.
		{TS: time.Now(), Domain: &zebra, RemoteIP: "1.1.1.1", BytesIn: 100, BytesOut: 0, Proto: "TCP"},
		{TS: time.Now(), Domain: &alpha, RemoteIP: "2.2.2.2", BytesIn: 10, BytesOut: 0, Proto: "TCP"},
	}
	report := buildReport(store.Device{}, events, 7)

	// Default (no query params): combined bytes, descending -- zebra
	// (100) before alpha (10), unchanged from the pre-sorting behavior.
	applySort(url.Values{}, &report)
	if report.TopDomains[0].Domain != "zebra.com" {
		t.Errorf("expected zebra.com first by default (highest combined bytes), got %q", report.TopDomains[0].Domain)
	}

	// Explicit ascending sort by domain name: alpha before zebra.
	report = buildReport(store.Device{}, events, 7)
	applySort(url.Values{"dsort": {"domain"}, "ddir": {"asc"}}, &report)
	if report.TopDomains[0].Domain != "alpha.com" {
		t.Errorf("expected alpha.com first when sorting by domain ascending, got %q", report.TopDomains[0].Domain)
	}
}

func TestFormatSpanCollapsesToOneTimestampWhenEqualUnderLayout(t *testing.T) {
	t1 := time.Date(2026, 12, 14, 9, 2, 10, 0, time.UTC)
	t2 := time.Date(2026, 12, 14, 9, 2, 50, 0, time.UTC)

	got := formatSpan(t1, t2, "2006-01-02 15:04")
	if got != "2026-12-14 09:02" {
		t.Errorf("expected a single timestamp when both round to the same minute, got %q", got)
	}

	got = formatSpan(t1, t2.Add(time.Hour), "2006-01-02 15:04")
	if got != "2026-12-14 09:02 - 2026-12-14 10:02" {
		t.Errorf("expected a range when the two differ under layout, got %q", got)
	}
}
