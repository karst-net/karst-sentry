// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the karst-sentry contributors.

package dashboard

import (
	"testing"
	"time"

	"github.com/karst-net/karst-sentry/collector/internal/store"
)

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
