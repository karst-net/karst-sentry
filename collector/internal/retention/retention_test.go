// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the karst-sentry contributors.

package retention

import (
	"io"
	"log/slog"
	"path/filepath"
	"testing"
	"time"

	"github.com/karst-net/karst-sentry/collector/internal/store"
)

func TestParseDays(t *testing.T) {
	for _, tc := range []struct {
		in      string
		want    int
		wantErr bool
	}{
		{"", DefaultDays, false},
		{"0", 0, false},
		{"30", 30, false},
		{"-1", 0, true},
		{"30d", 0, true},
		{"1.5", 0, true},
	} {
		got, err := ParseDays(tc.in)
		if (err != nil) != tc.wantErr || got != tc.want {
			t.Errorf("ParseDays(%q) = %d, %v; want %d, error %v", tc.in, got, err, tc.want, tc.wantErr)
		}
	}
}

func TestRunOncePurgesOnlyEventsOlderThanTheRetention(t *testing.T) {
	s, err := store.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { s.Close() })
	id, _, err := s.CreateDevice("laptop")
	if err != nil {
		t.Fatalf("CreateDevice: %v", err)
	}
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	event := func(age time.Duration) store.VisitEvent {
		return store.VisitEvent{DeviceID: id, TS: now.Add(-age), RemoteIP: "203.0.113.1", Port: 443, Proto: "TCP"}
	}
	if err := s.InsertEvents([]store.VisitEvent{
		event(31 * 24 * time.Hour),
		event(29 * 24 * time.Hour),
		event(time.Hour),
	}); err != nil {
		t.Fatalf("InsertEvents: %v", err)
	}

	r := NewRunner(s, slog.New(slog.NewTextHandler(io.Discard, nil)), 30)
	r.now = func() time.Time { return now }
	r.runOnce()

	got, err := s.QueryEvents(id, time.Unix(0, 0), now.Add(time.Hour))
	if err != nil {
		t.Fatalf("QueryEvents: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("expected the 2 events inside 30 days to remain, got %d", len(got))
	}
}
