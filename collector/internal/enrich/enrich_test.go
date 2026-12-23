// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the karst-sentry contributors.

package enrich

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/karst-net/karst-sentry/collector/internal/store"
)

func testStore(t *testing.T) *store.Store {
	t.Helper()
	s, err := store.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func testLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func TestRunOnceResolvesAnUnresolvedIP(t *testing.T) {
	s := testStore(t)
	id, _, err := s.CreateDevice("laptop")
	if err != nil {
		t.Fatalf("CreateDevice: %v", err)
	}
	now := time.Now().UTC()
	if err := s.InsertEvents([]store.VisitEvent{
		{DeviceID: id, TS: now, RemoteIP: "203.0.113.5", Port: 443, Proto: "TCP"},
	}); err != nil {
		t.Fatalf("InsertEvents: %v", err)
	}

	r := NewRunner(s, testLogger())
	r.lookup = func(ctx context.Context, addr string) ([]string, error) {
		if addr != "203.0.113.5" {
			t.Fatalf("looked up unexpected address %q", addr)
		}
		return []string{"host.example.net."}, nil // trailing dot, as a real PTR answer has
	}

	if err := r.runOnce(context.Background()); err != nil {
		t.Fatalf("runOnce: %v", err)
	}

	got, err := s.QueryEvents(id, now.Add(-time.Hour), now.Add(time.Hour))
	if err != nil {
		t.Fatalf("QueryEvents: %v", err)
	}
	if len(got) != 1 || got[0].ReverseDNS == nil || *got[0].ReverseDNS != "host.example.net" {
		t.Fatalf("expected reverse_dns %q (trailing dot stripped), got %+v", "host.example.net", got)
	}
}

func TestRunOnceRecordsAnEmptyResultOnLookupFailure(t *testing.T) {
	s := testStore(t)
	id, _, err := s.CreateDevice("laptop")
	if err != nil {
		t.Fatalf("CreateDevice: %v", err)
	}
	now := time.Now().UTC()
	if err := s.InsertEvents([]store.VisitEvent{
		{DeviceID: id, TS: now, RemoteIP: "203.0.113.6", Port: 443, Proto: "TCP"},
	}); err != nil {
		t.Fatalf("InsertEvents: %v", err)
	}

	r := NewRunner(s, testLogger())
	lookups := int32(0)
	r.lookup = func(ctx context.Context, addr string) ([]string, error) {
		atomic.AddInt32(&lookups, 1)
		return nil, errors.New("no PTR record")
	}

	if err := r.runOnce(context.Background()); err != nil {
		t.Fatalf("runOnce: %v", err)
	}
	if err := r.runOnce(context.Background()); err != nil {
		t.Fatalf("second runOnce: %v", err)
	}

	if got := atomic.LoadInt32(&lookups); got != 1 {
		t.Fatalf("expected exactly one lookup attempt (negative result shouldn't be retried), got %d", got)
	}

	got, err := s.QueryEvents(id, now.Add(-time.Hour), now.Add(time.Hour))
	if err != nil {
		t.Fatalf("QueryEvents: %v", err)
	}
	if got[0].ReverseDNS == nil || *got[0].ReverseDNS != "" {
		t.Fatalf("expected a recorded empty-string result, got %+v", got[0].ReverseDNS)
	}
}

func TestRunOnceNeverTouchesAnAlreadyResolvedEvent(t *testing.T) {
	s := testStore(t)
	id, _, err := s.CreateDevice("laptop")
	if err != nil {
		t.Fatalf("CreateDevice: %v", err)
	}
	now := time.Now().UTC()
	domain := "example.com"
	if err := s.InsertEvents([]store.VisitEvent{
		{DeviceID: id, TS: now, Domain: &domain, RemoteIP: "93.184.216.34", Port: 443, Proto: "TCP"},
	}); err != nil {
		t.Fatalf("InsertEvents: %v", err)
	}

	r := NewRunner(s, testLogger())
	r.lookup = func(ctx context.Context, addr string) ([]string, error) {
		t.Fatalf("should never look up an already-resolved event's IP, got %q", addr)
		return nil, nil
	}

	if err := r.runOnce(context.Background()); err != nil {
		t.Fatalf("runOnce: %v", err)
	}
}

func TestNudgeWakesRunWithoutBlocking(t *testing.T) {
	s := testStore(t)
	r := NewRunner(s, testLogger())

	// Must never block, whether or not anything is listening yet -- a
	// nudge from an HTTP request handler can't wait on this.
	r.Nudge()
	r.Nudge()
	r.Nudge()

	select {
	case <-r.wake:
	default:
		t.Fatal("expected a pending nudge to be readable")
	}
}
