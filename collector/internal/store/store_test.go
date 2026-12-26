// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the karst-sentry contributors.

package store

import (
	"database/sql"
	"path/filepath"
	"testing"
	"time"

	_ "modernc.org/sqlite"
)

func openTestStore(t *testing.T) *Store {
	t.Helper()
	path := filepath.Join(t.TempDir(), "test.db")
	s, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func TestCreateAndAuthenticateDevice(t *testing.T) {
	s := openTestStore(t)

	id, token, err := s.CreateDevice("daughter's laptop")
	if err != nil {
		t.Fatalf("CreateDevice: %v", err)
	}
	if id == "" || token == "" {
		t.Fatalf("expected non-empty id and token, got id=%q token=%q", id, token)
	}

	ok, err := s.Authenticate(id, token)
	if err != nil {
		t.Fatalf("Authenticate: %v", err)
	}
	if !ok {
		t.Fatal("expected the right token to authenticate")
	}

	ok, err = s.Authenticate(id, "wrong-token")
	if err != nil {
		t.Fatalf("Authenticate: %v", err)
	}
	if ok {
		t.Fatal("expected a wrong token to fail authentication")
	}

	ok, err = s.Authenticate("unknown-device", token)
	if err != nil {
		t.Fatalf("Authenticate: %v", err)
	}
	if ok {
		t.Fatal("expected an unknown device to fail authentication")
	}
}

func TestInsertAndQueryEvents(t *testing.T) {
	s := openTestStore(t)

	id, _, err := s.CreateDevice("test device")
	if err != nil {
		t.Fatalf("CreateDevice: %v", err)
	}

	now := time.Now().UTC().Truncate(time.Second)
	domain := "example.com"
	events := []VisitEvent{
		{
			DeviceID: id, TS: now.Add(-time.Hour), Domain: &domain,
			RemoteIP: "93.184.216.34", Port: 443, Proto: "TCP",
			BytesIn: 2048, BytesOut: 512, DurationMS: 150,
		},
		{
			DeviceID: id, TS: now, Domain: nil,
			RemoteIP: "203.0.113.5", Port: 53, Proto: "UDP",
			BytesIn: 64, BytesOut: 32, DurationMS: 5,
		},
	}
	if err := s.InsertEvents(events); err != nil {
		t.Fatalf("InsertEvents: %v", err)
	}

	got, err := s.QueryEvents(id, now.Add(-2*time.Hour), now.Add(time.Hour))
	if err != nil {
		t.Fatalf("QueryEvents: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("expected 2 events, got %d", len(got))
	}
	// Newest first.
	if got[0].RemoteIP != "203.0.113.5" {
		t.Errorf("expected newest event first, got remote_ip=%q", got[0].RemoteIP)
	}
	if got[1].Domain == nil || *got[1].Domain != "example.com" {
		t.Errorf("expected domain example.com on second event, got %+v", got[1].Domain)
	}

	// A window that excludes everything returns nothing.
	none, err := s.QueryEvents(id, now.Add(time.Hour), now.Add(2*time.Hour))
	if err != nil {
		t.Fatalf("QueryEvents: %v", err)
	}
	if len(none) != 0 {
		t.Fatalf("expected 0 events outside the window, got %d", len(none))
	}
}

func TestInsertAndQueryEventsRoundTripsClientApp(t *testing.T) {
	s := openTestStore(t)

	id, _, err := s.CreateDevice("test device")
	if err != nil {
		t.Fatalf("CreateDevice: %v", err)
	}

	now := time.Now().UTC().Truncate(time.Second)
	safari := "com.apple.Safari"
	if err := s.InsertEvents([]VisitEvent{
		{DeviceID: id, TS: now, RemoteIP: "1.1.1.1", Port: 443, Proto: "TCP", ClientApp: &safari},
		{DeviceID: id, TS: now, RemoteIP: "2.2.2.2", Port: 443, Proto: "TCP", ClientApp: nil},
	}); err != nil {
		t.Fatalf("InsertEvents: %v", err)
	}

	got, err := s.QueryEvents(id, now.Add(-time.Hour), now.Add(time.Hour))
	if err != nil {
		t.Fatalf("QueryEvents: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("expected 2 events, got %d", len(got))
	}
	byIP := map[string]*string{}
	for _, e := range got {
		byIP[e.RemoteIP] = e.ClientApp
	}
	if byIP["1.1.1.1"] == nil || *byIP["1.1.1.1"] != "com.apple.Safari" {
		t.Errorf("expected client_app %q round-tripped, got %+v", safari, byIP["1.1.1.1"])
	}
	if byIP["2.2.2.2"] != nil {
		t.Errorf("expected a nil client_app to stay nil, got %+v", byIP["2.2.2.2"])
	}
}

func TestOpenToleratesClientAppColumnAlreadyPresent(t *testing.T) {
	// A fresh database already has client_app from the schema's own
	// CREATE TABLE, so reopening it exercises the exact case migrations
	// exists for: the ALTER TABLE in Open running against a database
	// that already has the column, which must not fail every subsequent
	// startup once it's been applied (or, on a brand new database, once
	// the column was already created the normal way).
	path := filepath.Join(t.TempDir(), "test.db")
	s1, err := Open(path)
	if err != nil {
		t.Fatalf("first Open: %v", err)
	}
	s1.Close()

	s2, err := Open(path)
	if err != nil {
		t.Fatalf("second Open should tolerate an already-present client_app column, got: %v", err)
	}
	s2.Close()
}

func TestDeleteEventsRemovesOnlyThatDevice(t *testing.T) {
	s := openTestStore(t)

	id1, _, err := s.CreateDevice("device one")
	if err != nil {
		t.Fatalf("CreateDevice: %v", err)
	}
	id2, _, err := s.CreateDevice("device two")
	if err != nil {
		t.Fatalf("CreateDevice: %v", err)
	}

	now := time.Now().UTC().Truncate(time.Second)
	if err := s.InsertEvents([]VisitEvent{
		{DeviceID: id1, TS: now, RemoteIP: "1.1.1.1", Port: 443, Proto: "TCP"},
		{DeviceID: id2, TS: now, RemoteIP: "2.2.2.2", Port: 443, Proto: "TCP"},
	}); err != nil {
		t.Fatalf("InsertEvents: %v", err)
	}

	if err := s.DeleteEvents(id1); err != nil {
		t.Fatalf("DeleteEvents: %v", err)
	}

	got1, err := s.QueryEvents(id1, now.Add(-time.Hour), now.Add(time.Hour))
	if err != nil {
		t.Fatalf("QueryEvents id1: %v", err)
	}
	if len(got1) != 0 {
		t.Errorf("expected device one's events deleted, got %d", len(got1))
	}

	got2, err := s.QueryEvents(id2, now.Add(-time.Hour), now.Add(time.Hour))
	if err != nil {
		t.Fatalf("QueryEvents id2: %v", err)
	}
	if len(got2) != 1 {
		t.Errorf("expected device two's events untouched, got %d", len(got2))
	}
}

func TestOpenToleratesReverseDNSColumnAlreadyPresent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "test.db")
	s1, err := Open(path)
	if err != nil {
		t.Fatalf("first Open: %v", err)
	}
	s1.Close()

	s2, err := Open(path)
	if err != nil {
		t.Fatalf("second Open should tolerate an already-present reverse_dns column, got: %v", err)
	}
	s2.Close()
}

// TestOpenMigratesAPreexistingDatabaseMissingReverseDNS is the real
// regression case for the bug this guards against: on a database that
// predates the reverse_dns column entirely (built with the original
// visit_events schema, before client_app and reverse_dns both
// existed), schema's own CREATE TABLE IF NOT EXISTS is a no-op, so an
// index referencing reverse_dns defined there -- rather than in
// migrations, after the ALTER TABLE that adds the column -- would be
// built before the column exists and fail every startup. Caught for
// real against the production database (2026-12-23); the other Open
// tests above all start from a database this same code already
// created, which already has the column from CREATE TABLE and so never
// exercises this ordering.
func TestOpenMigratesAPreexistingDatabaseMissingReverseDNS(t *testing.T) {
	path := filepath.Join(t.TempDir(), "test.db")

	raw, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatalf("open raw sqlite: %v", err)
	}
	if _, err := raw.Exec(`
		CREATE TABLE devices (
			id TEXT PRIMARY KEY, name TEXT NOT NULL, token_hash BLOB NOT NULL, created_at INTEGER NOT NULL
		);
		CREATE TABLE visit_events (
			id INTEGER PRIMARY KEY AUTOINCREMENT, device_id TEXT NOT NULL, ts INTEGER NOT NULL,
			domain TEXT, remote_ip TEXT NOT NULL, port INTEGER NOT NULL, proto TEXT NOT NULL,
			bytes_in INTEGER NOT NULL, bytes_out INTEGER NOT NULL, duration_ms INTEGER NOT NULL
		);
	`); err != nil {
		t.Fatalf("create pre-existing schema: %v", err)
	}
	if err := raw.Close(); err != nil {
		t.Fatalf("close raw sqlite: %v", err)
	}

	s, err := Open(path)
	if err != nil {
		t.Fatalf("Open should migrate a pre-existing database missing reverse_dns, got: %v", err)
	}
	s.Close()
}

func TestRemoteIPsNeedingReverseDNSOnlyReturnsUnattemptedUnresolvedIPs(t *testing.T) {
	s := openTestStore(t)

	id, _, err := s.CreateDevice("test device")
	if err != nil {
		t.Fatalf("CreateDevice: %v", err)
	}

	now := time.Now().UTC().Truncate(time.Second)
	domain := "example.com"
	if err := s.InsertEvents([]VisitEvent{
		// Has a confirmed domain: never a candidate, regardless of
		// reverse_dns, since the correlated answer is already better.
		{DeviceID: id, TS: now, Domain: &domain, RemoteIP: "93.184.216.34", Port: 443, Proto: "TCP"},
		// Unresolved, never looked up: the one that should come back.
		{DeviceID: id, TS: now, RemoteIP: "203.0.113.5", Port: 443, Proto: "TCP"},
		// Unresolved, but a second event to the same IP shouldn't
		// duplicate it in the result.
		{DeviceID: id, TS: now, RemoteIP: "203.0.113.5", Port: 443, Proto: "TCP"},
	}); err != nil {
		t.Fatalf("InsertEvents: %v", err)
	}

	ips, err := s.RemoteIPsNeedingReverseDNS(10)
	if err != nil {
		t.Fatalf("RemoteIPsNeedingReverseDNS: %v", err)
	}
	if len(ips) != 1 || ips[0] != "203.0.113.5" {
		t.Fatalf("expected exactly [203.0.113.5], got %v", ips)
	}

	if err := s.SetReverseDNS("203.0.113.5", "host.example.net"); err != nil {
		t.Fatalf("SetReverseDNS: %v", err)
	}

	again, err := s.RemoteIPsNeedingReverseDNS(10)
	if err != nil {
		t.Fatalf("RemoteIPsNeedingReverseDNS: %v", err)
	}
	if len(again) != 0 {
		t.Fatalf("expected no more candidates once looked up, got %v", again)
	}

	got, err := s.QueryEvents(id, now.Add(-time.Hour), now.Add(time.Hour))
	if err != nil {
		t.Fatalf("QueryEvents: %v", err)
	}
	for _, e := range got {
		if e.RemoteIP != "203.0.113.5" {
			continue
		}
		if e.ReverseDNS == nil || *e.ReverseDNS != "host.example.net" {
			t.Errorf("expected both 203.0.113.5 events to carry the reverse DNS result, got %+v", e.ReverseDNS)
		}
	}
}

func TestSetReverseDNSNegativeResultIsNotRetried(t *testing.T) {
	s := openTestStore(t)

	id, _, err := s.CreateDevice("test device")
	if err != nil {
		t.Fatalf("CreateDevice: %v", err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	if err := s.InsertEvents([]VisitEvent{
		{DeviceID: id, TS: now, RemoteIP: "203.0.113.9", Port: 443, Proto: "TCP"},
	}); err != nil {
		t.Fatalf("InsertEvents: %v", err)
	}

	// An empty hostname records "looked up, found nothing" -- distinct
	// from never having been attempted at all.
	if err := s.SetReverseDNS("203.0.113.9", ""); err != nil {
		t.Fatalf("SetReverseDNS: %v", err)
	}

	ips, err := s.RemoteIPsNeedingReverseDNS(10)
	if err != nil {
		t.Fatalf("RemoteIPsNeedingReverseDNS: %v", err)
	}
	if len(ips) != 0 {
		t.Fatalf("expected a negative result not to be retried, got %v", ips)
	}

	got, err := s.QueryEvents(id, now.Add(-time.Hour), now.Add(time.Hour))
	if err != nil {
		t.Fatalf("QueryEvents: %v", err)
	}
	if got[0].ReverseDNS == nil || *got[0].ReverseDNS != "" {
		t.Errorf("expected a recorded empty-string result, got %+v", got[0].ReverseDNS)
	}
}

func TestGetDeviceAndListDevices(t *testing.T) {
	s := openTestStore(t)

	if _, found, err := s.GetDevice("nope"); err != nil || found {
		t.Fatalf("expected GetDevice to report not-found cleanly, got found=%v err=%v", found, err)
	}

	id, _, err := s.CreateDevice("laptop")
	if err != nil {
		t.Fatalf("CreateDevice: %v", err)
	}

	d, found, err := s.GetDevice(id)
	if err != nil || !found {
		t.Fatalf("GetDevice: found=%v err=%v", found, err)
	}
	if d.Name != "laptop" {
		t.Errorf("expected name %q, got %q", "laptop", d.Name)
	}

	devices, err := s.ListDevices()
	if err != nil {
		t.Fatalf("ListDevices: %v", err)
	}
	if len(devices) != 1 {
		t.Fatalf("expected 1 device, got %d", len(devices))
	}
}

func TestPurgeEventsBeforeKeepsNewerEventsAndDevices(t *testing.T) {
	s := openTestStore(t)
	a, _, err := s.CreateDevice("a")
	if err != nil {
		t.Fatalf("CreateDevice: %v", err)
	}
	b, _, err := s.CreateDevice("b")
	if err != nil {
		t.Fatalf("CreateDevice: %v", err)
	}
	cutoff := time.Unix(1_700_000_000, 0).UTC()
	event := func(device string, ts time.Time) VisitEvent {
		return VisitEvent{DeviceID: device, TS: ts, RemoteIP: "203.0.113.1", Port: 443, Proto: "TCP"}
	}
	if err := s.InsertEvents([]VisitEvent{
		event(a, cutoff.Add(-48*time.Hour)),
		event(b, cutoff.Add(-time.Second)),
		event(a, cutoff), // exactly at the cutoff: kept
		event(b, cutoff.Add(time.Hour)),
	}); err != nil {
		t.Fatalf("InsertEvents: %v", err)
	}

	n, err := s.PurgeEventsBefore(cutoff)
	if err != nil {
		t.Fatalf("PurgeEventsBefore: %v", err)
	}
	if n != 2 {
		t.Fatalf("expected 2 events purged, got %d", n)
	}
	far := time.Unix(0, 0).UTC()
	future := cutoff.Add(24 * time.Hour)
	for device, want := range map[string]int{a: 1, b: 1} {
		got, err := s.QueryEvents(device, far, future)
		if err != nil {
			t.Fatalf("QueryEvents: %v", err)
		}
		if len(got) != want {
			t.Fatalf("device %s: expected %d event left, got %d", device, want, len(got))
		}
		if got[0].TS.Before(cutoff) {
			t.Fatalf("device %s: an event before the cutoff survived: %v", device, got[0].TS)
		}
	}
	devices, err := s.ListDevices()
	if err != nil || len(devices) != 2 {
		t.Fatalf("expected both devices kept, got %d (err %v)", len(devices), err)
	}
}

func TestPurgeEventsBeforeWorksAcrossBatches(t *testing.T) {
	s := openTestStore(t)
	id, _, err := s.CreateDevice("a")
	if err != nil {
		t.Fatalf("CreateDevice: %v", err)
	}
	old := time.Unix(1_600_000_000, 0).UTC()
	events := make([]VisitEvent, purgeBatchSize*2+7)
	for i := range events {
		events[i] = VisitEvent{DeviceID: id, TS: old.Add(time.Duration(i) * time.Second), RemoteIP: "203.0.113.1", Port: 443, Proto: "TCP"}
	}
	if err := s.InsertEvents(events); err != nil {
		t.Fatalf("InsertEvents: %v", err)
	}

	n, err := s.PurgeEventsBefore(time.Unix(1_700_000_000, 0))
	if err != nil {
		t.Fatalf("PurgeEventsBefore: %v", err)
	}
	if n != int64(len(events)) {
		t.Fatalf("expected all %d events purged, got %d", len(events), n)
	}
}
