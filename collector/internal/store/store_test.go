// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the karst-sentry contributors.

package store

import (
	"path/filepath"
	"testing"
	"time"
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
