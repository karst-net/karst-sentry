// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the karst-sentry contributors.

package main

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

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

func serve(h http.Handler, method, path string, body io.Reader, header http.Header) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, body)
	for k, v := range header {
		req.Header[k] = v
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

// The listener an operator forwards from the internet must never serve
// the dashboard, its device-creation form, or even its basic-auth
// challenge -- whatever credentials are sent.
func TestIngestListenerDoesNotServeDashboard(t *testing.T) {
	s := testStore(t)
	h := ingestRoutes(s, slog.New(slog.NewTextHandler(io.Discard, nil)), nil)

	auth := http.Header{}
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.SetBasicAuth("admin", "secret")
	auth.Set("Authorization", req.Header.Get("Authorization"))

	for _, tc := range []struct {
		method, path string
	}{
		{http.MethodGet, "/"},
		{http.MethodGet, "/devices/abc"},
		{http.MethodPost, "/devices"},
	} {
		for _, hdr := range []http.Header{nil, auth} {
			rec := serve(h, tc.method, tc.path, strings.NewReader("name=x"), hdr)
			if rec.Code != http.StatusNotFound {
				t.Errorf("%s %s on ingest listener: expected 404, got %d", tc.method, tc.path, rec.Code)
			}
			if rec.Header().Get("WWW-Authenticate") != "" {
				t.Errorf("%s %s on ingest listener: must not send a basic-auth challenge", tc.method, tc.path)
			}
		}
	}

	devices, err := s.ListDevices()
	if err != nil {
		t.Fatalf("ListDevices: %v", err)
	}
	if len(devices) != 0 {
		t.Fatalf("POST /devices on the ingest listener created %d device(s)", len(devices))
	}
}

func TestIngestListenerServesAgentRoutes(t *testing.T) {
	s := testStore(t)
	id, token, err := s.CreateDevice("laptop")
	if err != nil {
		t.Fatalf("CreateDevice: %v", err)
	}
	h := ingestRoutes(s, slog.New(slog.NewTextHandler(io.Discard, nil)), nil)

	if rec := serve(h, http.MethodGet, "/healthz", nil, nil); rec.Code != http.StatusOK {
		t.Errorf("GET /healthz: expected 200, got %d", rec.Code)
	}

	body := `{"ts":1700000000,"domain":"example.com","remote_ip":"93.184.216.34","port":443,"proto":"TCP","bytes_in":1,"bytes_out":1,"duration_ms":1}` + "\n"
	hdr := http.Header{"Authorization": {"Bearer " + token}}
	if rec := serve(h, http.MethodPost, "/v1/devices/"+id+"/events", strings.NewReader(body), hdr); rec.Code != http.StatusAccepted {
		t.Errorf("POST events: expected 202, got %d (%s)", rec.Code, rec.Body.String())
	}
}

func TestAdminListenerServesDashboardNotIngest(t *testing.T) {
	s := testStore(t)
	id, token, err := s.CreateDevice("laptop")
	if err != nil {
		t.Fatalf("CreateDevice: %v", err)
	}
	h := adminRoutes(s, "admin", "secret")

	if rec := serve(h, http.MethodGet, "/", nil, nil); rec.Code != http.StatusUnauthorized {
		t.Errorf("GET / without credentials: expected 401, got %d", rec.Code)
	}
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.SetBasicAuth("admin", "secret")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Errorf("GET / with credentials: expected 200, got %d", rec.Code)
	}

	// The upload route belongs to the ingest listener only; here it falls
	// through to the dashboard, which demands the admin credential.
	hdr := http.Header{"Authorization": {"Bearer " + token}}
	if rec := serve(h, http.MethodPost, "/v1/devices/"+id+"/events", strings.NewReader("{}\n"), hdr); rec.Code == http.StatusAccepted {
		t.Errorf("POST events on admin listener: expected it not to be accepted")
	}
}

func TestCheckDistinctAddrs(t *testing.T) {
	for _, tc := range []struct {
		ingest, admin string
		ok            bool
	}{
		{":8085", "127.0.0.1:8086", true},
		{":8085", ":8086", true},
		{":8085", ":8085", false},
		{":8085", "127.0.0.1:8085", false},
		{"8085", ":8086", false},
	} {
		err := checkDistinctAddrs(tc.ingest, tc.admin)
		if (err == nil) != tc.ok {
			t.Errorf("checkDistinctAddrs(%q, %q): ok=%v, err=%v", tc.ingest, tc.admin, tc.ok, err)
		}
	}
}
