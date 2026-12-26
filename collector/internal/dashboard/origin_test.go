// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the karst-sentry contributors.

package dashboard

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/karst-net/karst-sentry/collector/internal/store"
)

const (
	testAdminUser = "admin"
	testAdminPass = "hunter2"
	testHost      = "shannon.lan:8086"
)

func newTestDashboard(t *testing.T) (http.Handler, *store.Store) {
	t.Helper()
	s, err := store.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { s.Close() })
	return Handler(s, testAdminUser, testAdminPass), s
}

// enrollRequest is the form POST the dashboard's own "Enroll" button
// sends, with whatever browser headers the case under test sets.
func enrollRequest(headers map[string]string) *http.Request {
	form := url.Values{"name": {"laptop"}}
	req := httptest.NewRequest(http.MethodPost, "http://"+testHost+"/devices", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(testAdminUser, testAdminPass)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	return req
}

func deviceCount(t *testing.T, s *store.Store) int {
	t.Helper()
	devices, err := s.ListDevices()
	if err != nil {
		t.Fatalf("ListDevices: %v", err)
	}
	return len(devices)
}

func TestEnrollAcceptsSameOriginRequests(t *testing.T) {
	cases := map[string]map[string]string{
		"origin matches host":        {"Origin": "http://" + testHost},
		"origin host case differs":   {"Origin": "http://SHANNON.lan:8086"},
		"https origin matches host":  {"Origin": "https://" + testHost},
		"sec-fetch-site same-origin": {"Sec-Fetch-Site": "same-origin", "Origin": "https://" + testHost},
		"sec-fetch-site none":        {"Sec-Fetch-Site": "none"},
		"no browser headers (curl)":  {},
	}
	for name, headers := range cases {
		t.Run(name, func(t *testing.T) {
			h, s := newTestDashboard(t)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, enrollRequest(headers))
			if rec.Code != http.StatusOK {
				t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
			}
			if got := deviceCount(t, s); got != 1 {
				t.Errorf("expected 1 enrolled device, got %d", got)
			}
		})
	}
}

func TestEnrollRefusesCrossOriginRequests(t *testing.T) {
	cases := map[string]map[string]string{
		"origin is another site":          {"Origin": "https://evil.example"},
		"origin differs only by port":     {"Origin": "http://shannon.lan:8085"},
		"origin is a lookalike subdomain": {"Origin": "http://shannon.lan:8086.evil.example"},
		"origin is null":                  {"Origin": "null"},
		"origin has a non-web scheme":     {"Origin": "file://" + testHost},
		"origin is garbage":               {"Origin": "%%%"},
		"sec-fetch-site cross-site":       {"Sec-Fetch-Site": "cross-site"},
		"sec-fetch-site same-site":        {"Sec-Fetch-Site": "same-site", "Origin": "http://" + testHost},
		// Sec-Fetch-Site wins over a matching Origin: a browser that
		// sends it has already told us where the request came from.
		"cross-site despite matching origin": {"Sec-Fetch-Site": "cross-site", "Origin": "http://" + testHost},
	}
	for name, headers := range cases {
		t.Run(name, func(t *testing.T) {
			h, s := newTestDashboard(t)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, enrollRequest(headers))
			if rec.Code != http.StatusForbidden {
				t.Fatalf("expected 403, got %d: %s", rec.Code, rec.Body.String())
			}
			if got := deviceCount(t, s); got != 0 {
				t.Errorf("expected no device enrolled, got %d", got)
			}
		})
	}
}

func TestEnrollRefusesTwoOriginHeaders(t *testing.T) {
	h, s := newTestDashboard(t)
	req := enrollRequest(nil)
	req.Header.Add("Origin", "http://"+testHost)
	req.Header.Add("Origin", "https://evil.example")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d", rec.Code)
	}
	if got := deviceCount(t, s); got != 0 {
		t.Errorf("expected no device enrolled, got %d", got)
	}
}

// A cross-site GET changes nothing, so links into the dashboard from
// elsewhere (a bookmark, a note) keep working.
func TestCrossOriginGetStillWorks(t *testing.T) {
	h, _ := newTestDashboard(t)
	req := httptest.NewRequest(http.MethodGet, "http://"+testHost+"/", nil)
	req.SetBasicAuth(testAdminUser, testAdminPass)
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	req.Header.Set("Origin", "https://evil.example")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
}

// Basic auth still runs first: an unauthenticated request gets the
// usual 401 challenge whatever its origin, so the Origin check never
// tells a stranger anything the 401 wouldn't.
func TestUnauthenticatedCrossOriginPostGets401(t *testing.T) {
	h, s := newTestDashboard(t)
	req := enrollRequest(map[string]string{"Origin": "https://evil.example"})
	req.Header.Del("Authorization")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", rec.Code)
	}
	if got := deviceCount(t, s); got != 0 {
		t.Errorf("expected no device enrolled, got %d", got)
	}
}
