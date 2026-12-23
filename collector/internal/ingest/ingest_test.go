// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the karst-sentry contributors.

package ingest

import (
	"bytes"
	"compress/gzip"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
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

func TestIngestRequiresBearerToken(t *testing.T) {
	s := testStore(t)
	id, _, err := s.CreateDevice("laptop")
	if err != nil {
		t.Fatalf("CreateDevice: %v", err)
	}
	handler := Handler(s, testLogger(), nil)

	req := httptest.NewRequest(http.MethodPost, "/v1/devices/"+id+"/events", strings.NewReader(""))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 with no Authorization header, got %d", rec.Code)
	}
}

func TestIngestRejectsWrongToken(t *testing.T) {
	s := testStore(t)
	id, _, err := s.CreateDevice("laptop")
	if err != nil {
		t.Fatalf("CreateDevice: %v", err)
	}
	handler := Handler(s, testLogger(), nil)

	req := httptest.NewRequest(http.MethodPost, "/v1/devices/"+id+"/events", strings.NewReader(""))
	req.Header.Set("Authorization", "Bearer wrong-token")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 with wrong token, got %d", rec.Code)
	}
}

func TestIngestAcceptsBatchAndStores(t *testing.T) {
	s := testStore(t)
	id, token, err := s.CreateDevice("laptop")
	if err != nil {
		t.Fatalf("CreateDevice: %v", err)
	}
	handler := Handler(s, testLogger(), nil)

	body := `{"ts":1700000000,"domain":"example.com","remote_ip":"93.184.216.34","port":443,"proto":"TCP","bytes_in":100,"bytes_out":50,"duration_ms":10}
{"ts":1700000100,"remote_ip":"203.0.113.5","port":53,"proto":"UDP","bytes_in":64,"bytes_out":32,"duration_ms":5}
`
	req := httptest.NewRequest(http.MethodPost, "/v1/devices/"+id+"/events", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusAccepted {
		t.Fatalf("expected 202, got %d: %s", rec.Code, rec.Body.String())
	}

	got, err := s.QueryEvents(id, time.Unix(1699999000, 0).UTC(), time.Unix(1700001000, 0).UTC())
	if err != nil {
		t.Fatalf("QueryEvents: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("expected 2 stored events, got %d", len(got))
	}
}

func TestIngestAcceptsGzipBody(t *testing.T) {
	s := testStore(t)
	id, token, err := s.CreateDevice("laptop")
	if err != nil {
		t.Fatalf("CreateDevice: %v", err)
	}
	handler := Handler(s, testLogger(), nil)

	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	io.WriteString(gz, `{"ts":1700000000,"remote_ip":"93.184.216.34","port":443,"proto":"TCP","bytes_in":1,"bytes_out":1,"duration_ms":1}`+"\n")
	gz.Close()

	req := httptest.NewRequest(http.MethodPost, "/v1/devices/"+id+"/events", &buf)
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Encoding", "gzip")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusAccepted {
		t.Fatalf("expected 202, got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestIngestRejectsOversizedBody(t *testing.T) {
	s := testStore(t)
	id, token, err := s.CreateDevice("laptop")
	if err != nil {
		t.Fatalf("CreateDevice: %v", err)
	}
	handler := Handler(s, testLogger(), nil)

	// Must be valid NDJSON, repeated past the limit -- a body that's merely
	// long but syntactically invalid (e.g. "aaaa...") fails fast on the
	// first bad character well before the decoder ever reads enough bytes
	// to trip MaxBytesReader, which would test JSON validation, not the
	// size cap this test is actually for.
	line := `{"ts":1700000000,"remote_ip":"93.184.216.34","port":443,"proto":"TCP","bytes_in":1,"bytes_out":1,"duration_ms":1}` + "\n"
	oversized := strings.Repeat(line, maxRequestBytes/len(line)+2)
	req := httptest.NewRequest(http.MethodPost, "/v1/devices/"+id+"/events", strings.NewReader(oversized))
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for an oversized body, got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestIngestRejectsMissingRequiredField(t *testing.T) {
	s := testStore(t)
	id, token, err := s.CreateDevice("laptop")
	if err != nil {
		t.Fatalf("CreateDevice: %v", err)
	}
	handler := Handler(s, testLogger(), nil)

	body := `{"ts":1700000000,"port":443,"proto":"TCP"}` + "\n" // missing remote_ip
	req := httptest.NewRequest(http.MethodPost, "/v1/devices/"+id+"/events", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for missing remote_ip, got %d", rec.Code)
	}
}

func TestIngestNudgesOnlyWhenABatchHasAnUnresolvedEvent(t *testing.T) {
	s := testStore(t)
	id, token, err := s.CreateDevice("laptop")
	if err != nil {
		t.Fatalf("CreateDevice: %v", err)
	}
	nudged := 0
	handler := Handler(s, testLogger(), func() { nudged++ })

	allResolved := `{"ts":1700000000,"domain":"example.com","remote_ip":"93.184.216.34","port":443,"proto":"TCP","bytes_in":1,"bytes_out":1,"duration_ms":1}` + "\n"
	req := httptest.NewRequest(http.MethodPost, "/v1/devices/"+id+"/events", strings.NewReader(allResolved))
	req.Header.Set("Authorization", "Bearer "+token)
	handler.ServeHTTP(httptest.NewRecorder(), req)
	if nudged != 0 {
		t.Fatalf("expected no nudge when every event in the batch resolved, got %d", nudged)
	}

	hasUnresolved := `{"ts":1700000100,"remote_ip":"203.0.113.5","port":443,"proto":"TCP","bytes_in":1,"bytes_out":1,"duration_ms":1}` + "\n"
	req = httptest.NewRequest(http.MethodPost, "/v1/devices/"+id+"/events", strings.NewReader(hasUnresolved))
	req.Header.Set("Authorization", "Bearer "+token)
	handler.ServeHTTP(httptest.NewRecorder(), req)
	if nudged != 1 {
		t.Fatalf("expected exactly one nudge when a batch contains an unresolved event, got %d", nudged)
	}
}
