// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the karst-sentry contributors.

// Package ingest serves the endpoint agents report to.
package ingest

import (
	"compress/gzip"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/karst-net/karst-sentry/collector/internal/store"
)

const (
	// maxRequestBytes caps the raw (possibly gzip-compressed) request
	// body. Personal-scale deployments never send anything close to
	// this; it exists so a misbehaving or malicious client can't make
	// the collector buffer an unbounded amount of memory.
	maxRequestBytes = 2 << 20 // 2 MiB

	// maxDecompressedBytes caps the gzip output too, independent of
	// maxRequestBytes -- a small gzip payload can still expand to a much
	// larger decompressed size ("zip bomb"), so capping only the
	// compressed side isn't enough on its own.
	maxDecompressedBytes = 20 << 20 // 20 MiB
)

// eventWire is the JSON shape an agent sends, one object per line
// (NDJSON), optionally gzip-compressed. device_id is taken from the URL
// path, not trusted from the body.
type eventWire struct {
	TS         int64   `json:"ts"` // unix seconds
	Domain     *string `json:"domain"`
	RemoteIP   string  `json:"remote_ip"`
	Port       int     `json:"port"`
	Proto      string  `json:"proto"`
	ClientApp  *string `json:"client_app"`
	BytesIn    int64   `json:"bytes_in"`
	BytesOut   int64   `json:"bytes_out"`
	DurationMS int64   `json:"duration_ms"`
}

// Handler serves POST /v1/devices/{id}/events. nudge, if non-nil, is
// called once after a batch containing at least one unresolved
// (Domain == nil) event is stored -- wired to enrich.Runner.Nudge so a
// newly-seen unresolved IP doesn't sit idle until that runner's own
// next periodic tick.
func Handler(s *store.Store, logger *slog.Logger, nudge func()) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/devices/{id}/events", func(w http.ResponseWriter, r *http.Request) {
		deviceID := r.PathValue("id")

		token, ok := bearerToken(r)
		if !ok {
			http.Error(w, "missing bearer token", http.StatusUnauthorized)
			return
		}
		authenticated, err := s.Authenticate(deviceID, token)
		if err != nil {
			logger.Error("authenticate device", "device_id", deviceID, "error", err)
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		if !authenticated {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}

		body := io.Reader(http.MaxBytesReader(w, r.Body, maxRequestBytes))
		if r.Header.Get("Content-Encoding") == "gzip" {
			gz, err := gzip.NewReader(body)
			if err != nil {
				http.Error(w, "bad gzip body", http.StatusBadRequest)
				return
			}
			defer gz.Close()
			body = &capReader{r: gz, remaining: maxDecompressedBytes}
		}

		events, err := decodeNDJSON(deviceID, body)
		if err != nil {
			// Both rejections are logged: the agent drops a batch the
			// collector keeps refusing (see client/SentryCore's
			// Uploader), so these lines are the only record on this
			// side of what was refused and why.
			var tooLarge *http.MaxBytesError
			if errors.As(err, &tooLarge) || errors.Is(err, errDecompressedTooLarge) {
				logger.Warn("rejected oversized event batch",
					"device_id", deviceID,
					"gzip", r.Header.Get("Content-Encoding") == "gzip",
					"content_length", r.ContentLength,
					"max_request_bytes", maxRequestBytes,
					"max_decompressed_bytes", maxDecompressedBytes,
				)
				http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
				return
			}
			logger.Warn("rejected malformed event batch", "device_id", deviceID, "error", err)
			http.Error(w, "bad request body: "+err.Error(), http.StatusBadRequest)
			return
		}

		if err := s.InsertEvents(events); err != nil {
			logger.Error("insert events", "device_id", deviceID, "error", err)
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}

		if nudge != nil {
			for _, e := range events {
				if e.Domain == nil {
					nudge()
					break
				}
			}
		}

		logger.Info("ingested events", "device_id", deviceID, "count", len(events))
		w.WriteHeader(http.StatusAccepted)
	})
	return mux
}

// errDecompressedTooLarge is capReader's error once a gzip body
// expands past maxDecompressedBytes.
var errDecompressedTooLarge = errors.New("decompressed request body too large")

// capReader is io.LimitReader that fails instead of ending quietly. A
// LimitReader at the cap looks like a clean end of input, so a batch
// that expanded past maxDecompressedBytes and happened to be cut at a
// line boundary was accepted with every event after the cut silently
// lost; cut mid-line, it came back as a 400 that blamed the body's
// syntax instead of its size.
type capReader struct {
	r         io.Reader
	remaining int64
}

func (c *capReader) Read(p []byte) (int, error) {
	if c.remaining <= 0 {
		// Only an error if there really is more: a body of exactly the
		// cap is fine.
		var probe [1]byte
		n, err := c.r.Read(probe[:])
		if n > 0 {
			return 0, errDecompressedTooLarge
		}
		return 0, err
	}
	if int64(len(p)) > c.remaining {
		p = p[:c.remaining]
	}
	n, err := c.r.Read(p)
	c.remaining -= int64(n)
	return n, err
}

func bearerToken(r *http.Request) (string, bool) {
	h := r.Header.Get("Authorization")
	const prefix = "Bearer "
	if !strings.HasPrefix(h, prefix) {
		return "", false
	}
	token := strings.TrimPrefix(h, prefix)
	if token == "" {
		return "", false
	}
	return token, true
}

func decodeNDJSON(deviceID string, r io.Reader) ([]store.VisitEvent, error) {
	dec := json.NewDecoder(r)
	var events []store.VisitEvent
	for dec.More() {
		var w eventWire
		if err := dec.Decode(&w); err != nil {
			return nil, err
		}
		if w.RemoteIP == "" {
			return nil, errors.New("missing field: remote_ip")
		}
		if w.Proto == "" {
			return nil, errors.New("missing field: proto")
		}
		events = append(events, store.VisitEvent{
			DeviceID:   deviceID,
			TS:         time.Unix(w.TS, 0).UTC(),
			Domain:     w.Domain,
			RemoteIP:   w.RemoteIP,
			Port:       w.Port,
			Proto:      w.Proto,
			ClientApp:  w.ClientApp,
			BytesIn:    w.BytesIn,
			BytesOut:   w.BytesOut,
			DurationMS: w.DurationMS,
		})
	}
	return events, nil
}
