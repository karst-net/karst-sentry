// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the karst-sentry contributors.

// Command karst-sentry-collector runs the HTTP service that agents
// report to and administrators view reports from, on two separate
// listeners: one for agents (meant to sit behind a TLS-terminating
// reverse proxy) and one for the admin dashboard (never forwarded).
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/karst-net/karst-sentry/collector/internal/dashboard"
	"github.com/karst-net/karst-sentry/collector/internal/enrich"
	"github.com/karst-net/karst-sentry/collector/internal/ingest"
	"github.com/karst-net/karst-sentry/collector/internal/retention"
	"github.com/karst-net/karst-sentry/collector/internal/store"
)

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stderr, nil))

	// Two listeners, not one: the agents' ingest routes and the admin
	// dashboard deliberately never share a port. The ingest listener is
	// the only one a TLS-terminating reverse proxy (deploy/
	// Caddyfile.snippet) should ever forward from the internet; the
	// dashboard listener stays on the LAN/tailnet. Before this split,
	// the one port the home router forwarded served the dashboard and
	// its basic-auth prompt to the whole internet, in cleartext, right
	// alongside agents' bearer tokens.
	ingestAddr := env("KARST_SENTRY_LISTEN_ADDR", ":8085")
	adminAddr := env("KARST_SENTRY_ADMIN_LISTEN_ADDR", "127.0.0.1:8086")
	sqlitePath := env("KARST_SENTRY_SQLITE_PATH", "karst-sentry.db")
	adminUser := os.Getenv("KARST_SENTRY_ADMIN_USER")
	adminPass := os.Getenv("KARST_SENTRY_ADMIN_PASS")
	if adminUser == "" || adminPass == "" {
		fmt.Fprintln(os.Stderr, "KARST_SENTRY_ADMIN_USER and KARST_SENTRY_ADMIN_PASS must both be set")
		os.Exit(1)
	}
	if err := checkDistinctAddrs(ingestAddr, adminAddr); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	retentionDays, err := retention.ParseDays(os.Getenv("KARST_SENTRY_RETENTION_DAYS"))
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}

	s, err := store.Open(sqlitePath)
	if err != nil {
		logger.Error("open store", "error", err)
		os.Exit(1)
	}
	defer s.Close()

	reverseDNS := enrich.NewRunner(s, logger)

	ingestServer := newServer(ingestAddr, ingestRoutes(s, logger, reverseDNS.Nudge))
	adminServer := newServer(adminAddr, adminRoutes(s, adminUser, adminPass))

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	go reverseDNS.Run(ctx)
	if retentionDays > 0 {
		go retention.NewRunner(s, logger, retentionDays).Run(ctx)
	} else {
		logger.Warn("event retention is off: KARST_SENTRY_RETENTION_DAYS=0 keeps every event forever")
	}

	serveErr := make(chan error, 2)
	for _, srv := range []struct {
		name   string
		server *http.Server
	}{{"ingest", ingestServer}, {"admin", adminServer}} {
		go func() {
			logger.Info("karst-sentry-collector listening", "listener", srv.name, "addr", srv.server.Addr)
			if err := srv.server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				serveErr <- fmt.Errorf("%s listener: %w", srv.name, err)
			}
		}()
	}
	logger.Info("karst-sentry-collector starting", "sqlite", sqlitePath, "retention_days", retentionDays)

	exitCode := 0
	select {
	case err := <-serveErr:
		// Either listener failing takes the whole process down rather
		// than leaving half a collector running: Nomad restarts it, and
		// a dashboard that silently never came up is worse than a
		// restart loop someone notices.
		logger.Error("server exited", "error", err)
		exitCode = 1
	case <-ctx.Done():
		// Nomad sends SIGTERM on stop/deploy/restart and then waits a
		// grace period before SIGKILL; shutting down cleanly here means
		// an in-flight ingest POST finishes rather than getting cut off
		// mid-write.
		logger.Info("shutting down")
	}
	stop()
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for _, srv := range []*http.Server{ingestServer, adminServer} {
		if err := srv.Shutdown(shutdownCtx); err != nil {
			logger.Error("graceful shutdown failed", "addr", srv.Addr, "error", err)
			exitCode = 1
		}
	}
	if exitCode != 0 {
		os.Exit(exitCode)
	}
}

// ingestRoutes is everything an agent needs, and nothing else: the
// health check and the per-device event upload. Anything else on this
// listener is a 404, so forwarding this port can never expose the
// dashboard or its basic-auth prompt.
func ingestRoutes(s *store.Store, logger *slog.Logger, nudge func()) http.Handler {
	mux := http.NewServeMux()
	// Unauthenticated on purpose: this is what deploy/nomad/
	// karst-sentry.nomad.hcl's service check polls, and a health check
	// that itself required a credential would be a strange thing to hand
	// to Nomad.
	mux.HandleFunc("GET /healthz", healthz)
	mux.Handle("/v1/devices/", ingest.Handler(s, logger, nudge))
	return mux
}

// adminRoutes is the dashboard (basic auth) plus its own health check,
// served only on the admin listener.
func adminRoutes(s *store.Store, adminUser, adminPass string) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", healthz)
	mux.Handle("/", dashboard.Handler(s, adminUser, adminPass))
	return mux
}

func healthz(w http.ResponseWriter, r *http.Request) {
	w.WriteHeader(http.StatusOK)
	w.Write([]byte("ok"))
}

func newServer(addr string, handler http.Handler) *http.Server {
	return &http.Server{
		Addr:    addr,
		Handler: handler,
		// Personal-scale traffic, not a public-internet-facing API, but
		// an http.Server with none of these set will hold a connection
		// open indefinitely for a client that trickles bytes in slowly
		// (or never sends a body at all) -- cheap to avoid.
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
}

// checkDistinctAddrs refuses a configuration that would put both
// listeners on the same port, which would either fail to bind or (with
// different hosts on one port) be easy to forward by mistake.
func checkDistinctAddrs(ingestAddr, adminAddr string) error {
	_, ingestPort, err := net.SplitHostPort(ingestAddr)
	if err != nil {
		return fmt.Errorf("KARST_SENTRY_LISTEN_ADDR %q: %w", ingestAddr, err)
	}
	_, adminPort, err := net.SplitHostPort(adminAddr)
	if err != nil {
		return fmt.Errorf("KARST_SENTRY_ADMIN_LISTEN_ADDR %q: %w", adminAddr, err)
	}
	if ingestPort == adminPort {
		return fmt.Errorf("KARST_SENTRY_LISTEN_ADDR (%s) and KARST_SENTRY_ADMIN_LISTEN_ADDR (%s) must use different ports: the dashboard must never share the agents' forwarded port", ingestAddr, adminAddr)
	}
	return nil
}

func env(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
