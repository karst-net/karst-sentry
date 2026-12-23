// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the karst-sentry contributors.

// Command karst-sentry-collector runs the HTTP service that agents
// report to and administrators view reports from.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/karst-net/karst-sentry/collector/internal/dashboard"
	"github.com/karst-net/karst-sentry/collector/internal/enrich"
	"github.com/karst-net/karst-sentry/collector/internal/ingest"
	"github.com/karst-net/karst-sentry/collector/internal/store"
)

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stderr, nil))

	listenAddr := env("KARST_SENTRY_LISTEN_ADDR", ":8085")
	sqlitePath := env("KARST_SENTRY_SQLITE_PATH", "karst-sentry.db")
	adminUser := os.Getenv("KARST_SENTRY_ADMIN_USER")
	adminPass := os.Getenv("KARST_SENTRY_ADMIN_PASS")
	if adminUser == "" || adminPass == "" {
		fmt.Fprintln(os.Stderr, "KARST_SENTRY_ADMIN_USER and KARST_SENTRY_ADMIN_PASS must both be set")
		os.Exit(1)
	}

	s, err := store.Open(sqlitePath)
	if err != nil {
		logger.Error("open store", "error", err)
		os.Exit(1)
	}
	defer s.Close()

	reverseDNS := enrich.NewRunner(s, logger)

	mux := http.NewServeMux()
	// Unauthenticated and registered ahead of "/" on purpose: this is
	// what deploy/nomad/karst-sentry.nomad.hcl's service check polls, and
	// a health check that itself required the admin credential would be
	// a strange thing to hand to Nomad.
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("ok"))
	})
	mux.Handle("/v1/devices/", ingest.Handler(s, logger, reverseDNS.Nudge))
	mux.Handle("/", dashboard.Handler(s, adminUser, adminPass))

	server := &http.Server{
		Addr:    listenAddr,
		Handler: mux,
		// Personal-scale traffic, not a public-internet-facing API, but
		// an http.Server with none of these set will hold a connection
		// open indefinitely for a client that trickles bytes in slowly
		// (or never sends a body at all) -- cheap to avoid.
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	go reverseDNS.Run(ctx)

	serveErr := make(chan error, 1)
	go func() {
		logger.Info("karst-sentry-collector starting", "addr", listenAddr, "sqlite", sqlitePath)
		serveErr <- server.ListenAndServe()
	}()

	select {
	case err := <-serveErr:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("server exited", "error", err)
			os.Exit(1)
		}
	case <-ctx.Done():
		// Nomad sends SIGTERM on stop/deploy/restart and then waits a
		// grace period before SIGKILL; shutting down cleanly here means
		// an in-flight ingest POST finishes rather than getting cut off
		// mid-write.
		stop()
		logger.Info("shutting down")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := server.Shutdown(shutdownCtx); err != nil {
			logger.Error("graceful shutdown failed", "error", err)
			os.Exit(1)
		}
	}
}

func env(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
