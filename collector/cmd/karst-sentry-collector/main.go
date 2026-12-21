// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the karst-sentry contributors.

// Command karst-sentry-collector runs the HTTP service that agents
// report to and administrators view reports from.
package main

import (
	"fmt"
	"log/slog"
	"net/http"
	"os"

	"github.com/karst-net/karst-sentry/collector/internal/dashboard"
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

	mux := http.NewServeMux()
	mux.Handle("/v1/devices/", ingest.Handler(s, logger))
	mux.Handle("/", dashboard.Handler(s, adminUser, adminPass))

	logger.Info("karst-sentry-collector starting", "addr", listenAddr, "sqlite", sqlitePath)
	if err := http.ListenAndServe(listenAddr, mux); err != nil {
		logger.Error("server exited", "error", err)
		os.Exit(1)
	}
}

func env(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
