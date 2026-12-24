# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright the karst-sentry contributors.
#
# Multi-stage build, modeled on karst-net/karst's server/management/
# Dockerfile.multistage but without that one's `CGO_ENABLED=1`/gcc step:
# this collector's one real dependency, modernc.org/sqlite, is pure Go,
# so there's nothing here cgo would buy and a static binary on
# gcr.io/distroless/static is both smaller and a narrower attack surface
# than the ubuntu:24.04 base that dependency would otherwise justify.

FROM golang:1.22-bookworm AS builder
WORKDIR /app

COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -ldflags="-s -w" -o /karst-sentry-collector ./cmd/karst-sentry-collector

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=builder /karst-sentry-collector /karst-sentry-collector
# 8085: agents' ingest (behind a TLS-terminating proxy). 8086: admin
# dashboard, never forwarded. See cmd/karst-sentry-collector/main.go.
EXPOSE 8085 8086
ENTRYPOINT ["/karst-sentry-collector"]
