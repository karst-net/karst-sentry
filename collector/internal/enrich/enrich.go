// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the karst-sentry contributors.

// Package enrich fills in a best-effort hostname for visit events whose
// remote IP was never correlated to a domain on-device -- most often
// because no DNS query the device's own proxy observed matches that
// flow at all, typically ordinary HTTP connection reuse over a shared
// CDN/edge IP rather than encrypted DNS bypassing the device (see
// docs/ARCHITECTURE.md's "Why the collector also runs its own
// reverse-DNS lookups" for how that was confirmed), which no amount of
// client-side correlation-window tuning can fix (see client/SentryCore's
// own Correlator doc comment). A PTR (reverse DNS) lookup on the IP is
// a weaker signal than an on-device-observed DNS answer -- it often
// names a CDN/hosting provider's own infrastructure (e.g. an AWS
// ec2-*.compute-1 hostname) rather than the site a person actually
// visited -- so its result is stored separately (VisitEvent.ReverseDNS),
// never folded into Domain.
package enrich

import (
	"context"
	"log/slog"
	"net"
	"strings"
	"time"

	"github.com/karst-net/karst-sentry/collector/internal/store"
)

// lookupFunc matches net.Resolver.LookupAddr's signature, substitutable
// in tests so they don't depend on real DNS.
type lookupFunc func(ctx context.Context, addr string) ([]string, error)

// Runner periodically scans for visit events with no correlated domain
// and no reverse-DNS attempt yet, and looks one up per distinct remote
// IP -- not per event, since the same infrastructure IP is typically
// behind many events. Safe to run concurrently with ingest: `Handler`
// also calls Nudge after inserting events so newly-seen IPs don't have
// to wait for the next tick.
type Runner struct {
	store    *store.Store
	logger   *slog.Logger
	lookup   lookupFunc
	interval time.Duration
	timeout  time.Duration
	batch    int

	wake chan struct{}
}

// NewRunner builds a Runner using the real system resolver.
func NewRunner(s *store.Store, logger *slog.Logger) *Runner {
	return &Runner{
		store:    s,
		logger:   logger,
		lookup:   net.DefaultResolver.LookupAddr,
		interval: 30 * time.Second,
		timeout:  3 * time.Second,
		batch:    50,
		wake:     make(chan struct{}, 1),
	}
}

// Nudge wakes a sleeping Run loop early, e.g. right after ingest, so a
// newly-seen unresolved IP doesn't sit idle until the next tick.
// Non-blocking: a Runner that's already about to run a pass (or isn't
// running yet) just drops the nudge rather than piling them up.
func (r *Runner) Nudge() {
	select {
	case r.wake <- struct{}{}:
	default:
	}
}

// Run scans and enriches in a loop, on its own goroutine, until ctx is
// cancelled -- meant to be started once from main with `go r.Run(ctx)`.
func (r *Runner) Run(ctx context.Context) {
	ticker := time.NewTicker(r.interval)
	defer ticker.Stop()
	for {
		if err := r.runOnce(ctx); err != nil {
			r.logger.Error("reverse dns enrichment pass failed", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		case <-r.wake:
		}
	}
}

func (r *Runner) runOnce(ctx context.Context) error {
	ips, err := r.store.RemoteIPsNeedingReverseDNS(r.batch)
	if err != nil {
		return err
	}
	for _, ip := range ips {
		if ctx.Err() != nil {
			return nil
		}
		hostname := r.lookupOne(ctx, ip)
		if err := r.store.SetReverseDNS(ip, hostname); err != nil {
			r.logger.Error("record reverse dns result", "remote_ip", ip, "error", err)
		}
	}
	if len(ips) > 0 {
		r.logger.Info("reverse dns enrichment pass", "looked_up", len(ips))
	}
	return nil
}

// lookupOne returns the first PTR hostname for ip, or "" if the lookup
// failed or found nothing -- a plain empty string, not an error, since
// "no PTR record" is an entirely ordinary outcome (most CDN/cloud IPs
// don't carry one at all), not something worth logging as a failure.
func (r *Runner) lookupOne(ctx context.Context, ip string) string {
	lookupCtx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()
	names, err := r.lookup(lookupCtx, ip)
	if err != nil || len(names) == 0 {
		return ""
	}
	return strings.TrimSuffix(names[0], ".")
}
