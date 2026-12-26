// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the karst-sentry contributors.

// Package retention deletes visit events once they are older than the
// configured retention period. Before it existed the collector kept
// every event it ever received, which for a record of one person's
// network activity is a privacy cost with no end date.
package retention

import (
	"context"
	"fmt"
	"log/slog"
	"strconv"
	"time"

	"github.com/karst-net/karst-sentry/collector/internal/store"
)

// DefaultDays is the retention period when KARST_SENTRY_RETENTION_DAYS
// is unset: about six months of history to look back on in the
// dashboard, without the database becoming a permanent record.
const DefaultDays = 180

// ParseDays reads KARST_SENTRY_RETENTION_DAYS. An empty value means
// DefaultDays; "0" turns purging off and keeps events forever.
func ParseDays(value string) (int, error) {
	if value == "" {
		return DefaultDays, nil
	}
	days, err := strconv.Atoi(value)
	if err != nil || days < 0 {
		return 0, fmt.Errorf("KARST_SENTRY_RETENTION_DAYS %q: must be a whole number of days, 0 to keep events forever", value)
	}
	return days, nil
}

// Runner purges events older than its retention period once at start
// and then on every interval.
type Runner struct {
	store     *store.Store
	logger    *slog.Logger
	retention time.Duration
	interval  time.Duration
	now       func() time.Time
}

// NewRunner returns a Runner that keeps days of events and purges
// hourly. days must be positive; a caller that wants no purging (days
// == 0) simply doesn't start one.
func NewRunner(s *store.Store, logger *slog.Logger, days int) *Runner {
	return &Runner{
		store:     s,
		logger:    logger,
		retention: time.Duration(days) * 24 * time.Hour,
		interval:  time.Hour,
		now:       time.Now,
	}
}

// Run purges in a loop until ctx is cancelled, meant to be started once
// from main with `go r.Run(ctx)`.
func (r *Runner) Run(ctx context.Context) {
	ticker := time.NewTicker(r.interval)
	defer ticker.Stop()
	for {
		r.runOnce()
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (r *Runner) runOnce() {
	cutoff := r.now().Add(-r.retention)
	n, err := r.store.PurgeEventsBefore(cutoff)
	if err != nil {
		r.logger.Error("retention purge failed", "deleted_before_error", n, "error", err)
		return
	}
	if n > 0 {
		r.logger.Info("retention purge", "deleted", n, "cutoff", cutoff.UTC().Format(time.RFC3339))
	}
}
