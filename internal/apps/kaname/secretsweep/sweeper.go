// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package secretsweep periodically clears any one-shot credentials left in
// finished operation responses, including responses stored by legacy writers.
package secretsweep

import (
	"context"
	"log/slog"
	"time"
)

// Store — the durable side of the sweep. Implemented by the Postgres adapter
// (repo/kaname/pg.OpsResponseRedactor); the use-case never sees pgx.
type Store interface {
	SweepStrandedSecrets(ctx context.Context, spec Spec) (Result, error)
}

// Spec / Result mirror the adapter's contract. They are declared here because the
// port belongs to the caller, not to the adapter (clean architecture); the adapter
// converts.
type Spec struct {
	Targets []Target
	Settled time.Duration
	// Window optionally limits the age of responses. Zero covers all settled rows.
	Window time.Duration
	Limit  int
}

// Target — one credential-bearing response type and the fields to clear on it.
type Target struct {
	ResponseType string
	Fields       []string
}

// Result reports rows read, cleared and flagged for review.
type Result struct {
	Scanned     int
	Redacted    int
	NeedsReview int
}

// Sweeper runs Store.SweepStrandedSecrets on an interval.
type Sweeper struct {
	store    Store
	spec     Spec
	interval time.Duration
	logger   *slog.Logger
	// ticker — injectable for deterministic tests; nil → time.NewTicker.
	ticker func(time.Duration) (<-chan time.Time, func())
}

// New builds the sweeper. interval <= 0 → defaultInterval.
func New(store Store, spec Spec, interval time.Duration, logger *slog.Logger) *Sweeper {
	if interval <= 0 {
		interval = defaultInterval
	}
	if logger == nil {
		logger = slog.Default()
	}
	return &Sweeper{store: store, spec: spec, interval: interval, logger: logger}
}

// defaultInterval is the time between batches of settled responses.
const defaultInterval = time.Minute

// WithTicker replaces the clock (tests).
func (s *Sweeper) WithTicker(f func(time.Duration) (<-chan time.Time, func())) *Sweeper {
	s.ticker = f
	return s
}

// Run sweeps once immediately and then on the interval until ctx is done.
// Each replica polls the shared store and resumes work left by any replica.
func (s *Sweeper) Run(ctx context.Context) {
	s.SweepOnce(ctx)

	var (
		c    <-chan time.Time
		stop func()
	)
	if s.ticker != nil {
		c, stop = s.ticker(s.interval)
	} else {
		t := time.NewTicker(s.interval)
		c, stop = t.C, t.Stop
	}
	defer stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-c:
			s.SweepOnce(ctx)
		}
	}
}

// SweepOnce runs a single pass and reports what it found.
func (s *Sweeper) SweepOnce(ctx context.Context) Result {
	res, err := s.store.SweepStrandedSecrets(ctx, s.spec)
	if err != nil {
		s.logger.ErrorContext(ctx, "one-shot credential backstop sweep failed — a credential may remain staged in a finished operation",
			slog.Any("err", err))
	}
	if res.Redacted > 0 {
		s.logger.WarnContext(ctx, "one-shot credential backstop cleared credentials from finished operation responses",
			slog.Int("redacted", res.Redacted),
			slog.Int("scanned", res.Scanned))
	}
	if res.NeedsReview > 0 {
		s.logger.ErrorContext(ctx, "one-shot credential backstop flagged unreadable responses for review",
			slog.Int("needs_review", res.NeedsReview))
	}
	return res
}
