// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package workloadfed

import (
	"context"
	"log/slog"
	"sync"
	"time"
)

// InvalidationFeed reads committed R4 invalidation events strictly after afterSeq.
type InvalidationFeed interface {
	ListInvalidationEventsAfter(ctx context.Context, afterSeq int64, limit int) ([]InvalidationEvent, error)
}

// InvalidationWatcherConfig configures the Kaname-side federation invalidation watcher.
type InvalidationWatcherConfig struct {
	Feed         InvalidationFeed
	PollInterval time.Duration
	BatchLimit   int
	OnInvalidate func(ev InvalidationEvent)
	OnGap        func(expectedSeq, actualSeq int64)
	OnFlushAll   func()
	// OnFeedError, when non-nil, handles feed poll errors without calling
	// OnFlushAll (for deployments where presentedcred already bypasses positive
	// caching for service_account tokens and only human ceremony tokens reside
	// in the local cache). When nil, poll errors fall back to OnFlushAll.
	OnFeedError func(err error)
	Logger      *slog.Logger
}

// InvalidationWatcherStats exposes non-secret convergence telemetry.
type InvalidationWatcherStats struct {
	LastSeq          int64
	EventsApplied    uint64
	StaleIgnored     uint64
	GapsDetected     uint64
	FlushesTriggered uint64
	Errors           uint64
}

// InvalidationWatcher tails federation_invalidation_events, tracks monotonic
// per-object revisions, detects sequence gaps, and flushes local positive
// credential caches fail-closed (ADR-0004, E03.3).
type InvalidationWatcher struct {
	feed         InvalidationFeed
	pollInterval time.Duration
	batchLimit   int
	onInvalidate func(ev InvalidationEvent)
	onGap        func(expectedSeq, actualSeq int64)
	onFlushAll   func()
	onFeedError  func(err error)
	logger       *slog.Logger

	mu               sync.Mutex
	lastSeq          int64
	objectRev        map[string]int64
	eventsApplied    uint64
	staleIgnored     uint64
	gapsDetected     uint64
	flushesTriggered uint64
	errorsTotal      uint64
}

// NewInvalidationWatcher constructs a monotonic R4 invalidation watcher.
func NewInvalidationWatcher(cfg InvalidationWatcherConfig) *InvalidationWatcher {
	interval := cfg.PollInterval
	if interval <= 0 {
		interval = 200 * time.Millisecond
	}
	limit := cfg.BatchLimit
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	return &InvalidationWatcher{
		feed:         cfg.Feed,
		pollInterval: interval,
		batchLimit:   limit,
		onInvalidate: cfg.OnInvalidate,
		onGap:        cfg.OnGap,
		onFlushAll:   cfg.OnFlushAll,
		onFeedError:  cfg.OnFeedError,
		logger:       logger,
		objectRev:    make(map[string]int64),
	}
}

// IsRevocationKind reports whether kind revokes previously minted or exchangeable trust.
func IsRevocationKind(kind InvalidationKind) bool {
	switch kind {
	case InvalidationBindingRevoked,
		InvalidationKeyRevoked,
		InvalidationProviderDisabled,
		InvalidationSADisabled:
		return true
	default:
		return false
	}
}

// PollOnce fetches and applies one batch of invalidation events after the
// current cursor. On sequence gap or feed outage it triggers fail-closed flush.
func (w *InvalidationWatcher) PollOnce(ctx context.Context) (int, error) {
	w.mu.Lock()
	afterSeq := w.lastSeq
	w.mu.Unlock()

	events, err := w.feed.ListInvalidationEventsAfter(ctx, afterSeq, w.batchLimit)
	if err != nil {
		w.mu.Lock()
		w.errorsTotal++
		if w.onFeedError == nil {
			w.flushesTriggered++
		}
		w.mu.Unlock()
		if w.onFeedError != nil {
			w.onFeedError(err)
		} else if w.onFlushAll != nil {
			w.onFlushAll()
		}
		return 0, err
	}
	if len(events) == 0 {
		return 0, nil
	}

	var toNotify []InvalidationEvent
	var gapExpected, gapActual int64
	var gapFound bool
	var needFlush bool

	w.mu.Lock()
	expectedSeq := w.lastSeq + 1
	if w.lastSeq > 0 && events[0].Seq > expectedSeq {
		gapFound = true
		gapExpected = expectedSeq
		gapActual = events[0].Seq
		w.gapsDetected++
		needFlush = true
	}
	for _, ev := range events {
		if ev.Seq > w.lastSeq {
			if w.lastSeq > 0 && ev.Seq > w.lastSeq+1 && !gapFound {
				gapFound = true
				gapExpected = w.lastSeq + 1
				gapActual = ev.Seq
				w.gapsDetected++
				needFlush = true
			}
			w.lastSeq = ev.Seq
		}
		if prevRev, seen := w.objectRev[ev.ObjectID]; seen && ev.ObjectRevision <= prevRev {
			w.staleIgnored++
			continue
		}
		w.objectRev[ev.ObjectID] = ev.ObjectRevision
		w.eventsApplied++
		toNotify = append(toNotify, ev)
		if IsRevocationKind(ev.Kind) {
			needFlush = true
		}
	}
	if needFlush {
		w.flushesTriggered++
	}
	w.mu.Unlock()

	if gapFound && w.onGap != nil {
		w.onGap(gapExpected, gapActual)
	}
	if needFlush && w.onFlushAll != nil {
		w.onFlushAll()
	}
	if w.onInvalidate != nil {
		for _, ev := range toNotify {
			w.onInvalidate(ev)
		}
	}
	return len(toNotify), nil
}

// Run polls until ctx is cancelled.
func (w *InvalidationWatcher) Run(ctx context.Context) {
	ticker := time.NewTicker(w.pollInterval)
	defer ticker.Stop()
	for {
		if _, err := w.PollOnce(ctx); err != nil && ctx.Err() == nil {
			w.logger.Warn("workload federation invalidation poll failed (flushed fail-closed)",
				slog.String("err", err.Error()))
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// Stats returns a point-in-time snapshot of watcher counters.
func (w *InvalidationWatcher) Stats() InvalidationWatcherStats {
	w.mu.Lock()
	defer w.mu.Unlock()
	return InvalidationWatcherStats{
		LastSeq:          w.lastSeq,
		EventsApplied:    w.eventsApplied,
		StaleIgnored:     w.staleIgnored,
		GapsDetected:     w.gapsDetected,
		FlushesTriggered: w.flushesTriggered,
		Errors:           w.errorsTotal,
	}
}
