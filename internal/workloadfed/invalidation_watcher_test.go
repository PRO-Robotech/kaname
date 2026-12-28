// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package workloadfed

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

type fakeInvalidationFeed struct {
	mu     sync.Mutex
	events []InvalidationEvent
	err    error
}

func (f *fakeInvalidationFeed) ListInvalidationEventsAfter(_ context.Context, afterSeq int64, limit int) ([]InvalidationEvent, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return nil, f.err
	}
	var out []InvalidationEvent
	for _, ev := range f.events {
		if ev.Seq > afterSeq {
			out = append(out, ev)
			if len(out) >= limit {
				break
			}
		}
	}
	return out, nil
}

func TestInvalidationWatcher_MonotonicGapAndFailClosed(t *testing.T) {
	now := time.Now().UTC()
	feed := &fakeInvalidationFeed{
		events: []InvalidationEvent{
			{Seq: 1, EventID: "evt_0000000000000000000001", Kind: InvalidationBindingRevoked, AccountID: "acc_1", ObjectID: "soc_1", ObjectRevision: 2, CommittedAt: now},
		},
	}

	var flushes int
	var gaps int
	var applied []InvalidationEvent
	w := NewInvalidationWatcher(InvalidationWatcherConfig{
		Feed: feed,
		OnInvalidate: func(ev InvalidationEvent) {
			applied = append(applied, ev)
		},
		OnGap: func(expected, actual int64) {
			gaps++
		},
		OnFlushAll: func() {
			flushes++
		},
	})

	// 1. Revocation seq=1 triggers flush and records object revision 2.
	n, err := w.PollOnce(context.Background())
	if err != nil || n != 1 || flushes != 1 || gaps != 0 {
		t.Fatalf("step 1 unexpected: n=%d err=%v flushes=%d gaps=%d", n, err, flushes, gaps)
	}

	// 2. Older revision (rev=1) for same object on seq=2 MUST be ignored (no resurrection!).
	feed.events = append(feed.events, InvalidationEvent{
		Seq: 2, EventID: "evt_0000000000000000000002", Kind: InvalidationKeysetPublished, AccountID: "acc_1", ObjectID: "soc_1", ObjectRevision: 1, CommittedAt: now,
	})
	n, err = w.PollOnce(context.Background())
	if err != nil || n != 0 || flushes != 1 {
		t.Fatalf("stale revision should be ignored: n=%d err=%v flushes=%d", n, err, flushes)
	}
	if st := w.Stats(); st.StaleIgnored != 1 {
		t.Fatalf("expected StaleIgnored=1, got %+v", st)
	}

	// 3. Sequence gap (seq=2 -> seq=5) MUST detect gap and flush fail-closed even for non-revocation event.
	feed.events = append(feed.events, InvalidationEvent{
		Seq: 5, EventID: "evt_0000000000000000000005", Kind: InvalidationKeysetPublished, AccountID: "acc_1", ObjectID: "wip_1", ObjectRevision: 3, CommittedAt: now,
	})
	n, err = w.PollOnce(context.Background())
	if err != nil || n != 1 || gaps != 1 || flushes != 2 {
		t.Fatalf("gap handling failed: n=%d err=%v gaps=%d flushes=%d", n, err, gaps, flushes)
	}

	// 4. Feed outage triggers fail-closed flush when OnFeedError is nil.
	feed.err = errors.New("pg down")
	if _, err := w.PollOnce(context.Background()); err == nil || flushes != 3 {
		t.Fatalf("feed error should trigger fail-closed flush: err=%v flushes=%d", err, flushes)
	}
}

func TestInvalidationWatcher_OnFeedErrorPreservesHumanCacheWhileFlushingRevocations(t *testing.T) {
	now := time.Now().UTC()
	feed := &fakeInvalidationFeed{
		events: []InvalidationEvent{
			{Seq: 1, EventID: "evt_0000000000000000000011", Kind: InvalidationProviderDisabled, AccountID: "acc_1", ObjectID: "wip_1", ObjectRevision: 2, CommittedAt: now},
		},
	}

	var flushes int
	var feedErrs int
	w := NewInvalidationWatcher(InvalidationWatcherConfig{
		Feed: feed,
		OnFlushAll: func() {
			flushes++
		},
		OnFeedError: func(_ error) {
			feedErrs++
		},
	})

	// Committed revocation STILL triggers OnFlushAll (stop-exchange continuity).
	if n, err := w.PollOnce(context.Background()); err != nil || n != 1 || flushes != 1 || feedErrs != 0 {
		t.Fatalf("committed revocation must flush: n=%d err=%v flushes=%d feedErrs=%d", n, err, flushes, feedErrs)
	}

	// Temporary DB outage notifies OnFeedError without wiping unrelated human ceremony cache.
	feed.err = errors.New("temporary pg outage")
	if _, err := w.PollOnce(context.Background()); err == nil || flushes != 1 || feedErrs != 1 {
		t.Fatalf("feed error should route to OnFeedError without calling OnFlushAll: err=%v flushes=%d feedErrs=%d", err, flushes, feedErrs)
	}

	// Recovery with a sequence gap STILL flushes fail-closed.
	feed.err = nil
	feed.events = append(feed.events, InvalidationEvent{
		Seq: 4, EventID: "evt_0000000000000000000014", Kind: InvalidationKeyRevoked, AccountID: "acc_1", ObjectID: "wip_1", ObjectRevision: 3, CommittedAt: now,
	})
	if n, err := w.PollOnce(context.Background()); err != nil || n != 1 || flushes != 2 {
		t.Fatalf("recovery with gap must flush: n=%d err=%v flushes=%d", n, err, flushes)
	}
}
