// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package seed

import (
	"context"
	"testing"
	"testing/synctest"
	"time"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/stretchr/testify/require"
)

type rootProbe func(context.Context) (string, error)

func (p rootProbe) BindingRootEpoch(ctx context.Context) (string, error) { return p(ctx) }

type changingQueue struct {
	*fakeNotifyQueue
	rootProbe
}

func TestBindingRetrySweepDoesNotWaitForRegistrations(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		queue := &changingQueue{
			fakeNotifyQueue: &fakeNotifyQueue{selectors: []domain.AccessBindingID{"first", "second", "next"}},
			rootProbe:       func(context.Context) (string, error) { t.Fatal("unexpected root probe"); return "", nil },
		}
		var visited []domain.AccessBindingID
		engine := &fakeNotifyEngine{onBinding: func(_ context.Context, id domain.AccessBindingID) error {
			visited = append(visited, id)
			if id != "next" && len(visited) <= 3 {
				return kaname.ErrBindingStageEpochChanged
			}
			return nil
		}}
		notifications := 0
		worker := NewReconcileWorker(engine, queue, ReconcileWorkerConfig{})
		worker.sweep(t.Context(), func() { notifications++ })
		require.Equal(t, []domain.AccessBindingID{"first", "second", "next", "first", "second"}, visited)
		require.Zero(t, time.Since(start))
		require.Equal(t, len(visited), notifications)
	})
}

type changingBackfill struct {
	*convergeStore
	rootProbe
}

func TestBindingRetryBackfillStillRequiresARealSuccessfulPass(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store := &changingBackfill{
			convergeStore: &convergeStore{ids: fiveBindings()},
			rootProbe:     func(context.Context) (string, error) { return "stable", nil },
		}
		engine := &convergeEngine{fail: func(_ context.Context, id domain.AccessBindingID, attempt int) error {
			if id == store.ids[0] || attempt == 1 {
				return kaname.ErrBindingStageEpochChanged
			}
			return nil
		}}
		start := time.Now()
		result, err := NewBackfillRunner(engine, store, BackfillConfig{}).RunOnce(t.Context())
		require.ErrorIs(t, err, kaname.ErrBindingStageEpochChanged)
		require.Equal(t, []domain.AccessBindingID{store.ids[0]}, result.FailedBindings)
		require.Equal(t, 4, result.BindingsReconciled)
		require.Zero(t, time.Since(start))
		for _, id := range store.ids {
			require.Equal(t, 2, engine.callsOf(id))
		}
	})
}
