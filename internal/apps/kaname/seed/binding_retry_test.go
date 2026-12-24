// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package seed

import (
	"context"
	"errors"
	"strconv"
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

func TestBindingRetrySweepOutlastsRegistrationBurst(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		// Reproduce a burst longer than the first sweep, with no wall-clock sleeps.
		start := time.Now()
		const burst = 130 * time.Second
		queue := &changingQueue{
			fakeNotifyQueue: &fakeNotifyQueue{selectors: []domain.AccessBindingID{"first", "second", "next"}},
			rootProbe: func(context.Context) (string, error) {
				rev := min(time.Since(start), burst) / (2 * time.Second)
				return strconv.Itoa(int(rev)), nil
			},
		}
		var visited []domain.AccessBindingID
		engine := &fakeNotifyEngine{onBinding: func(_ context.Context, id domain.AccessBindingID) error {
			visited = append(visited, id)
			if id != "next" && time.Since(start) < burst {
				return kaname.ErrBindingStageEpochChanged
			}
			return nil
		}}
		notifications := 0
		worker := NewReconcileWorker(engine, queue, ReconcileWorkerConfig{})
		worker.sweep(t.Context(), func() { notifications++ })
		require.Equal(t, []domain.AccessBindingID{"first", "second", "next", "first", "second"}, visited)
		require.Equal(t, burst+bindingQuietWindow, time.Since(start), "one quiet period for the whole retry list")
		require.GreaterOrEqual(t, notifications, 130, "notification drain must stay live during the burst")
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
		require.Equal(t, bindingQuietWindow, time.Since(start))
		for _, id := range store.ids {
			require.Equal(t, 2, engine.callsOf(id))
		}
	})
}

func TestBindingRetryWaitIsBounded(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		alwaysChanging := rootProbe(func(context.Context) (string, error) { return time.Now().String(), nil })
		start := time.Now()
		waitForBindingRetry(t.Context(), alwaysChanging, time.Hour, nil)
		require.Equal(t, bindingQuietLimit, time.Since(start))

		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		start = time.Now()
		waitForBindingRetry(ctx, alwaysChanging, bindingQuietLimit, cancel)
		require.Equal(t, time.Second, time.Since(start))

		start = time.Now()
		waitForBindingRetry(t.Context(), rootProbe(func(context.Context) (string, error) {
			return "", errors.New("probe unavailable")
		}), bindingQuietLimit, nil)
		require.Zero(t, time.Since(start))
	})
}
