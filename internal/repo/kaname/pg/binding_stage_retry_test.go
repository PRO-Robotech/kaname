// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"testing"
	"testing/synctest"

	"github.com/stretchr/testify/require"
	"golang.org/x/sync/semaphore"
)

func TestBindingStageRetryLimits(t *testing.T) {
	global := &bindingSnapshotConflict{}
	local := &bindingSnapshotConflict{accounts: []string{"account"}}
	for _, mode := range []bindingStageMode{bindingStageConverge, bindingStageSweep, bindingStageReconcile} {
		for _, conflict := range []*bindingSnapshotConflict{nil, local, global} {
			limit, weight := 3, int64(1)
			if mode == bindingStageReconcile {
				weight = 0
			} else if conflict == global {
				limit, weight = 4, 2
			}
			require.Equal(t, weight, mode.maintenanceWeight(conflict))
			require.True(t, mode.canAttempt(limit-1, conflict))
			require.False(t, mode.canAttempt(limit, conflict))
		}
	}
}

func TestBindingStageRetryWaitsWithoutConnection(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := &BindingStageParticipant{maintenance: semaphore.NewWeighted(bindingMaintenanceSlots)}
		// One ordinary scan is still running. The conflicting scan cannot
		// start a snapshot (this participant deliberately has no DB pool).
		require.True(t, p.maintenance.TryAcquire(1))
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		done := make(chan error, 1)
		go func() {
			done <- p.once(ctx, "binding", bindingStageSweep, nil, &bindingSnapshotConflict{})
		}()
		synctest.Wait()
		require.False(t, p.maintenance.TryAcquire(1), "queued retry has priority over the next ordinary scan")
		cancel()
		require.ErrorIs(t, <-done, context.Canceled)
		p.maintenance.Release(1)
		require.True(t, p.maintenance.TryAcquire(bindingMaintenanceSlots))
	})
}
