// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package seed

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"slices"
	"strconv"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/stretchr/testify/require"
)

type cadenceWork struct {
	BindingWork
	mu         sync.Mutex
	pass       BindingPass
	failDelay  bool
	failPlan   bool
	failed     bool
	holdReport bool
	state      cadenceState
}

type cadenceState struct {
	starts     []time.Time
	delayReads int
	plans      int
	reported   bool
}

func (w *cadenceWork) snapshot() cadenceState {
	w.mu.Lock()
	defer w.mu.Unlock()
	state := w.state
	state.starts = slices.Clone(state.starts)
	return state
}

func (w *cadenceWork) BindingPassDelay(_ context.Context, interval time.Duration) (time.Duration, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.state.delayReads++
	if w.failDelay {
		w.failDelay = false
		return 0, errors.New("shared schedule unavailable")
	}
	if w.pass.ID == "" || !w.state.reported {
		return 0, nil
	}
	return max(0, time.Until(w.pass.Started.Add(interval))), nil
}

func (w *cadenceWork) StartBindingPass(_ context.Context, trigger string, interval time.Duration) (BindingPass, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.state.plans++
	if w.failPlan {
		w.failPlan = false
		return BindingPass{}, errors.New("planner unavailable")
	}
	now := time.Now()
	if w.pass.ID != "" && (!w.state.reported || now.Sub(w.pass.Started) < interval-interval/20) {
		return w.pass, nil
	}
	w.state.starts = append(w.state.starts, now)
	w.pass = BindingPass{ID: strconv.Itoa(len(w.state.starts)), Trigger: trigger, Started: now, Size: 1}
	w.state.reported = false
	return w.pass, nil
}

func (w *cadenceWork) ReadBindingPass(_ context.Context, pass BindingPass) (BackfillResult, bool, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.holdReport {
		return BackfillResult{}, false, nil
	}
	res := BackfillResult{Executed: pass == w.pass && !w.state.reported, BindingsExamined: 1, BindingsReconciled: 1}
	if w.failed && pass.ID == "1" {
		res.BindingsReconciled = 0
		res.BindingsFailed = 1
		res.FailedBindings = []domain.AccessBindingID{"synthetic"}
	}
	if res.Executed {
		w.state.reported = true
	}
	return res, true, nil
}

func cadenceRunner(w *cadenceWork, interval time.Duration) *BackfillRunner {
	return NewBackfillRunner(nil, nil, BackfillConfig{
		Work: w, Interval: interval, Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
}

func TestSharedBindingCadenceSurvivesReplacement(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const interval = 5 * time.Minute
		w := &cadenceWork{}
		ctx, stop := context.WithCancel(t.Context())
		defer stop()
		old, remove := context.WithCancel(ctx)
		defer remove()
		r := cadenceRunner(w, interval)
		start := time.Now()
		res, err := r.RunOnce(ctx)
		require.NoError(t, err)
		require.True(t, res.Executed)
		go r.RunEvery(old, interval)

		time.Sleep(280 * time.Second)
		for range 2 {
			replica := cadenceRunner(w, interval)
			res, err := replica.RunOnce(ctx)
			require.NoError(t, err)
			require.False(t, res.Executed)
			go replica.RunEvery(ctx, interval)
		}
		time.Sleep(19 * time.Second)
		remove()
		synctest.Wait()
		require.Len(t, w.snapshot().starts, 1)

		time.Sleep(time.Second)
		synctest.Wait()
		require.Len(t, w.snapshot().starts, 2)
		require.GreaterOrEqual(t, w.snapshot().starts[1].Sub(start), interval-bindingPoll)
		require.LessOrEqual(t, w.snapshot().starts[1].Sub(start), interval)
		require.True(t, w.snapshot().reported)

		time.Sleep(299 * time.Second)
		synctest.Wait()
		require.Len(t, w.snapshot().starts, 2)
		time.Sleep(time.Second)
		synctest.Wait()
		require.Len(t, w.snapshot().starts, 3)
		require.GreaterOrEqual(t, w.snapshot().starts[2].Sub(w.snapshot().starts[1]), interval-bindingPoll)
		require.LessOrEqual(t, w.snapshot().starts[2].Sub(w.snapshot().starts[1]), interval)
	})
}

func TestSharedBindingCadenceRetriesInfrastructureFailures(t *testing.T) {
	for _, test := range []struct {
		name      string
		failDelay bool
		failPlan  bool
	}{
		{name: "schedule missing or unreadable", failDelay: true},
		{name: "planning error", failPlan: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				const interval = 5 * time.Minute
				w := &cadenceWork{failDelay: test.failDelay, failPlan: test.failPlan}
				ctx, stop := context.WithCancel(t.Context())
				defer stop()
				r := cadenceRunner(w, interval)
				done := make(chan struct{})
				go func() {
					defer close(done)
					r.RunEvery(ctx, interval)
				}()

				time.Sleep(time.Second)
				synctest.Wait()
				require.Empty(t, w.snapshot().starts)
				require.Equal(t, 1, w.snapshot().delayReads)
				time.Sleep(5 * time.Second)
				synctest.Wait()
				require.Len(t, w.snapshot().starts, 1)
				require.True(t, w.snapshot().reported)
				stop()
				synctest.Wait()
				select {
				case <-done:
				default:
					t.Fatal("periodic observer still running after cancellation")
				}
				require.Len(t, w.snapshot().starts, 1)
			})
		})
	}
}

func TestSharedBindingCadenceKeepsDeadlineAfterFailedReport(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const interval = 5 * time.Minute
		w := &cadenceWork{failed: true}
		ctx, stop := context.WithCancel(t.Context())
		defer stop()
		r := cadenceRunner(w, interval)
		res, err := r.RunOnce(ctx)
		require.Error(t, err)
		require.True(t, res.Executed)
		require.Equal(t, 1, res.BindingsFailed)

		go r.RunEvery(ctx, interval)
		time.Sleep(299 * time.Second)
		synctest.Wait()
		require.Len(t, w.snapshot().starts, 1)
		require.Equal(t, 1, w.snapshot().plans)
		time.Sleep(time.Second)
		synctest.Wait()
		require.Len(t, w.snapshot().starts, 2)
		require.True(t, w.snapshot().reported)
	})
}

func TestSharedBindingCadenceObservesAnOverduePass(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const interval = 5 * time.Minute
		start := time.Now().Add(-interval - time.Second)
		w := &cadenceWork{
			pass:       BindingPass{ID: "active", Trigger: bindingConvergeStartup, Started: start, Size: 1},
			holdReport: true,
		}
		ctx, stop := context.WithCancel(t.Context())
		defer stop()
		r := cadenceRunner(w, interval)
		go r.RunEvery(ctx, interval)
		synctest.Wait()
		require.Empty(t, w.snapshot().starts)
		require.Equal(t, 1, w.snapshot().plans)

		w.mu.Lock()
		w.holdReport = false
		w.mu.Unlock()
		time.Sleep(time.Second)
		synctest.Wait()
		require.Len(t, w.snapshot().starts, 1)
		require.Equal(t, 2, w.snapshot().plans)
		require.True(t, w.snapshot().reported)
	})
}
