// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package seed

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"
)

func TestSharedBindingCadenceUsesLastStartWhenFasterReplicaLeaves(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const fastInterval = 4 * time.Minute
		const slowInterval = 5 * time.Minute

		w := &cadenceWork{}
		ctx, stop := context.WithCancel(t.Context())
		defer stop()
		fast, removeFast := context.WithCancel(ctx)
		defer removeFast()

		slowRunner := cadenceRunner(w, slowInterval)
		start := time.Now()
		res, err := slowRunner.RunOnce(ctx)
		require.NoError(t, err)
		require.True(t, res.Executed)
		go slowRunner.RunEvery(ctx, slowInterval)
		go cadenceRunner(w, fastInterval).RunEvery(fast, fastInterval)

		time.Sleep(fastInterval)
		synctest.Wait()
		starts := w.snapshot().starts
		require.Len(t, starts, 2)
		require.GreaterOrEqual(t, starts[1].Sub(start), fastInterval-bindingPoll)
		require.LessOrEqual(t, starts[1].Sub(start), fastInterval)
		removeFast()

		time.Sleep(slowInterval - fastInterval)
		synctest.Wait()
		require.Len(t, w.snapshot().starts, 2, "the slow observer still saw the newer shared start")
		time.Sleep(time.Until(starts[1].Add(slowInterval - time.Second)))
		synctest.Wait()
		require.Len(t, w.snapshot().starts, 2)
		time.Sleep(time.Second)
		synctest.Wait()

		finalStarts := w.snapshot().starts
		require.Len(t, finalStarts, 3)
		require.GreaterOrEqual(t, finalStarts[2].Sub(starts[1]), slowInterval-bindingPoll)
		require.LessOrEqual(t, finalStarts[2].Sub(starts[1]), slowInterval)
	})
}

func TestSharedBindingCadenceDoesNotAccumulatePassesWhileObserversWait(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const interval = 5 * time.Minute

		start := time.Now()
		w := &cadenceWork{
			pass:       BindingPass{ID: "1", Started: start, Trigger: bindingConvergeStartup, Size: 1},
			holdReport: true,
			state:      cadenceState{starts: []time.Time{start}},
		}
		ctx, stop := context.WithCancel(t.Context())
		defer stop()
		initial, removeInitial := context.WithCancel(ctx)
		defer removeInitial()
		initialDone := make(chan struct{})
		go func() {
			defer close(initialDone)
			cadenceRunner(w, interval).RunEvery(initial, interval)
		}()
		for range 2 {
			go cadenceRunner(w, interval).RunEvery(ctx, interval)
		}

		time.Sleep(2*interval + time.Second)
		synctest.Wait()
		waiting := w.snapshot()
		require.Equal(t, []time.Time{start}, waiting.starts)
		require.Equal(t, 3, waiting.plans)
		require.False(t, waiting.reported)

		removeInitial()
		synctest.Wait()
		select {
		case <-initialDone:
		default:
			t.Fatal("the cancelled observer did not exit while the pass was open")
		}

		w.mu.Lock()
		w.holdReport = false
		w.mu.Unlock()
		time.Sleep(time.Second)
		synctest.Wait()

		published := w.snapshot()
		require.Len(t, published.starts, 2, "both remaining observers agree on one successor")
		require.True(t, published.reported)
		time.Sleep(time.Until(published.starts[1].Add(interval - time.Second)))
		synctest.Wait()
		require.Equal(t, published.starts, w.snapshot().starts, "missed intervals do not queue more passes")
	})
}

type bindingPassReadFailureWork struct {
	BindingWork
	pass         BindingPass
	report       BackfillResult
	firstErr     error
	recoveryErr  error
	commitReport bool
	cancel       context.CancelFunc

	starts    int
	reads     []BindingPass
	published bool
}

func (w *bindingPassReadFailureWork) StartBindingPass(context.Context, string, time.Duration) (BindingPass, error) {
	w.starts++
	return w.pass, nil
}

func (w *bindingPassReadFailureWork) ReadBindingPass(_ context.Context, pass BindingPass) (BackfillResult, bool, error) {
	w.reads = append(w.reads, pass)
	if len(w.reads) == 1 {
		w.published = w.commitReport
		if w.cancel != nil {
			w.cancel()
		}
		return BackfillResult{}, false, w.firstErr
	}
	if w.recoveryErr != nil || !w.published {
		return BackfillResult{}, false, w.recoveryErr
	}
	return w.report, true, nil
}

func TestBindingPassReadChecksPublicationAfterLostReply(t *testing.T) {
	endOfReply := fmt.Errorf("read database reply: %w", io.ErrUnexpectedEOF)
	socketReset := &net.OpError{Op: "read", Net: "tcp", Err: syscall.ECONNRESET}
	sqlError := &pgconn.PgError{Code: "23514", Message: "constraint failed"}
	verificationError := errors.New("binding pass report inconsistent")
	for _, tc := range []struct {
		name        string
		firstErr    error
		recoveryErr error
		committed   bool
		cancel      bool
		wantReads   int
		wantReport  bool
	}{
		{name: "lost commit response", firstErr: endOfReply, committed: true, wantReads: 2, wantReport: true},
		{name: "reset connection after commit", firstErr: socketReset, committed: true, wantReads: 2, wantReport: true},
		{name: "missing publication", firstErr: endOfReply, wantReads: 2},
		{name: "recovery fails once", firstErr: endOfReply, recoveryErr: socketReset, committed: true, wantReads: 2},
		{name: "SQL error", firstErr: sqlError, wantReads: 1},
		{name: "validation error", firstErr: verificationError, wantReads: 1},
		{name: "context cancelled", firstErr: endOfReply, cancel: true, committed: true, wantReads: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				pass := BindingPass{ID: "original-pass", Started: time.Now(), Trigger: bindingConvergePeriodic, Size: 2}
				report := BackfillResult{BindingsExamined: 2, BindingsReconciled: 2, BindingFingerprint: "original-census"}
				work := &bindingPassReadFailureWork{
					pass: pass, report: report, firstErr: tc.firstErr, recoveryErr: tc.recoveryErr, commitReport: tc.committed,
				}
				if tc.cancel {
					work.cancel = cancel
				}
				var logs bytes.Buffer
				observer := &countingObserver{}
				runner := NewBackfillRunner(nil, nil, BackfillConfig{
					Work: work, Observer: observer, Logger: slog.New(slog.NewTextHandler(&logs, nil)),
				})

				res, err := runner.runOnce(ctx, bindingConvergePeriodic)
				require.Equal(t, 1, work.starts)
				require.Len(t, work.reads, tc.wantReads)
				for _, read := range work.reads {
					require.Equal(t, pass, read)
				}
				require.False(t, res.Executed)
				require.Empty(t, observer.got)
				require.Empty(t, logs.String())
				if tc.wantReport {
					require.NoError(t, err)
					require.Equal(t, report, res)
					return
				}
				require.ErrorIs(t, err, tc.firstErr)
				if tc.recoveryErr != nil {
					require.ErrorIs(t, err, tc.recoveryErr)
				}
				require.Zero(t, res)
			})
		})
	}
}

// A lost reply and a peer's publication are indistinguishable to an
// observer. Both must keep exactly one publication and one set of metrics.
func TestBindingSharedStartupObservation(t *testing.T) {
	t.Run("successive handoffs are bounded", func(t *testing.T) {
		w := &bindingPassReadFailureWork{
			pass:     BindingPass{ID: "older-pass", Trigger: bindingConvergeStartup, Size: 1},
			firstErr: io.ErrUnexpectedEOF, commitReport: true,
			report: BackfillResult{PreviousOrigin: true, BindingsExamined: 1, BindingsReconciled: 1},
		}
		observer := &countingObserver{}
		var log bytes.Buffer
		runner := NewBackfillRunner(nil, nil, BackfillConfig{
			Work: w, Observer: observer, Logger: slog.New(slog.NewTextHandler(&log, nil)),
		})
		result, err := runner.RunOnce(t.Context())
		require.ErrorContains(t, err, "origin changed again")
		require.True(t, result.PreviousOrigin)
		require.Equal(t, 2, w.starts)
		require.Len(t, w.reads, 3)
		require.Empty(t, observer.got)
		require.Empty(t, log.String())
	})
	for _, tc := range []struct {
		name                       string
		request, original          string
		witness, deferred, observe bool
	}{
		{"same build and primary", "startup", "startup", true, false, true},
		{"unknown origin", "startup", "startup", false, false, false},
		{"startup encountered periodic", "startup", "periodic", true, false, false},
		{"periodic observed startup", "periodic", "startup", true, false, false},
		{"deferred member", "startup", "startup", true, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pass := BindingPass{ID: "original-pass", Started: time.Now(), Trigger: tc.original, Size: 2}
			work := &bindingPassReadFailureWork{
				pass: pass, firstErr: io.ErrUnexpectedEOF, commitReport: true,
				report: BackfillResult{BindingsExamined: 2, BindingsReconciled: 2, BindingFingerprint: "original-census"},
			}
			if tc.witness {
				work.report.StartupOrigin = "primary"
			}
			if tc.deferred {
				work.report.BindingsReconciled--
				work.report.BindingsDeferred++
			}
			var logs bytes.Buffer
			observer := &countingObserver{}
			runner := NewBackfillRunner(nil, nil, BackfillConfig{
				Work: work, Observer: observer, Logger: slog.New(slog.NewTextHandler(&logs, nil)),
			})
			result, err := runner.runOnce(t.Context(), tc.request)
			require.NoError(t, err)
			require.Equal(t, 1, work.starts)
			require.Equal(t, []BindingPass{pass, pass}, work.reads)
			require.False(t, result.Executed)
			require.Zero(t, result.Chunks)
			require.Empty(t, observer.got)
			if !tc.observe {
				require.Empty(t, logs.String())
				return
			}
			require.Equal(t, 1, bytes.Count(logs.Bytes(), []byte("\n")))
			require.Contains(t, logs.String(), "подтверждён общий стартовый проход по выдачам")
			require.Contains(t, logs.String(), "pass_id=original-pass")
			require.NotContains(t, logs.String(), "перепись сводящего прохода")
		})
	}
}
