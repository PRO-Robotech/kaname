// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package seed

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/PRO-Robotech/kaname/internal/domain"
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
	t.Run("failed-report-handoff", testBindingFailedStartupHandoff)
	t.Run("failed-report-limits", testBindingStartupHandoffLimits)
	t.Run("failed-observer-bounded-counters", testBindingPreviousFailureLogBounds)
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

type bindingStartupHandoffStep struct {
	pass         BindingPass
	report       BackfillResult
	scheduleErr  error
	reportErr    error
	cancelOnRead bool
}

type bindingStartupHandoffWork struct {
	BindingWork
	t        *testing.T
	steps    []bindingStartupHandoffStep
	cancel   context.CancelFunc
	requests []string
	reads    []BindingPass
}

func (w *bindingStartupHandoffWork) StartBindingPass(_ context.Context, trigger string, _ time.Duration) (BindingPass, error) {
	require.Less(w.t, len(w.requests), len(w.steps), "one handoff permits at most one additional schedule request")
	step := w.steps[len(w.requests)]
	w.requests = append(w.requests, trigger)
	return step.pass, step.scheduleErr
}

func (w *bindingStartupHandoffWork) ReadBindingPass(_ context.Context, pass BindingPass) (BackfillResult, bool, error) {
	step := w.steps[len(w.requests)-1]
	require.Equal(w.t, step.pass, pass)
	w.reads = append(w.reads, pass)
	if step.cancelOnRead {
		w.cancel()
	}
	return step.report, true, step.reportErr
}

func failedPreviousBindingPass() bindingStartupHandoffStep {
	return bindingStartupHandoffStep{
		pass: BindingPass{ID: "old-pass-id", Trigger: bindingConvergeStartup, Size: 1, Origin: "old-origin"},
		report: BackfillResult{
			PreviousOrigin: true, BindingsExamined: 1, BindingsFailed: 1,
			FailedBindings:     []domain.AccessBindingID{"old-failed-binding"},
			BindingFingerprint: "old-fingerprint",
		},
	}
}

func testBindingFailedStartupHandoff(t *testing.T) {
	for _, tc := range []struct {
		name, successor string
		publishedOld    bool
	}{
		{"observer", bindingConvergeStartup, false},
		{"publisher", bindingConvergeStartup, true},
		{"joins_periodic", bindingConvergePeriodic, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			old := failedPreviousBindingPass()
			old.report.Executed = tc.publishedOld
			next := bindingStartupHandoffStep{
				pass:   BindingPass{ID: "new-pass-id", Trigger: tc.successor, Size: 1},
				report: BackfillResult{Executed: true, BindingsExamined: 1, BindingsReconciled: 1},
			}
			work := &bindingStartupHandoffWork{t: t, steps: []bindingStartupHandoffStep{old, next}}
			var logs bytes.Buffer
			observer := &countingObserver{}
			runner := NewBackfillRunner(nil, nil, BackfillConfig{
				Work: work, Observer: observer, Logger: slog.New(slog.NewJSONHandler(&logs, nil)).With("component", "p8_backfill"),
			})

			result, err := runner.RunOnce(t.Context())
			require.EqualError(t, err, "backfill: 1 of 1 bindings not converged, first old-failed-binding")
			require.Equal(t, []string{bindingConvergeStartup, bindingConvergeStartup}, work.requests)
			require.Equal(t, []BindingPass{old.pass, next.pass}, work.reads)
			want := next.report
			want.Executed = tc.successor == bindingConvergeStartup
			if want.Executed {
				want.Chunks = 1
			}
			require.Equal(t, want, result)
			wantMetrics := map[string]int{BindingConvergeOutcomeConverged: 1}
			if tc.publishedOld {
				wantMetrics[BindingConvergeOutcomeFailed] = 1
			}
			require.Equal(t, wantMetrics, observer.got)

			lines := bytes.Split(bytes.TrimSpace(logs.Bytes()), []byte("\n"))
			require.Len(t, lines, 2)
			var oldEvent, newEvent map[string]any
			require.NoError(t, json.Unmarshal(lines[0], &oldEvent))
			require.NoError(t, json.Unmarshal(lines[1], &newEvent))
			if tc.publishedOld {
				require.Equal(t, "old-pass-id", oldEvent["pass_id"])
				require.Equal(t, "ERROR", oldEvent["level"])
			} else {
				delete(oldEvent, "time")
				require.Equal(t, map[string]any{
					"level": "WARN", "component": "p8_backfill",
					"msg":               "в унаследованном проходе по выдачам есть отказы",
					"bindings_examined": float64(1), "bindings_failed": float64(1),
					"bindings_reconciled": float64(0), "bindings_deferred": float64(0),
				}, oldEvent)
			}
			require.Equal(t, "перепись сводящего прохода по выдачам", newEvent["msg"])
			require.Equal(t, tc.successor, newEvent["trigger"])
			require.Equal(t, "new-pass-id", newEvent["pass_id"])
		})
	}
}

func testBindingStartupHandoffLimits(t *testing.T) {
	scheduleErr := errors.New("scheduler unavailable")
	readErr := errors.New("binding census unavailable")
	publishErr := errors.New("publish failed")
	for _, tc := range []struct {
		name                                 string
		scheduleErr, reportErr               error
		cancel, current, periodic, malformed bool
	}{
		{name: "schedule_error", scheduleErr: scheduleErr},
		{name: "read_error", reportErr: readErr},
		{name: "publish_error", reportErr: publishErr},
		{name: "malformed_failed_report", malformed: true},
		{name: "cancelled_after_report", cancel: true},
		{name: "current_failed_report", current: true},
		{name: "periodic_observer", periodic: true},
		{name: "periodic_observer_of_current_failed_report", current: true, periodic: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			step := failedPreviousBindingPass()
			step.scheduleErr, step.reportErr, step.cancelOnRead = tc.scheduleErr, tc.reportErr, tc.cancel
			step.report.PreviousOrigin = !tc.current
			if tc.malformed {
				step.report.FailedBindings = nil
			}
			work := &bindingStartupHandoffWork{t: t, cancel: cancel, steps: []bindingStartupHandoffStep{step}}
			var logs bytes.Buffer
			observer := &countingObserver{}
			runner := NewBackfillRunner(nil, nil, BackfillConfig{
				Work: work, Observer: observer, Logger: slog.New(slog.NewTextHandler(&logs, nil)),
			})
			trigger := bindingConvergeStartup
			if tc.periodic {
				trigger = bindingConvergePeriodic
			}
			result, err := runner.runOnce(ctx, trigger)
			require.Error(t, err)
			require.Equal(t, []string{trigger}, work.requests)
			require.Empty(t, observer.got)
			if tc.scheduleErr != nil {
				require.Empty(t, work.reads)
				require.ErrorIs(t, err, tc.scheduleErr)
				require.Zero(t, result)
				require.Empty(t, logs.String())
			} else {
				require.Equal(t, []BindingPass{step.pass}, work.reads)
				if tc.reportErr != nil {
					require.ErrorIs(t, err, tc.reportErr)
					require.Zero(t, result)
					require.Empty(t, logs.String())
				} else if tc.malformed {
					require.ErrorContains(t, err, "failed binding count differs")
					require.Zero(t, result)
					require.Empty(t, logs.String())
				} else {
					require.Equal(t, step.report, result)
					require.ErrorContains(t, err, "first old-failed-binding")
					message := "в унаследованном проходе по выдачам есть отказы"
					if tc.current {
						message = "в подтверждённом проходе по выдачам есть отказы"
					}
					require.Contains(t, logs.String(), message)
					require.Contains(t, logs.String(), "bindings_failed=1")
					require.NotContains(t, logs.String(), "old-failed-binding")
					require.NotContains(t, logs.String(), "old-pass-id")
					if tc.cancel {
						require.ErrorIs(t, err, context.Canceled)
					}
				}
			}
		})
	}

	for _, tc := range []struct {
		name                   string
		scheduleErr, reportErr error
		previousAgain          bool
	}{
		{name: "successor_schedule_error", scheduleErr: scheduleErr},
		{name: "successor_publish_error", reportErr: publishErr},
		{name: "origin_changed_again", previousAgain: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			old := failedPreviousBindingPass()
			next := failedPreviousBindingPass()
			next.pass.ID = "next-pass"
			next.report.FailedBindings = []domain.AccessBindingID{"next-failed-binding"}
			next.report.PreviousOrigin = tc.previousAgain
			next.scheduleErr, next.reportErr = tc.scheduleErr, tc.reportErr
			work := &bindingStartupHandoffWork{t: t, steps: []bindingStartupHandoffStep{old, next}}
			runner := NewBackfillRunner(nil, nil, BackfillConfig{
				Work: work, Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
			})
			result, err := runner.RunOnce(t.Context())
			require.ErrorContains(t, err, "first old-failed-binding")
			require.Equal(t, []string{bindingConvergeStartup, bindingConvergeStartup}, work.requests)
			if tc.scheduleErr != nil {
				require.ErrorIs(t, err, tc.scheduleErr)
				require.Equal(t, []BindingPass{old.pass}, work.reads)
				require.Zero(t, result)
			} else {
				require.Equal(t, []BindingPass{old.pass, next.pass}, work.reads)
				if tc.reportErr != nil {
					require.ErrorIs(t, err, tc.reportErr)
					require.Zero(t, result)
				} else {
					require.ErrorContains(t, err, "first next-failed-binding")
					require.ErrorContains(t, err, "origin changed again during handoff")
					require.Equal(t, next.report, result)
				}
			}
		})
	}
}

func testBindingPreviousFailureLogBounds(t *testing.T) {
	var logs bytes.Buffer
	runner := NewBackfillRunner(nil, nil, BackfillConfig{Logger: slog.New(slog.NewJSONHandler(&logs, nil))})
	aboveStorageLimit := int64(1) << 31
	runner.logObservedBindingFailure(t.Context(), BackfillResult{
		PreviousOrigin:   true,
		BindingsExamined: int(aboveStorageLimit), BindingsReconciled: -1,
		BindingsDeferred: 0, BindingsFailed: int(aboveStorageLimit - 1),
	})
	var event map[string]any
	require.NoError(t, json.Unmarshal(logs.Bytes(), &event))
	require.NotContains(t, event, "bindings_examined")
	require.NotContains(t, event, "bindings_reconciled")
	require.Equal(t, float64(0), event["bindings_deferred"])
	require.Equal(t, float64(aboveStorageLimit-1), event["bindings_failed"])
}
