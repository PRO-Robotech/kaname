// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"errors"
	"log/slog"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/PRO-Robotech/corelib/operations"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/stretchr/testify/require"
)

// synctest.Wait observes work already completed. The next tick can write
// again, so use atomic counters and a locked log across poll boundaries.
type operationRecoveryProbe func(context.Context) (kanamepg.OperationRecoveryResult, error)

func (f operationRecoveryProbe) RecoverOperation(ctx context.Context) (kanamepg.OperationRecoveryResult, error) {
	return f(ctx)
}

type operationRecoveryTestRecorder struct {
	*operations.MemRecorder
	reviewed            map[string]int
	protocolUnavailable int
}

func newOperationRecoveryTestRecorder() *operationRecoveryTestRecorder {
	return &operationRecoveryTestRecorder{MemRecorder: operations.NewMemRecorder(), reviewed: make(map[string]int)}
}

func (r *operationRecoveryTestRecorder) IncExecutionReviewAdded(reason string) {
	r.reviewed[reason]++
}

func (r *operationRecoveryTestRecorder) IncReconcileProtocolUnavailable() {
	r.protocolUnavailable++
}

func TestOperationRecoveryProtocolUnavailableWaitsForNextPass(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		rec := newOperationRecoveryTestRecorder()
		var log lockedBuffer
		var attempts atomic.Int32
		port := operationRecoveryProbe(func(context.Context) (kanamepg.OperationRecoveryResult, error) {
			switch n := attempts.Add(1); n {
			case 1:
				return kanamepg.OperationRecoveryResult{Outcome: kanamepg.OperationRecoveryProtocolUnavailable}, nil
			case 2:
				return kanamepg.OperationRecoveryResult{Outcome: kanamepg.OperationRecoveryApplied}, nil
			default:
				return kanamepg.OperationRecoveryResult{}, nil
			}
		})
		stop := startLROReconciler(t.Context(), port, rec, slog.New(slog.NewTextHandler(&log, nil)))
		defer stop()
		synctest.Wait()
		require.Equal(t, int32(1), attempts.Load())
		require.Equal(t, 1, rec.protocolUnavailable)
		require.Contains(t, log.String(), "stop=protocol_unavailable attempts=1 completed=0")
		require.Zero(t, rec.OrphansRecovered("done"))
		require.Zero(t, rec.OrphansRecovered("error"))
		require.Empty(t, rec.reviewed)
		time.Sleep(operationRecoveryInterval - time.Nanosecond)
		synctest.Wait()
		require.Equal(t, int32(1), attempts.Load())
		time.Sleep(time.Nanosecond)
		synctest.Wait()
		require.Equal(t, int32(3), attempts.Load())
		require.Equal(t, 1, rec.protocolUnavailable)
		require.Equal(t, 2.0, rec.ReconcileRuns())
		require.Zero(t, rec.ReconcileErrors())
		require.Equal(t, 1.0, rec.OrphansRecovered("done"))
		require.Contains(t, log.String(), "stop=no_work attempts=2 completed=1")
	})
}

func TestOperationRecoveryStartsAndPollsAfterFailedCommit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		rec := newOperationRecoveryTestRecorder()
		var log lockedBuffer
		logger := slog.New(slog.NewTextHandler(&log, nil))
		var attempts atomic.Int32
		const privateMarker = "fixture-operation-and-payload"
		port := operationRecoveryProbe(func(context.Context) (kanamepg.OperationRecoveryResult, error) {
			switch n := attempts.Add(1); n {
			case 1:
				return kanamepg.OperationRecoveryResult{Outcome: kanamepg.OperationRecoveryApplied}, nil
			case 2:
				return kanamepg.OperationRecoveryResult{Outcome: kanamepg.OperationRecoveryReview, ReviewReason: "unknown"}, nil
			case 3:
				// Even a nonzero result is unusable with an unconfirmed commit.
				return kanamepg.OperationRecoveryResult{Outcome: kanamepg.OperationRecoveryApplied}, errors.New(privateMarker)
			case 4:
				return kanamepg.OperationRecoveryResult{Outcome: kanamepg.OperationRecoveryInterrupted}, nil
			case 5:
				return kanamepg.OperationRecoveryResult{Outcome: kanamepg.OperationRecoveryPartial}, nil
			default:
				return kanamepg.OperationRecoveryResult{}, nil
			}
		})
		stop := startLROReconciler(t.Context(), port, rec, logger)
		defer stop()
		synctest.Wait()
		require.Equal(t, int32(3), attempts.Load(), "startup polls before waiting for the interval")
		require.Equal(t, 1.0, rec.ReconcileRuns())
		require.Equal(t, 1.0, rec.ReconcileErrors())
		require.Equal(t, 1.0, rec.OrphansRecovered("done"))
		require.Zero(t, rec.OrphansRecovered("error"))
		require.Equal(t, map[string]int{"unknown": 1}, rec.reviewed)
		require.Contains(t, log.String(), "stop=storage_error attempts=3 completed=1 applied=1 interrupted=0 partial=0")
		require.Contains(t, log.String(), "review_unknown=1")
		require.NotContains(t, log.String(), privateMarker)

		time.Sleep(operationRecoveryInterval - time.Nanosecond)
		synctest.Wait()
		require.Equal(t, int32(3), attempts.Load(), "failure never triggers an immediate retry")
		time.Sleep(time.Nanosecond)
		synctest.Wait()
		require.Equal(t, int32(6), attempts.Load())
		require.Equal(t, 2.0, rec.ReconcileRuns())
		require.Equal(t, 1.0, rec.ReconcileErrors())
		require.Equal(t, 1.0, rec.OrphansRecovered("done"))
		require.Equal(t, 2.0, rec.OrphansRecovered("error"))
		require.Contains(t, log.String(), "stop=no_work attempts=3 completed=2 applied=0 interrupted=1 partial=1")

		stop()
		time.Sleep(2 * operationRecoveryInterval)
		require.Equal(t, int32(6), attempts.Load())
	})
}

func TestOperationRecoveryDeferredDoesNotHideIndependentWork(t *testing.T) {
	rec := newOperationRecoveryTestRecorder()
	results := []kanamepg.OperationRecoveryOutcome{kanamepg.OperationRecoveryDeferred, kanamepg.OperationRecoveryApplied, kanamepg.OperationRecoveryNone}
	port := operationRecoveryProbe(func(context.Context) (kanamepg.OperationRecoveryResult, error) {
		outcome := results[0]
		results = results[1:]
		return kanamepg.OperationRecoveryResult{Outcome: outcome}, nil
	})
	pass, err := sweepOperationRecovery(t.Context(), port, rec, 4)
	require.NoError(t, err)
	require.Empty(t, results)
	require.Equal(t, operationRecoveryPass{attempts: 3, applied: 1, deferred: 1}, pass)
	require.Equal(t, 1.0, rec.OrphansRecovered("done"))
	require.Zero(t, rec.OrphansRecovered("error"))
}

func TestOperationRecoveryRejectedRowsDoNotHideIndependentWork(t *testing.T) {
	rec := newOperationRecoveryTestRecorder()
	failure := errors.Join(kanamepg.ErrOperationRecoveryRow, errors.New("fixture-row-details"))
	storage := errors.New("connection lost")
	attempt := 0
	port := operationRecoveryProbe(func(context.Context) (kanamepg.OperationRecoveryResult, error) {
		attempt++
		switch attempt {
		case 1, 2:
			return kanamepg.OperationRecoveryResult{}, failure
		case 3:
			return kanamepg.OperationRecoveryResult{Outcome: kanamepg.OperationRecoveryApplied}, nil
		case 4:
			return kanamepg.OperationRecoveryResult{}, storage
		default:
			t.Fatal("poll continued after a storage error")
			return kanamepg.OperationRecoveryResult{}, nil
		}
	})
	pass, err := sweepOperationRecovery(t.Context(), port, rec, 2)
	require.NoError(t, err)
	require.Equal(t, operationRecoveryPass{attempts: 2, rowFailures: 2, rowLimit: true}, pass)
	require.Equal(t, 2.0, rec.ReconcileErrors())
	require.Zero(t, rec.OrphansRecovered("done"))
	require.Zero(t, rec.OrphansRecovered("error"))
	var log lockedBuffer
	pass.log(t.Context(), slog.New(slog.NewTextHandler(&log, nil)), slog.LevelWarn, "row_limit")
	require.Contains(t, log.String(), "row_failures=2")
	require.NotContains(t, log.String(), "fixture-row-details")
	pass, err = sweepOperationRecovery(t.Context(), port, rec, 4)
	require.ErrorIs(t, err, storage)
	require.Equal(t, operationRecoveryPass{attempts: 2, applied: 1}, pass)
	require.Equal(t, 1.0, rec.OrphansRecovered("done"))
}

func TestOperationRecoveryStopsAtRowLimitAndContinuesNextPass(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		var log lockedBuffer
		logger := slog.New(slog.NewTextHandler(&log, nil))
		rec := newOperationRecoveryTestRecorder()
		var attempts atomic.Int32
		port := operationRecoveryProbe(func(context.Context) (kanamepg.OperationRecoveryResult, error) {
			switch n := attempts.Add(1); n {
			case 1, 2, 3, 4:
				return kanamepg.OperationRecoveryResult{Outcome: kanamepg.OperationRecoveryReview, ReviewReason: operationReviewReasons[n-1]}, nil
			case 5, 6, 7:
				return kanamepg.OperationRecoveryResult{Outcome: kanamepg.OperationRecoveryApplied}, nil
			default:
				return kanamepg.OperationRecoveryResult{}, nil
			}
		})
		const interval = time.Second
		go runOperationRecovery(ctx, port, rec, logger, operationRecoverySchedule{interval: interval, budget: 5 * interval, limit: 4})
		synctest.Wait()
		require.Equal(t, int32(4), attempts.Load())
		require.Zero(t, rec.OrphansRecovered("done"))
		require.Zero(t, rec.OrphansRecovered("error"))
		for _, reason := range operationReviewReasons {
			require.Equal(t, 1, rec.reviewed[reason], reason)
		}
		require.Contains(t, log.String(), "stop=row_limit attempts=4 completed=0")

		time.Sleep(interval)
		synctest.Wait()
		require.Equal(t, int32(8), attempts.Load())
		require.Equal(t, 3.0, rec.OrphansRecovered("done"))
		require.Equal(t, 2.0, rec.ReconcileRuns())
		require.Contains(t, log.String(), "stop=no_work attempts=4 completed=3")
		require.Zero(t, rec.ReconcileErrors())
	})
}

func TestOperationRecoveryDeadlineAndCancellationReachInFlightPoll(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		var log lockedBuffer
		logger := slog.New(slog.NewTextHandler(&log, nil))
		rec := newOperationRecoveryTestRecorder()
		var attempts atomic.Int32
		stopped := make(chan error, 2)
		port := operationRecoveryProbe(func(call context.Context) (kanamepg.OperationRecoveryResult, error) {
			attempts.Add(1)
			<-call.Done()
			stopped <- call.Err()
			return kanamepg.OperationRecoveryResult{}, call.Err()
		})
		const interval, budget = time.Second, 5 * time.Second
		done := make(chan struct{})
		go func() {
			defer close(done)
			runOperationRecovery(ctx, port, rec, logger, operationRecoverySchedule{interval: interval, budget: budget, limit: 4})
		}()
		synctest.Wait()
		require.Equal(t, int32(1), attempts.Load())
		time.Sleep(budget)
		synctest.Wait()
		require.Len(t, stopped, 1)
		require.ErrorIs(t, <-stopped, context.DeadlineExceeded)
		require.Equal(t, int32(1), attempts.Load(), "an elapsed interval does not schedule catch-up work")
		require.Equal(t, 1.0, rec.ReconcileErrors())
		require.Contains(t, log.String(), "stop=storage_timeout attempts=1 completed=0")
		time.Sleep(interval)
		synctest.Wait()
		require.Equal(t, int32(2), attempts.Load())
		cancel()
		<-done
		require.Len(t, stopped, 1)
		require.ErrorIs(t, <-stopped, context.Canceled)
		require.Equal(t, 2.0, rec.ReconcileRuns())
		require.Equal(t, 1.0, rec.ReconcileErrors(), "shutdown is not a database failure")
		require.Zero(t, rec.OrphansRecovered("done"))
		require.Zero(t, rec.OrphansRecovered("error"))
		require.Contains(t, log.String(), "stop=canceled attempts=1 completed=0")
	})
}

func TestOperationRecoveryRejectsUnboundedReviewReason(t *testing.T) {
	rec := newOperationRecoveryTestRecorder()
	port := operationRecoveryProbe(func(context.Context) (kanamepg.OperationRecoveryResult, error) {
		return kanamepg.OperationRecoveryResult{Outcome: kanamepg.OperationRecoveryReview, ReviewReason: "synthetic-id"}, nil
	})
	pass, err := sweepOperationRecovery(t.Context(), port, rec, 4)
	require.ErrorIs(t, err, errInvalidOperationRecoveryResult)
	require.Equal(t, operationRecoveryPass{attempts: 1}, pass)
	require.Empty(t, rec.reviewed)
}
