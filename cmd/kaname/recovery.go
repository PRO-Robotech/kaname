// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"errors"
	"log/slog"
	"slices"
	"time"

	"github.com/PRO-Robotech/kaname/internal/observability/metrics"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
)

type operationRecoveryPort interface {
	RecoverOperation(context.Context) (kanamepg.OperationRecoveryResult, error)
}

type operationRecoveryRecorder interface {
	IncReconcileRuns()
	IncReconcileErrors()
	IncReconcileProtocolUnavailable()
	IncOrphansRecovered(string)
	IncExecutionReviewAdded(string)
}

type operationRecoverySchedule struct {
	interval time.Duration
	budget   time.Duration
	limit    int
}

const (
	operationRecoveryInterval = 5 * time.Second
	operationRecoveryBudget   = 3 * time.Second
	operationRecoveryLimit    = 128
)

var operationReviewReasons = metrics.LROExecutionReviewReasons()

var errInvalidOperationRecoveryResult = errors.New("invalid operation recovery result")

// startLROReconciler polls primary immediately and after every interval. Each
// replica can settle independent work. The returned stop waits for the loop
// before serve closes its connection pool.
func startLROReconciler(ctx context.Context, repo operationRecoveryPort, rec operationRecoveryRecorder, logger *slog.Logger) func() {
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		runOperationRecovery(ctx, repo, rec, logger, operationRecoverySchedule{
			interval: operationRecoveryInterval,
			budget:   operationRecoveryBudget,
			limit:    operationRecoveryLimit,
		})
	}()
	return func() {
		cancel()
		<-done
	}
}

type operationRecoveryPass struct {
	attempts, applied, interrupted, partial int
	deferred, rowFailures                   int
	reviewed                                [len(operationReviewReasons)]int
	rowLimit                                bool
	protocolUnavailable                     bool
}

func (p operationRecoveryPass) log(ctx context.Context, logger *slog.Logger, level slog.Level, stop string) {
	attrs := []slog.Attr{
		slog.String("stop", stop), slog.Int("attempts", p.attempts),
		slog.Int("completed", p.applied+p.interrupted+p.partial),
		slog.Int("applied", p.applied), slog.Int("interrupted", p.interrupted), slog.Int("partial", p.partial),
		slog.Int("deferred", p.deferred), slog.Int("row_failures", p.rowFailures),
	}
	for i, reason := range operationReviewReasons {
		attrs = append(attrs, slog.Int("review_"+reason, p.reviewed[i]))
	}
	logger.LogAttrs(ctx, level, "LRO recovery pass", attrs...)
}

func runOperationRecovery(ctx context.Context, repo operationRecoveryPort, rec operationRecoveryRecorder, logger *slog.Logger, schedule operationRecoverySchedule) {
	for ctx.Err() == nil {
		passCtx, cancel := context.WithTimeout(ctx, schedule.budget)
		pass, err := sweepOperationRecovery(passCtx, repo, rec, schedule.limit)
		timedOut := errors.Is(passCtx.Err(), context.DeadlineExceeded)
		cancel()

		stop, level := "no_work", slog.LevelInfo
		switch {
		case ctx.Err() != nil:
			stop = "canceled"
		case err != nil:
			rec.IncReconcileErrors()
			stop, level = "storage_error", slog.LevelWarn
			if errors.Is(err, errInvalidOperationRecoveryResult) {
				stop = "invalid_result"
			} else if timedOut {
				stop = "storage_timeout"
			}
		case timedOut:
			stop = "time_limit"
		case pass.protocolUnavailable:
			stop = "protocol_unavailable"
		case pass.rowLimit:
			stop = "row_limit"
		}
		if pass.rowFailures > 0 {
			level = slog.LevelWarn
		}
		if pass.attempts > 1 || stop != "no_work" || pass.rowFailures > 0 {
			pass.log(ctx, logger, level, stop)
		}
		if ctx.Err() != nil {
			return
		}
		// Schedule the next poll from the end of this pass. A long or failed
		// attempt cannot cause catch-up polls against an unhealthy database.
		timer := time.NewTimer(schedule.interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

func sweepOperationRecovery(ctx context.Context, repo operationRecoveryPort, rec operationRecoveryRecorder, limit int) (operationRecoveryPass, error) {
	var pass operationRecoveryPass
	rec.IncReconcileRuns()
	for range limit {
		if ctx.Err() != nil {
			return pass, nil
		}
		pass.attempts++
		result, err := repo.RecoverOperation(ctx)
		if errors.Is(err, kanamepg.ErrOperationRecoveryRow) {
			rec.IncReconcileErrors()
			pass.rowFailures++
			continue
		}
		if err != nil {
			return pass, err
		}
		// Only a confirmed transaction contributes a terminal or review count.
		// Keep the established done/error metric labels for terminal outcomes.
		switch result.Outcome {
		case kanamepg.OperationRecoveryNone:
			return pass, nil
		case kanamepg.OperationRecoveryProtocolUnavailable:
			// All candidates need the same protocol row. Do not spend the pass
			// budget repeatedly acquiring a key we cannot process yet.
			rec.IncReconcileProtocolUnavailable()
			pass.protocolUnavailable = true
			return pass, nil
		case kanamepg.OperationRecoveryDeferred:
			pass.deferred++
		case kanamepg.OperationRecoveryApplied:
			pass.applied++
			rec.IncOrphansRecovered("done")
		case kanamepg.OperationRecoveryInterrupted:
			pass.interrupted++
			rec.IncOrphansRecovered("error")
		case kanamepg.OperationRecoveryPartial:
			pass.partial++
			rec.IncOrphansRecovered("error")
		case kanamepg.OperationRecoveryReview:
			reason := slices.Index(operationReviewReasons[:], result.ReviewReason)
			if reason < 0 {
				return pass, errInvalidOperationRecoveryResult
			}
			pass.reviewed[reason]++
			rec.IncExecutionReviewAdded(operationReviewReasons[reason])
		default:
			return pass, errInvalidOperationRecoveryResult
		}
	}
	pass.rowLimit = true
	return pass, nil
}
