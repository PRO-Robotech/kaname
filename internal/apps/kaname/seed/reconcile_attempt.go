// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package seed

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/reconcile_outbox"
)

// ReconcileAttempt owns one delivery or one expired term, never a batch.
// Queuing the binding and applying its object can commit separately. Only
// a confirmed object receipt permits skipping that part after a crash.
type ReconcileAttempt struct {
	Event         reconcile_outbox.Event
	Expiry        domain.AccessBindingID
	Token         string
	ObjectApplied bool
}

type ReconcileAttempts interface {
	ClaimReconcileAttempt(context.Context, time.Duration) (ReconcileAttempt, error)
	ClaimExpiryAttempt(context.Context, time.Duration) (ReconcileAttempt, error)
	RenewReconcileAttempt(context.Context, ReconcileAttempt, time.Duration) (bool, error)
	FinishReconcileAttempt(context.Context, ReconcileAttempt, error, bool) (int, error)
}

type reconcileAttemptKey struct{}

func WithReconcileAttempt(ctx context.Context, a ReconcileAttempt) context.Context {
	return context.WithValue(ctx, reconcileAttemptKey{}, a)
}

func ReconcileAttemptFromContext(ctx context.Context) (ReconcileAttempt, bool) {
	a, ok := ctx.Value(reconcileAttemptKey{}).(ReconcileAttempt)
	return a, ok
}

var ErrReconcileAttemptLost = errors.New("reconcile attempt is no longer owned")

// Do not reserve a large batch before starting the first item. When one
// worker stalls the rest of the queue remains immediately claimable.
func (w *ReconcileWorker) drainAttempts(ctx context.Context, expiry bool) {
	claim := w.work.ClaimReconcileAttempt
	if expiry {
		claim = w.work.ClaimExpiryAttempt
	}
	for i := 0; ctx.Err() == nil && (expiry || i < w.batchSize); i++ {
		a, err := claim(ctx, bindingLease)
		if err != nil {
			if ctx.Err() == nil {
				w.logger.WarnContext(ctx, "reconcile lease failed", slog.Bool("expiry", expiry), slog.Any("err", err))
			}
			return
		}
		if a.Token == "" {
			return
		}
		w.applyAttempt(ctx, a)
	}
}

func (w *ReconcileWorker) applyAttempt(ctx context.Context, a ReconcileAttempt) {
	var pending bool
	err := withRenewal(WithReconcileAttempt(ctx, a), w.bindingTimeout,
		func(call context.Context) (bool, error) { return w.work.RenewReconcileAttempt(call, a, bindingLease) },
		func(call context.Context) error {
			if a.Expiry != "" {
				return w.engine.ExpireBinding(call, a.Expiry)
			}
			result, deferEvent := w.reconcileEvent(call, a.Event)
			pending = deferEvent && result != nil
			return result
		})
	if ctx.Err() != nil || errors.Is(err, ErrReconcileAttemptLost) || errors.Is(err, context.Canceled) {
		return
	}
	ack, cancel := context.WithTimeout(ctx, bindingLease/3)
	defer cancel()
	count, finishErr := w.work.FinishReconcileAttempt(ack, a, err, pending)
	if finishErr != nil {
		w.logger.WarnContext(ctx, "reconcile receipt not confirmed", slog.Int64("event_id", a.Event.ID), slog.Any("err", finishErr))
		return
	}
	if count > 0 {
		if a.Expiry != "" {
			w.logger.WarnContext(ctx, "reconcile expiry failed", slog.Int("attempts", count), slog.Any("err", err))
		} else {
			w.logEventFailure(ctx, a.Event, err, count)
		}
	}
}

// Stop and join the renewal goroutine before ACK. A cancelled attempt has
// no right to publish errors on behalf of its replacement.
func withRenewal(ctx context.Context, timeout time.Duration, renew func(context.Context) (bool, error), work func(context.Context) error) error {
	attempt, cancel := context.WithTimeout(ctx, timeout)
	stopped := make(chan struct{})
	defer func() { cancel(); <-stopped }()
	go func() {
		defer close(stopped)
		tick := time.NewTicker(bindingLease / 3)
		defer tick.Stop()
		for {
			select {
			case <-attempt.Done():
				return
			case <-tick.C:
				call, stop := context.WithTimeout(attempt, bindingLease/3)
				owned, err := renew(call)
				stop()
				if err != nil || !owned {
					cancel()
					return
				}
			}
		}
	}()
	err := work(attempt)
	if attempt.Err() == context.Canceled {
		return context.Canceled
	}
	return err
}
