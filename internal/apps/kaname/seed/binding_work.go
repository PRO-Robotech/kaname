// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package seed

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname"
)

// BindingWork is shared by all replicas. A claim is a receipt for exactly the
// requested generation. The worker never holds a queue transaction across a
// call into the authority writer.
type BindingWork interface {
	ScheduleSelectors(context.Context, time.Duration) error
	RequestBinding(context.Context, domain.AccessBindingID, int64) error
	ClaimBinding(context.Context, time.Duration) (BindingClaim, error)
	RenewBinding(context.Context, BindingClaim, time.Duration) (bool, error)
	AcknowledgeBinding(context.Context, BindingClaim, string) (string, error)
	StartBindingPass(context.Context, string, time.Duration) (BindingPass, error)
	ReadBindingPass(context.Context, BindingPass) (BackfillResult, bool, error)
}

type BindingClaim struct {
	ID         domain.AccessBindingID
	Generation int64
	Token      string
	Pass       string
	// Applied is filled only when the previous owner committed this exact
	// generation but lost its connection or stopped before acknowledging it.
	Applied string
}

type bindingClaimKey struct{}

// WithBindingClaim carries the receipt to both the staged and the legacy
// transaction. Foreground commands have no queue claim.
func WithBindingClaim(ctx context.Context, c BindingClaim) context.Context {
	return context.WithValue(ctx, bindingClaimKey{}, c)
}

func BindingClaimFromContext(ctx context.Context) (BindingClaim, bool) {
	c, ok := ctx.Value(bindingClaimKey{}).(BindingClaim)
	return c, ok
}

var ErrBindingClaimLost = errors.New("binding work is no longer owned by this attempt")

type BindingPass struct {
	ID      string
	Started time.Time
	Trigger string
	Size    int
}

const (
	bindingLease = 15 * time.Second
	bindingPoll  = 250 * time.Millisecond
)

// Run the distributed consumer separately from outbox and expiry. A slow
// capture on a single binding must not hold up unrelated notifications.
func (w *ReconcileWorker) consumeBindings(ctx context.Context) {
	tick := time.NewTicker(bindingPoll)
	defer tick.Stop()
	for ctx.Err() == nil {
		claim, err := w.work.ClaimBinding(ctx, bindingLease)
		if err == nil && claim.ID != "" {
			w.applyClaim(ctx, claim)
			continue
		}
		if err != nil && ctx.Err() == nil {
			w.logger.WarnContext(ctx, "binding queue claim failed", slog.Any("err", err))
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

func (w *ReconcileWorker) applyClaim(ctx context.Context, claim BindingClaim) {
	if claim.Applied != "" {
		w.acknowledgeClaim(ctx, claim, claim.Applied, nil, 0)
		return
	}
	attempt, cancel := context.WithTimeout(WithBindingClaim(ctx, claim), w.bindingTimeout)
	defer cancel()
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		tick := time.NewTicker(bindingLease / 3)
		defer tick.Stop()
		for {
			select {
			case <-attempt.Done():
				return
			case <-tick.C:
				renew, stop := context.WithTimeout(attempt, bindingLease/3)
				owned, err := w.work.RenewBinding(renew, claim, bindingLease)
				stop()
				if err != nil || !owned {
					cancel()
					return
				}
			}
		}
	}()
	started := time.Now()
	var err error
	if claim.Pass != "" {
		err = w.distributed.ConvergeBinding(attempt, claim.ID)
	} else {
		err = w.distributed.SweepBinding(attempt, claim.ID)
	}
	cancel()
	<-stopped
	if ctx.Err() != nil || errors.Is(err, ErrBindingClaimLost) {
		// A terminating pod must not mark a cancelled call as processed.
		// A different worker can claim it after lease expiry.
		return
	}
	outcome := BindingConvergeOutcomeConverged
	if errors.Is(err, kaname.ErrAccountReconcileSuspended) {
		outcome = BindingConvergeOutcomeDeferred
	} else if err != nil {
		outcome = BindingConvergeOutcomeFailed
	}
	w.acknowledgeClaim(ctx, claim, outcome, err, time.Since(started))
}

func (w *ReconcileWorker) acknowledgeClaim(ctx context.Context, claim BindingClaim, outcome string, err error, elapsed time.Duration) {
	ack, stop := context.WithTimeout(ctx, bindingLease/3)
	defer stop()
	resolved, finishErr := w.work.AcknowledgeBinding(ack, claim, outcome)
	if finishErr != nil || resolved == "" {
		w.logger.WarnContext(ctx, "binding queue claim no longer confirmed", slog.Any("err", finishErr))
		return
	}
	if resolved == BindingConvergeOutcomeFailed {
		w.logger.WarnContext(ctx, "reconcile sweep: reconcile binding failed", slog.String("binding_id", string(claim.ID)), slog.Any("err", err))
	} else {
		w.logger.DebugContext(ctx, "binding claim finished", slog.Duration("duration", elapsed), slog.String("outcome", resolved), slog.Bool("recovered", claim.Applied != "" || resolved != outcome))
	}
}

type DistributedBindingEngine interface {
	BackfillReconcileEngine
	SweepBinding(context.Context, domain.AccessBindingID) error
}

// The schedule transaction takes the inventory once. Every replica consumes
// the same pass. An observer may disappear and another can collect the census.
func (r *BackfillRunner) runDistributed(ctx context.Context, trigger string) (BackfillResult, error) {
	pass, err := r.work.StartBindingPass(ctx, trigger, r.interval)
	if err != nil || pass.ID == "" {
		return BackfillResult{}, err
	}
	tick := time.NewTicker(500 * time.Millisecond)
	defer tick.Stop()
	for {
		res, done, err := r.work.ReadBindingPass(ctx, pass)
		if err != nil {
			return BackfillResult{}, err
		}
		if done {
			if !res.Executed {
				return res, nil
			}
			res.Chunks = (res.BindingsExamined + r.chunkSize - 1) / r.chunkSize
			for outcome, n := range map[string]int{
				BindingConvergeOutcomeConverged: res.BindingsReconciled,
				BindingConvergeOutcomeDeferred:  res.BindingsDeferred,
				BindingConvergeOutcomeFailed:    res.BindingsFailed,
			} {
				for range n {
					r.observe(outcome)
				}
			}
			if res.BindingsFailed > 0 {
				err = fmt.Errorf("backfill: %d of %d bindings not converged, first %s", res.BindingsFailed, res.BindingsExamined, res.FailedBindings[0])
			}
			r.logCensus(ctx, res, err, pass.Trigger, pass.Started)
			return res, err
		}
		select {
		case <-ctx.Done():
			return BackfillResult{}, ctx.Err()
		case <-tick.C:
		}
	}
}
