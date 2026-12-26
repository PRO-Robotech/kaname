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
	ReconcileAttempts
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
	// Owned exclusively by the apply callback until it returns. Renewal
	// needs only the immutable receipt fields, and never reads this slice.
	Observation *BindingObservation
}

// Timing samples contain no tenant, subject or request data. An omitted
// interval means that the attempt never entered the corresponding phase.
type BindingObservation struct {
	Attempts []BindingAttemptTiming `json:"attempts"`
}

type BindingAttemptTiming struct {
	Path         string        `json:"path"`
	Conflict     string        `json:"conflict,omitempty"`
	Failure      string        `json:"failure,omitempty"` // Fixed category for errors outside the conflict allowlist.
	Elapsed      time.Duration `json:"elapsed_ns"`
	LockWait     time.Duration `json:"lock_wait_ns,omitempty"`
	LockHold     time.Duration `json:"lock_hold_ns,omitempty"`
	Apply        time.Duration `json:"apply_ns,omitempty"`
	SkippedApply bool          `json:"skipped_apply,omitempty"` // The locked binding was inactive or expired.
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

func bindingCleanupFailed(err error) bool {
	var cleanup interface{ PreparedCleanupFailed() bool }
	return errors.As(err, &cleanup) && cleanup.PreparedCleanupFailed()
}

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
	claim.Observation = &BindingObservation{Attempts: make([]BindingAttemptTiming, 0, 1)}
	if claim.Applied != "" {
		w.acknowledgeClaim(ctx, claim, claim.Applied, nil, 0)
		return
	}
	started := time.Now()
	err := withRenewal(WithBindingClaim(ctx, claim), w.bindingTimeout, func(call context.Context) (bool, error) {
		return w.work.RenewBinding(call, claim, bindingLease)
	}, func(attempt context.Context) error {
		if claim.Pass != "" {
			return w.distributed.ConvergeBinding(attempt, claim.ID)
		}
		return w.distributed.SweepBinding(attempt, claim.ID)
	})
	if bindingCleanupFailed(err) {
		// Leave the lease for takeover. Its claimant reads the durable apply
		// receipt first, before any new attempt or outcome is recorded.
		w.logger.WarnContext(ctx, "binding claim cleanup unconfirmed",
			slog.String("binding_id", string(claim.ID)), slog.Int64("generation", claim.Generation))
		return
	}
	if ctx.Err() != nil || errors.Is(err, ErrBindingClaimLost) || errors.Is(err, context.Canceled) {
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
			if res.BindingsFailed > 0 {
				err = fmt.Errorf("backfill: %d of %d bindings not converged, first %s", res.BindingsFailed, res.BindingsExamined, res.FailedBindings[0])
			}
			if !res.Executed {
				return res, err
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
