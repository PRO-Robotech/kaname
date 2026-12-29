// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package seed

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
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
	// The empty account program and its queue receipt committed together.
	// Older writers omit this field even for an empty program.
	EmptyAccount bool `json:"empty_account,omitempty"`
	// Per-object grants retain the actual capture entry and census size
	// only after the writer has committed this generation. A complete
	// scan with no selectors or retained members has an explicit zero.
	ProjectCensus      string `json:"project_census,omitempty"`
	ProjectCoordinates *int   `json:"project_coordinates,omitempty"`
	// Only set after a successful direct project rebase, never from a
	// capability check. The receipt still determines the outcome of the work.
	ProjectVerifier string              `json:"project_verifier,omitempty"`
	Path            string              `json:"path"`
	Conflict        string              `json:"conflict,omitempty"`
	ConflictStage   string              `json:"conflict_stage,omitempty"` // Fixed stage of the final failed P8 snapshot attempt.
	Failure         string              `json:"failure,omitempty"`        // Fixed category for errors outside the conflict allowlist.
	Elapsed         time.Duration       `json:"elapsed_ns"`
	LockWait        time.Duration       `json:"lock_wait_ns,omitempty"`
	LockHold        time.Duration       `json:"lock_hold_ns,omitempty"`
	Apply           *time.Duration      `json:"apply_ns,omitempty"`
	SkippedApply    bool                `json:"skipped_apply,omitempty"` // The locked binding was inactive or expired.
	Staged          *BindingStageTiming `json:"staged,omitempty"`
	StagedReached   uint32              `json:"staged_reached,omitempty"` // Bit per reached staged phase, including measured zero.
	ApplyPhases     *BindingApplyTiming `json:"apply_phases,omitempty"`
	ApplyReached    uint8               `json:"apply_reached,omitempty"` // Bit per reached apply phase, including measured zero.
}

// BindingApplyTiming partitions Apply on the staged path. A nil duration
// means the phase was never entered. Reading and executing can span many pages.
type BindingApplyTiming struct {
	Rejections      *time.Duration `json:"rejections_ns,omitempty"`
	ReadCommands    *time.Duration `json:"read_commands_ns,omitempty"`
	ExecuteCommands *time.Duration `json:"execute_commands_ns,omitempty"`
	Receipt         *time.Duration `json:"receipt_ns,omitempty"`
	Commit          *time.Duration `json:"commit_ns,omitempty"`
	Rollback        *time.Duration `json:"rollback_ns,omitempty"`
}

// BindingStageTiming partitions the staged path around the existing lock wait
// and apply durations. EpochGuard, WriterPrepare and PreApplyRollback are
// inside LockHold. A nil duration distinguishes an unentered phase from zero.
type BindingStageTiming struct {
	BeforePrimaryAcquire  *time.Duration `json:"before_primary_acquire_ns,omitempty"`
	PrimaryAcquire        *time.Duration `json:"primary_acquire_ns,omitempty"`
	BeforeRR              *time.Duration `json:"before_rr_ns,omitempty"`
	RRBegin               *time.Duration `json:"rr_begin_ns,omitempty"`
	RRSpoolSetup          *time.Duration `json:"rr_spool_setup_ns,omitempty"`
	RRCapture             *time.Duration `json:"rr_capture_ns,omitempty"`
	RRCommandSpool        *time.Duration `json:"rr_command_spool_ns,omitempty"`
	RRVerify              *time.Duration `json:"rr_verify_ns,omitempty"`
	RRFinish              *time.Duration `json:"rr_finish_ns,omitempty"`
	BeforeWriterAdmission *time.Duration `json:"before_writer_admission_ns,omitempty"`
	EpochGuard            *time.Duration `json:"epoch_guard_ns,omitempty"`
	WriterPrepare         *time.Duration `json:"writer_prepare_ns,omitempty"`
	PreApplyRollback      *time.Duration `json:"pre_apply_rollback_ns,omitempty"`
	AfterWriter           *time.Duration `json:"after_writer_ns,omitempty"`
	SpoolHijack           *time.Duration `json:"spool_hijack_ns,omitempty"`
	SpoolClose            *time.Duration `json:"spool_close_ns,omitempty"`
	AfterSpoolClose       *time.Duration `json:"after_spool_close_ns,omitempty"`
	SpoolReset            *time.Duration `json:"spool_reset_ns,omitempty"`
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

// BindingConflictStage identifies where an exhausted snapshot retry failed.
// Its published names are fixed and contain no binding or database data.
type BindingConflictStage uint8

const (
	BindingConflictStageUnknown BindingConflictStage = iota
	BindingConflictStageSnapshotCapture
	BindingConflictStagePreAdmissionEpoch
	BindingConflictStageRebasePublicationV1
	BindingConflictStageRebasePublicationV2
	BindingConflictStageRebasePublicationV3
	BindingConflictStageRebasePublicationV4
	BindingConflictStageRebasePublicationV5
	BindingConflictStageRebaseAccountV1
	BindingConflictStageRebaseProjectV1
	BindingConflictStageEpochLock
	BindingConflictStageEpochRecheck
	BindingConflictStageEmptyAccountVerify
	BindingConflictStageEmptyAccountReceipt
)

var bindingConflictStageNames = [...]string{
	BindingConflictStageSnapshotCapture:     "snapshot_capture",
	BindingConflictStagePreAdmissionEpoch:   "pre_admission_epoch",
	BindingConflictStageRebasePublicationV1: "rebase_publication_v1",
	BindingConflictStageRebasePublicationV2: "rebase_publication_v2",
	BindingConflictStageRebasePublicationV3: "rebase_publication_v3",
	BindingConflictStageRebasePublicationV4: "rebase_publication_v4",
	BindingConflictStageRebasePublicationV5: "rebase_publication_v5",
	BindingConflictStageRebaseAccountV1:     "rebase_account_v1",
	BindingConflictStageRebaseProjectV1:     "rebase_project_v1",
	BindingConflictStageEpochLock:           "epoch_lock",
	BindingConflictStageEpochRecheck:        "epoch_recheck",
	BindingConflictStageEmptyAccountVerify:  "empty_account_verify",
	BindingConflictStageEmptyAccountReceipt: "empty_account_receipt",
}

func BindingConflictStageName(err error) string {
	var failure interface{ BindingConflictStage() BindingConflictStage }
	if errors.As(err, &failure) {
		if stage := failure.BindingConflictStage(); int(stage) < len(bindingConflictStageNames) {
			return bindingConflictStageNames[stage]
		}
	}
	return ""
}

func bindingCleanupFailed(err error) bool {
	var cleanup interface{ PreparedCleanupFailed() bool }
	return errors.As(err, &cleanup) && cleanup.PreparedCleanupFailed()
}

type BindingPass struct {
	ID      string
	Started time.Time
	Trigger string
	Size    int
	// Origin is the opaque value read under the schedule lock. A successor
	// can replace the schedule row before this pass is observed.
	Origin string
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
		attempts := claim.Observation.Attempts
		if n := len(attempts); claim.Pass != "" && n > 0 {
			last := &attempts[n-1]
			if last.Conflict == "snapshot" && last.Failure == "" {
				last.ConflictStage = BindingConflictStageName(err)
			}
		}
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
		kind := "sweep"
		if claim.Pass != "" {
			kind = "p8"
		}
		attrs := []slog.Attr{
			slog.String("binding_id", string(claim.ID)), slog.Any("err", err),
			slog.String("work_kind", kind),
		}
		if stage := BindingConflictStageName(err); stage != "" {
			attrs = append(attrs, slog.String("conflict_stage", stage))
		}
		w.logger.LogAttrs(ctx, slog.LevelWarn, "reconcile sweep: reconcile binding failed", attrs...)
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
	res, confirmed, err := r.observeBindingPass(ctx, trigger)
	if !confirmed || trigger != bindingConvergeStartup || !res.PreviousOrigin {
		return res, err
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return res, errors.Join(err, ctxErr)
	}
	// A confirmed previous report frees the scheduler even if some bindings
	// failed. Keep that failure visible and ask for this startup exactly once.
	previousErr := err
	res, confirmed, err = r.observeBindingPass(ctx, trigger)
	if confirmed && res.PreviousOrigin {
		err = errors.Join(err, errors.New("binding startup origin changed again during handoff"))
	}
	if err == nil {
		err = previousErr
	} else if previousErr != nil {
		err = errors.Join(previousErr, err)
	}
	return res, err
}

// The boolean distinguishes a confirmed terminal report from a failure to
// schedule, observe or publish the pass. A terminal report can carry an error.
func (r *BackfillRunner) observeBindingPass(ctx context.Context, trigger string) (BackfillResult, bool, error) {
	if err := ctx.Err(); err != nil {
		return BackfillResult{}, false, err
	}
	pass, err := r.work.StartBindingPass(ctx, trigger, r.interval)
	if err != nil || pass.ID == "" {
		return BackfillResult{}, false, err
	}
	tick := time.NewTicker(500 * time.Millisecond)
	defer tick.Stop()
	for {
		res, done, err := r.readBindingPass(ctx, pass)
		if err != nil {
			return BackfillResult{}, false, err
		}
		if done {
			if res.BindingsFailed != len(res.FailedBindings) {
				return BackfillResult{}, false, errors.New("binding pass report inconsistent: failed binding count differs")
			}
			if res.BindingsFailed > 0 {
				err = fmt.Errorf("backfill: %d of %d bindings not converged, first %s", res.BindingsFailed, res.BindingsExamined, res.FailedBindings[0])
			}
			if !res.Executed {
				if res.BindingsFailed > 0 {
					r.logObservedBindingFailure(ctx, res)
				}
				if trigger == bindingConvergeStartup && pass.Trigger == bindingConvergeStartup &&
					res.StartupOrigin != "" && pass.Size > 0 && res.BindingsExamined == pass.Size &&
					res.BindingsReconciled == pass.Size && res.BindingsFailed == 0 &&
					res.BindingsDeferred == 0 && res.BindingFingerprint != "" {
					// The original pod may have gone away during the rollout.
					// Identify its durable report without repeating the census,
					// publishing metrics or running the publisher's verify gate.
					r.logger.InfoContext(ctx, "подтверждён общий стартовый проход по выдачам",
						slog.String("trigger", pass.Trigger), slog.String("pass_id", pass.ID),
						slog.String("observer_trigger", trigger), slog.String("startup_origin", res.StartupOrigin),
						slog.Time("started_at", pass.Started),
						slog.Int("bindings_examined", res.BindingsExamined),
						slog.Int("bindings_reconciled", res.BindingsReconciled),
						slog.Int("bindings_failed", res.BindingsFailed),
						slog.Int("bindings_deferred", res.BindingsDeferred),
						slog.String("bindings_fingerprint", res.BindingFingerprint))
				}
				return res, true, err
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
			r.logCensus(ctx, res, err, pass.Trigger, pass.Started,
				slog.String("observer_trigger", trigger), slog.String("pass_id", pass.ID),
				slog.String("startup_origin", res.StartupOrigin))
			if trigger == bindingConvergeStartup && pass.Trigger != bindingConvergeStartup {
				// This caller may have published a periodic pass, but it
				// did not execute a startup pass for the startup verify gate.
				res.Executed = false
				res.Chunks = 0
			}
			return res, true, err
		}
		select {
		case <-ctx.Done():
			return BackfillResult{}, false, ctx.Err()
		case <-tick.C:
		}
	}
}

func (r *BackfillRunner) logObservedBindingFailure(ctx context.Context, res BackfillResult) {
	message := "в подтверждённом проходе по выдачам есть отказы"
	if res.PreviousOrigin {
		message = "в унаследованном проходе по выдачам есть отказы"
	}
	var attrs []slog.Attr
	for _, count := range []struct {
		name  string
		value int
	}{
		{"bindings_examined", res.BindingsExamined},
		{"bindings_reconciled", res.BindingsReconciled},
		{"bindings_deferred", res.BindingsDeferred},
		{"bindings_failed", res.BindingsFailed},
	} {
		if count.value >= 0 && count.value <= math.MaxInt32 {
			attrs = append(attrs, slog.Int(count.name, count.value))
		}
	}
	r.logger.LogAttrs(ctx, slog.LevelWarn, message, attrs...)
}

func (r *BackfillRunner) readBindingPass(ctx context.Context, pass BindingPass) (BackfillResult, bool, error) {
	res, done, err := r.work.ReadBindingPass(ctx, pass)
	if err == nil || ctx.Err() != nil || !bindingPassReplyLost(err) {
		return res, done, err
	}

	// The observer can lose its connection after committing publication.
	// Read the same pass once before returning to scheduling. Its CAS
	// distinguishes a replay from an execution and preserves the census.
	res, done, readErr := r.work.ReadBindingPass(ctx, pass)
	if readErr != nil {
		return BackfillResult{}, false, errors.Join(err, readErr)
	}
	if !done {
		return BackfillResult{}, false, err
	}
	return res, true, nil
}

func bindingPassReplyLost(err error) bool {
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}
	var socket *net.OpError
	return errors.As(err, &socket) && (socket.Op == "read" || socket.Op == "write") && !socket.Timeout()
}
