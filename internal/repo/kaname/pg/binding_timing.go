// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"errors"
	"time"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/target_members"
	"github.com/jackc/pgx/v5/pgconn"
)

// Monotonic durations on one consumer. Wait includes the round trip for
// authority admission. Hold starts at confirmed admission and ends at the
// COMMIT/ROLLBACK response, before returning the spool connection. A
// snapshot-only attempt and a replay of a receipt have no lock samples.
type bindingTimer struct {
	observation                     *seed.BindingObservation
	sample                          seed.BindingAttemptTiming
	started, requested, held, apply time.Time
	stageStarted                    time.Time
	stagePhase                      bindingStagePhase
	stageDurations                  [stagePhaseCount]time.Duration
	staged                          seed.BindingStageTiming
	applyPhaseStarted               time.Time
	applyPhase                      bindingApplyPhase
	applyDurations                  [applyPhaseCount]time.Duration
	applyPhases                     seed.BindingApplyTiming
}

type bindingStagePhase uint8

const (
	stagePause bindingStagePhase = iota // Writer wait or apply already has its own timer.
	// The remaining phase ordinals minus one are their bits in staged_reached.
	stageBeforePrimaryAcquire
	stagePrimaryAcquire
	stageBeforeRR
	stageRRBegin
	stageRRSpoolSetup
	stageRRCapture
	stageRRCommandSpool
	stageRRVerify
	stageRRFinish
	stageBeforeWriterAdmission
	stageEpochGuard
	stageWriterPrepare
	stagePreApplyRollback
	stageAfterWriter
	stageSpoolHijack
	stageSpoolClose
	stageAfterSpoolClose
	stageSpoolReset // Append only. The earlier bits are persisted in completed claims.
	stagePhaseCount
)

type bindingApplyPhase uint8

const (
	applyPause bindingApplyPhase = iota
	// The remaining phase ordinals minus one are their bits in apply_reached.
	applyRejections
	applyReadCommands
	applyExecuteCommands
	applyReceipt
	applyCommit
	applyRollback
	applyPhaseCount
)

func newBindingTimer(ctx context.Context, path string) *bindingTimer {
	claim, _ := seed.BindingClaimFromContext(ctx)
	if claim.Observation == nil {
		return nil
	}
	b := &bindingTimer{
		observation: claim.Observation, started: time.Now(),
		sample: seed.BindingAttemptTiming{Path: path},
	}
	if path == "snapshot" {
		b.sample.Staged = &b.staged
		b.advanceStage(b.started, stageBeforePrimaryAcquire)
	}
	return b
}

func (b *bindingTimer) markStage(next bindingStagePhase) {
	if b != nil {
		b.advanceStage(time.Now(), next)
	}
}

// Every adjacent phase shares one monotonic boundary. The phase durations
// live in the timer so recording them needs no per-phase allocation.
func (b *bindingTimer) advanceStage(now time.Time, next bindingStagePhase) {
	if b.sample.Staged == nil {
		return
	}
	if b.stagePhase != stagePause {
		b.stageDurations[b.stagePhase] += now.Sub(b.stageStarted)
	}
	b.stagePhase, b.stageStarted = next, now
	if next == stagePause {
		return
	}
	b.sample.StagedReached |= 1 << (next - 1)
	duration := &b.stageDurations[next]
	switch next {
	case stageBeforePrimaryAcquire:
		b.staged.BeforePrimaryAcquire = duration
	case stagePrimaryAcquire:
		b.staged.PrimaryAcquire = duration
	case stageBeforeRR:
		b.staged.BeforeRR = duration
	case stageRRBegin:
		b.staged.RRBegin = duration
	case stageRRSpoolSetup:
		b.staged.RRSpoolSetup = duration
	case stageRRCapture:
		b.staged.RRCapture = duration
	case stageRRCommandSpool:
		b.staged.RRCommandSpool = duration
	case stageRRVerify:
		b.staged.RRVerify = duration
	case stageRRFinish:
		b.staged.RRFinish = duration
	case stageBeforeWriterAdmission:
		b.staged.BeforeWriterAdmission = duration
	case stageEpochGuard:
		b.staged.EpochGuard = duration
	case stageWriterPrepare:
		b.staged.WriterPrepare = duration
	case stagePreApplyRollback:
		b.staged.PreApplyRollback = duration
	case stageAfterWriter:
		b.staged.AfterWriter = duration
	case stageSpoolHijack:
		b.staged.SpoolHijack = duration
	case stageSpoolClose:
		b.staged.SpoolClose = duration
	case stageAfterSpoolClose:
		b.staged.AfterSpoolClose = duration
	case stageSpoolReset:
		b.staged.SpoolReset = duration
	}
}

func (b *bindingTimer) waitForFence(global bool) {
	if b == nil {
		return
	}
	if b.sample.Path != "legacy" {
		b.sample.Path = "accounts"
		if global {
			b.sample.Path = "global"
		}
	}
	b.requested = time.Now()
	b.advanceStage(b.requested, stagePause)
}

func (b *bindingTimer) fenceAcquired(err error) {
	if b == nil {
		return
	}
	now := time.Now()
	b.sample.LockWait = now.Sub(b.requested)
	if err == nil {
		b.held = now
		b.advanceStage(now, stageEpochGuard)
	} else {
		b.advanceStage(now, stageAfterWriter)
	}
}

func (b *bindingTimer) applying() {
	if b != nil {
		b.apply = time.Now()
		b.advanceStage(b.apply, stagePause)
		if b.sample.Staged != nil {
			b.advanceApply(b.apply, applyRejections)
		}
	}
}

func (b *bindingTimer) markApply(next bindingApplyPhase) {
	if b != nil && b.applyPhase != next {
		b.advanceApply(time.Now(), next)
	}
}

// Contiguous boundaries put the full apply interval into its reached phases.
// Command reads and executions alternate and accumulate across all pages.
func (b *bindingTimer) advanceApply(now time.Time, next bindingApplyPhase) {
	if b.applyPhase != applyPause {
		b.applyDurations[b.applyPhase] += now.Sub(b.applyPhaseStarted)
	}
	b.applyPhase, b.applyPhaseStarted = next, now
	if next != applyPause {
		b.reachApply(next)
	}
}

func (b *bindingTimer) reachApply(phase bindingApplyPhase) {
	b.sample.ApplyReached |= 1 << (phase - 1)
	duration := &b.applyDurations[phase]
	switch phase {
	case applyRejections:
		b.applyPhases.Rejections = duration
	case applyReadCommands:
		b.applyPhases.ReadCommands = duration
	case applyExecuteCommands:
		b.applyPhases.ExecuteCommands = duration
	case applyReceipt:
		b.applyPhases.Receipt = duration
	case applyCommit:
		b.applyPhases.Commit = duration
	case applyRollback:
		b.applyPhases.Rollback = duration
	}
}

func (b *bindingTimer) executingCommands(hasCommands bool) {
	if b == nil {
		return
	}
	if hasCommands {
		b.markApply(applyExecuteCommands)
	} else {
		// A successfully read page with nothing to execute records a measured
		// zero without assigning any of the surrounding read time to execution.
		b.reachApply(applyExecuteCommands)
	}
}

func (b *bindingTimer) skipApply() {
	if b != nil {
		b.sample.SkippedApply = true
	}
}

func (b *bindingTimer) released() {
	if b == nil || b.held.IsZero() {
		return
	}
	now := time.Now()
	b.releaseAt(now)
}

func (b *bindingTimer) releaseAt(now time.Time) {
	b.sample.LockHold = now.Sub(b.held)
	if !b.apply.IsZero() {
		duration := now.Sub(b.apply)
		if b.sample.Staged != nil {
			b.advanceApply(now, applyPause)
			b.sample.Apply = &duration
			b.sample.ApplyPhases = &b.applyPhases
		} else if duration > 0 {
			b.sample.Apply = &duration
		}
	}
	b.held = time.Time{}
	b.advanceStage(now, stageAfterWriter)
}

func (b *bindingTimer) rollingBack() {
	if b == nil || b.held.IsZero() {
		return
	}
	if b.apply.IsZero() {
		b.markStage(stagePreApplyRollback)
	} else {
		b.markApply(applyRollback)
	}
}

func (b *bindingTimer) finish(err error) {
	if b == nil {
		return
	}
	now := time.Now()
	if !b.held.IsZero() {
		b.releaseAt(now)
	}
	b.advanceStage(now, stagePause)
	b.sample.Elapsed = now.Sub(b.started)
	if err != nil {
		b.sample.SkippedApply = false
		b.sample.EmptyAccount = false
		b.sample.ProjectCensus = ""
		b.sample.ProjectCoordinates = nil
	}
	switch state := bindingAttemptState(err); state {
	case "snapshot", "scope", "clock", "40001", "40P01":
		b.sample.Conflict = state
	default:
		b.sample.Failure = state
	}
	b.observation.Attempts = append(b.observation.Attempts, b.sample)
}

func bindingStageBudgetFailure(err error) error {
	if !bindingStageBudgetExhausted(err) || preparedCleanupFailed(err) {
		return err
	}
	var state *pgconn.PgError
	if errors.As(err, &state) && state != nil && state.Code == "54000" {
		return err
	}
	return errors.Join(&pgconn.PgError{Code: "54000", Message: "binding stage source budget exceeded"}, err)
}

func bindingStageBudgetExhausted(err error) bool {
	return errors.Is(err, kaname.ErrSourceReadLimit) || errors.Is(err, relverdict.ErrAdministrativeSourceLimit)
}

func bindingAttemptState(err error) string {
	switch {
	case err == nil:
		return ""
	case preparedCleanupFailed(err):
		return "cleanup"
	case bindingStageBudgetExhausted(err):
		return "54000"
	case errors.Is(err, kaname.ErrBindingStageEpochChanged):
		return "snapshot"
	case errors.Is(err, kaname.ErrAuthorityClassificationChanged):
		return "scope"
	case errors.Is(err, target_members.ErrMemberClockConflict):
		return "clock"
	}
	var state *pgconn.PgError
	if errors.As(err, &state) && state != nil {
		switch state.Code {
		case "40001", "40P01", "54000", "55P03", "57014", "42501", "22023", "23505":
			return state.Code
		}
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "deadline"
	}
	return "other"
}
