// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"errors"
	"time"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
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
}

type bindingStagePhase uint8

const (
	stagePause bindingStagePhase = iota // Writer wait or apply already has its own timer.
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
	stagePhaseCount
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
		b.sample.Apply = now.Sub(b.apply)
	}
	b.held = time.Time{}
	b.advanceStage(now, stageAfterWriter)
}

func (b *bindingTimer) rollingBack() {
	if b != nil && !b.held.IsZero() && b.apply.IsZero() {
		b.markStage(stagePreApplyRollback)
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
	}
	switch state := bindingAttemptState(err); state {
	case "snapshot", "scope", "clock", "40001", "40P01":
		b.sample.Conflict = state
	default:
		b.sample.Failure = state
	}
	b.observation.Attempts = append(b.observation.Attempts, b.sample)
}

func bindingAttemptState(err error) string {
	switch {
	case err == nil:
		return ""
	case preparedCleanupFailed(err):
		return "cleanup"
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
