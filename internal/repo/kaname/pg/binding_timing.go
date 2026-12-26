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
}

func newBindingTimer(ctx context.Context, path string) *bindingTimer {
	claim, _ := seed.BindingClaimFromContext(ctx)
	if claim.Observation == nil {
		return nil
	}
	return &bindingTimer{
		observation: claim.Observation, started: time.Now(),
		sample: seed.BindingAttemptTiming{Path: path},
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
}

func (b *bindingTimer) fenceAcquired(err error) {
	if b == nil {
		return
	}
	now := time.Now()
	b.sample.LockWait = now.Sub(b.requested)
	if err == nil {
		b.held = now
	}
}

func (b *bindingTimer) applying() {
	if b != nil {
		b.apply = time.Now()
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
	b.sample.LockHold = now.Sub(b.held)
	if !b.apply.IsZero() {
		b.sample.Apply = now.Sub(b.apply)
	}
	b.held = time.Time{}
}

func (b *bindingTimer) finish(err error) {
	if b == nil {
		return
	}
	b.released()
	b.sample.Elapsed = time.Since(b.started)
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
