// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/target_members"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"
)

func TestBindingTimerPartitionsStagedAttempt(t *testing.T) {
	for _, tc := range []struct {
		name, path            string
		admit, prepare, apply bool
		err                   error
	}{
		{name: "completed", path: "accounts", admit: true, prepare: true, apply: true},
		{name: "verified snapshot", path: "snapshot"},
		{name: "writer admission failed", path: "accounts", err: kaname.ErrAuthorityClassificationChanged},
		{name: "epoch conflict", path: "accounts", admit: true, err: kaname.ErrBindingStageEpochChanged},
		{name: "inactive after admission", path: "accounts", admit: true, prepare: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			observation := &seed.BindingObservation{}
			ctx := seed.WithBindingClaim(t.Context(), seed.BindingClaim{Observation: observation})
			timer := newBindingTimer(ctx, "snapshot")
			for _, phase := range []bindingStagePhase{stagePrimaryAcquire, stageBeforeRR, stageRRBegin,
				stageRRSpoolSetup, stageRRCapture, stageRRCommandSpool, stageRRCapture,
				stageRRCommandSpool, stageRRCapture, stageRRVerify, stageRRFinish, stageBeforeWriterAdmission} {
				timer.markStage(phase)
			}
			if tc.path != "snapshot" {
				timer.waitForFence(false)
				if tc.admit {
					timer.fenceAcquired(nil)
					if tc.prepare {
						timer.markStage(stageWriterPrepare)
					}
					if tc.apply {
						timer.applying()
					} else if tc.err == nil {
						timer.skipApply()
					}
					timer.rollingBack()
					timer.released()
				} else {
					timer.fenceAcquired(tc.err)
				}
			}
			timer.markStage(stageSpoolHijack)
			timer.markStage(stageSpoolClose)
			timer.markStage(stageAfterSpoolClose)
			timer.finish(tc.err)

			require.Len(t, observation.Attempts, 1)
			sample := observation.Attempts[0]
			require.Equal(t, tc.path, sample.Path)
			encoded, err := json.Marshal(sample.Staged)
			require.NoError(t, err)
			var durations map[string]time.Duration
			require.NoError(t, json.Unmarshal(encoded, &durations))
			for _, key := range []string{"before_primary_acquire_ns", "primary_acquire_ns", "before_rr_ns", "rr_begin_ns",
				"rr_spool_setup_ns", "rr_capture_ns", "rr_command_spool_ns", "rr_verify_ns", "rr_finish_ns", "before_writer_admission_ns",
				"spool_hijack_ns", "spool_close_ns", "after_spool_close_ns"} {
				require.Contains(t, durations, key)
			}
			for key, entered := range map[string]bool{"epoch_guard_ns": tc.admit, "writer_prepare_ns": tc.prepare,
				"pre_apply_rollback_ns": tc.admit && !tc.apply, "after_writer_ns": tc.path != "snapshot"} {
				_, present := durations[key]
				require.Equal(t, entered, present, key)
			}
			var total time.Duration
			for _, duration := range durations {
				require.GreaterOrEqual(t, duration, time.Duration(0))
				total += duration
			}
			require.Equal(t, sample.Elapsed, total+sample.LockWait+sample.Apply)
			require.Equal(t, sample.LockHold, durations["epoch_guard_ns"]+durations["writer_prepare_ns"]+
				durations["pre_apply_rollback_ns"]+sample.Apply)
		})
	}
}

func TestBindingTimerRecordsOnlyAllowlistedErrorCategories(t *testing.T) {
	const private = "private-binding-or-error-detail"
	pgError := func(code string) error {
		return &pgconn.PgError{Code: code, Message: private, Detail: private}
	}
	for _, tc := range []struct {
		name              string
		err               error
		conflict, failure string
	}{
		{name: "success"},
		{name: "snapshot", err: kaname.ErrBindingStageEpochChanged, conflict: "snapshot"},
		{name: "unconfirmed_rollback", err: preparedEntryFailure(kaname.ErrBindingStageEpochChanged, pgError("40001")), failure: "cleanup"},
		{name: "scope", err: kaname.ErrAuthorityClassificationChanged, conflict: "scope"},
		{name: "clock", err: target_members.ErrMemberClockConflict, conflict: "clock"},
		{name: "serialization", err: pgError("40001"), conflict: "40001"},
		{name: "deadlock", err: pgError("40P01"), conflict: "40P01"},
		{name: "limits", err: pgError("54000"), failure: "54000"},
		{name: "lock", err: pgError("55P03"), failure: "55P03"},
		{name: "database_cancel", err: pgError("57014"), failure: "57014"},
		{name: "privilege", err: pgError("42501"), failure: "42501"},
		{name: "argument", err: pgError("22023"), failure: "22023"},
		{name: "duplicate", err: pgError("23505"), failure: "23505"},
		{name: "deadline", err: context.DeadlineExceeded, failure: "deadline"},
		{name: "unknown_state", err: pgError(private), failure: "other"},
		{name: "arbitrary_error", err: errors.New(private), failure: "other"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			observation := &seed.BindingObservation{}
			ctx := seed.WithBindingClaim(context.Background(), seed.BindingClaim{Observation: observation})
			timer := newBindingTimer(ctx, "snapshot")
			err := tc.err
			if err != nil {
				err = fmt.Errorf("%s: %w", private, err)
			}
			timer.finish(err)
			require.Len(t, observation.Attempts, 1)
			require.Equal(t, tc.conflict, observation.Attempts[0].Conflict)
			require.Equal(t, tc.failure, observation.Attempts[0].Failure)
			payload, err := json.Marshal(observation)
			require.NoError(t, err)
			require.NotContains(t, string(payload), private)
		})
	}
}
