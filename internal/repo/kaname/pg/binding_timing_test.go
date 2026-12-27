// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"testing/synctest"
	"time"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/target_members"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"
)

func TestBindingTimerPartitionsStagedAttempt(t *testing.T) {
	for _, tc := range []struct {
		name, path            string
		admit, prepare, apply bool
		err                   error
		reached               uint32
	}{
		{name: "completed", path: "accounts", admit: true, prepare: true, apply: true, reached: 126975},
		{name: "verified snapshot", path: "snapshot", reached: 115711},
		{name: "writer admission failed", path: "accounts", err: kaname.ErrAuthorityClassificationChanged, reached: 123903},
		{name: "epoch conflict", path: "accounts", admit: true, err: kaname.ErrBindingStageEpochChanged, reached: 129023},
		{name: "inactive after admission", path: "accounts", admit: true, prepare: true, reached: 131071},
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
						timer.markApply(applyReadCommands)
						timer.executingCommands(true)
						timer.markApply(applyReceipt)
						timer.markApply(applyCommit)
						timer.released()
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
			require.Equal(t, tc.reached, sample.StagedReached)
			var applied time.Duration
			if tc.apply {
				require.NotNil(t, sample.Apply)
				applied = *sample.Apply
			} else {
				require.Nil(t, sample.Apply)
				require.Nil(t, sample.ApplyPhases)
				require.Zero(t, sample.ApplyReached)
			}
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
			require.Equal(t, sample.Elapsed, total+sample.LockWait+applied)
			require.Equal(t, sample.LockHold, durations["epoch_guard_ns"]+durations["writer_prepare_ns"]+
				durations["pre_apply_rollback_ns"]+applied)
		})
	}
	t.Run("repeated and zero phases", testBindingTimerRecordsRepeatedAndZeroStagedPhases)
}

func testBindingTimerRecordsRepeatedAndZeroStagedPhases(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		observation := &seed.BindingObservation{}
		ctx := seed.WithBindingClaim(t.Context(), seed.BindingClaim{Observation: observation})
		timer := newBindingTimer(ctx, "snapshot")
		for _, step := range []struct {
			phase bindingStagePhase
			ns    time.Duration
		}{
			{stagePrimaryAcquire, 1}, {stageBeforeRR, 2}, {stageRRBegin, 3}, {stageRRSpoolSetup, 4},
			{stageRRCapture, 5}, {stageRRCommandSpool, 0},
			{stageRRCapture, 7}, {stageRRCommandSpool, 0},
			{stageRRCapture, 11}, {stageRRFinish, 13}, {stageBeforeWriterAdmission, 0},
			{stageSpoolHijack, 0}, {stageSpoolClose, 0}, {stageAfterSpoolClose, 0},
		} {
			timer.markStage(step.phase)
			time.Sleep(step.ns)
		}
		timer.finish(context.Canceled)
		require.Len(t, observation.Attempts, 1)
		encoded, err := json.Marshal(observation.Attempts[0])
		require.NoError(t, err)
		require.JSONEq(t, `{"path":"snapshot","failure":"other","elapsed_ns":46,"staged_reached":115583,"staged":{
			"before_primary_acquire_ns":0,"primary_acquire_ns":1,"before_rr_ns":2,"rr_begin_ns":3,
			"rr_spool_setup_ns":4,"rr_capture_ns":23,"rr_command_spool_ns":0,"rr_finish_ns":13,
			"before_writer_admission_ns":0,"spool_hijack_ns":0,"spool_close_ns":0,"after_spool_close_ns":0
		}}`, string(encoded))
	})
}

func TestBindingTimerPartitionsApplyAttempt(t *testing.T) {
	type step struct {
		phase bindingApplyPhase
		ns    time.Duration
	}
	for _, tc := range []struct {
		name              string
		steps             []step
		err, rollbackErr  error
		conflict, failure string
		want              map[string]time.Duration
		reached           uint8
	}{
		{
			name: "paged commit",
			steps: []step{{applyRejections, 2}, {applyReadCommands, 3}, {applyExecuteCommands, 5},
				{applyReadCommands, 7}, {applyExecuteCommands, 11}, {applyReceipt, 13}, {applyCommit, 17}},
			want: map[string]time.Duration{"rejections_ns": 2, "read_commands_ns": 10,
				"execute_commands_ns": 16, "receipt_ns": 13, "commit_ns": 17},
			reached: 31,
		},
		{
			name: "empty command list",
			steps: []step{{applyRejections, 2}, {applyReadCommands, 3}, {applyExecuteCommands, 0},
				{applyReadCommands, 5}, {applyExecuteCommands, 0}, {applyReceipt, 7}, {applyCommit, 11}},
			want: map[string]time.Duration{"rejections_ns": 2, "read_commands_ns": 8,
				"execute_commands_ns": 0, "receipt_ns": 7, "commit_ns": 11},
			reached: 31,
		},
		{
			name:  "rejections fail",
			steps: []step{{applyRejections, 2}, {applyRollback, 3}},
			err:   errors.New("rejections failed"), failure: "other",
			want:    map[string]time.Duration{"rejections_ns": 2, "rollback_ns": 3},
			reached: 33,
		},
		{
			name:  "first page read fails",
			steps: []step{{applyRejections, 2}, {applyReadCommands, 3}, {applyRollback, 5}},
			err:   errors.New("read failed"), failure: "other",
			want:    map[string]time.Duration{"rejections_ns": 2, "read_commands_ns": 3, "rollback_ns": 5},
			reached: 35,
		},
		{
			name: "later page read fails",
			steps: []step{{applyRejections, 2}, {applyReadCommands, 3}, {applyExecuteCommands, 5},
				{applyReadCommands, 7}, {applyRollback, 11}},
			err: errors.New("read failed"), failure: "other",
			want: map[string]time.Duration{"rejections_ns": 2, "read_commands_ns": 10,
				"execute_commands_ns": 5, "rollback_ns": 11},
			reached: 39,
		},
		{
			name: "later page read fails after empty page",
			steps: []step{{applyRejections, 2}, {applyReadCommands, 3}, {applyExecuteCommands, 0},
				{applyReadCommands, 7}, {applyRollback, 11}},
			err: errors.New("read failed"), failure: "other",
			want: map[string]time.Duration{"rejections_ns": 2, "read_commands_ns": 10,
				"execute_commands_ns": 0, "rollback_ns": 11},
			reached: 39,
		},
		{
			name:  "command fails",
			steps: []step{{applyRejections, 2}, {applyReadCommands, 3}, {applyExecuteCommands, 5}, {applyRollback, 7}},
			err:   errors.New("command failed"), failure: "other",
			want: map[string]time.Duration{"rejections_ns": 2, "read_commands_ns": 3,
				"execute_commands_ns": 5, "rollback_ns": 7},
			reached: 39,
		},
		{
			name: "receipt and rollback fail",
			steps: []step{{applyRejections, 2}, {applyReadCommands, 3}, {applyExecuteCommands, 0},
				{applyReceipt, 5}, {applyRollback, 7}},
			err: errors.New("receipt failed"), rollbackErr: errors.New("rollback unconfirmed"), failure: "cleanup",
			want: map[string]time.Duration{"rejections_ns": 2, "read_commands_ns": 3,
				"execute_commands_ns": 0, "receipt_ns": 5, "rollback_ns": 7},
			reached: 47,
		},
		{
			name: "commit fails and rollback finds it closed",
			steps: []step{{applyRejections, 2}, {applyReadCommands, 3}, {applyExecuteCommands, 5},
				{applyReceipt, 7}, {applyCommit, 11}, {applyRollback, 13}},
			err: &pgconn.PgError{Code: "40001"}, rollbackErr: pgx.ErrTxClosed, conflict: "40001",
			want: map[string]time.Duration{"rejections_ns": 2, "read_commands_ns": 3,
				"execute_commands_ns": 5, "receipt_ns": 7, "commit_ns": 11, "rollback_ns": 13},
			reached: 63,
		},
		{
			name: "committed with deferred commands",
			steps: []step{{applyRejections, 2}, {applyReadCommands, 3}, {applyExecuteCommands, 5},
				{applyReceipt, 7}, {applyCommit, 11}},
			err: kaname.ErrAccountReconcileSuspended, failure: "other",
			want: map[string]time.Duration{"rejections_ns": 2, "read_commands_ns": 3,
				"execute_commands_ns": 5, "receipt_ns": 7, "commit_ns": 11},
			reached: 31,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				observation := &seed.BindingObservation{}
				ctx := seed.WithBindingClaim(t.Context(), seed.BindingClaim{Observation: observation})
				timer := newBindingTimer(ctx, "snapshot")
				timer.waitForFence(false)
				timer.fenceAcquired(nil)
				timer.applying()
				err := tc.err
				var elapsed time.Duration
				for _, step := range tc.steps {
					switch step.phase {
					case applyExecuteCommands:
						timer.executingCommands(step.ns > 0)
					case applyRollback:
						timer.rollingBack()
						err = preparedEntryFailure(err, tc.rollbackErr)
					default:
						timer.markApply(step.phase)
					}
					time.Sleep(step.ns)
					elapsed += step.ns
				}
				timer.released()
				// A successful COMMIT releases the lock before deferred cleanup.
				timer.rollingBack()
				time.Sleep(17 * time.Nanosecond)
				timer.released()
				timer.finish(err)

				require.Len(t, observation.Attempts, 1)
				sample := observation.Attempts[0]
				require.Equal(t, tc.conflict, sample.Conflict)
				require.Equal(t, tc.failure, sample.Failure)
				encoded, marshalErr := json.Marshal(sample)
				require.NoError(t, marshalErr)
				var payload struct {
					Apply   time.Duration              `json:"apply_ns"`
					Phases  map[string]time.Duration   `json:"apply_phases"`
					Reached uint8                      `json:"apply_reached"`
					Staged  map[string]json.RawMessage `json:"staged"`
				}
				require.NoError(t, json.Unmarshal(encoded, &payload))
				require.Equal(t, tc.want, payload.Phases)
				require.Equal(t, tc.reached, payload.Reached)
				require.NotContains(t, payload.Staged, "apply_phases")
				require.NotContains(t, payload.Staged, "apply_reached")
				var total time.Duration
				for _, duration := range payload.Phases {
					total += duration
				}
				require.Equal(t, elapsed, payload.Apply)
				require.Equal(t, payload.Apply, total)
			})
		})
	}
}

func TestBindingTimerDistinguishesLegacyAndZeroApply(t *testing.T) {
	for _, tc := range []struct {
		name, path string
		ns         time.Duration
	}{
		{name: "legacy measured", path: "legacy", ns: 3},
		{name: "legacy zero", path: "legacy"},
		{name: "staged zero", path: "snapshot"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				observation := &seed.BindingObservation{}
				ctx := seed.WithBindingClaim(t.Context(), seed.BindingClaim{Observation: observation})
				timer := newBindingTimer(ctx, tc.path)
				timer.waitForFence(false)
				timer.fenceAcquired(nil)
				timer.applying()
				if tc.path == "snapshot" {
					timer.markApply(applyReadCommands)
					timer.executingCommands(false)
					timer.markApply(applyReceipt)
					timer.markApply(applyCommit)
				}
				time.Sleep(tc.ns)
				timer.released()
				timer.finish(nil)

				require.Len(t, observation.Attempts, 1)
				encoded, err := json.Marshal(observation.Attempts[0])
				require.NoError(t, err)
				var payload map[string]json.RawMessage
				require.NoError(t, json.Unmarshal(encoded, &payload))
				if tc.path == "snapshot" {
					require.Equal(t, "0", string(payload["apply_ns"]))
					require.Equal(t, "31", string(payload["apply_reached"]))
					require.JSONEq(t, `{"rejections_ns":0,"read_commands_ns":0,"execute_commands_ns":0,"receipt_ns":0,"commit_ns":0}`,
						string(payload["apply_phases"]))
				} else {
					require.NotContains(t, payload, "staged_reached")
					require.NotContains(t, payload, "apply_phases")
					require.NotContains(t, payload, "apply_reached")
					if tc.ns == 0 {
						require.NotContains(t, payload, "apply_ns")
					} else {
						require.Equal(t, "3", string(payload["apply_ns"]))
					}
				}
			})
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
