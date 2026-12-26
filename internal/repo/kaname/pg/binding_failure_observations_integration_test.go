// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
)

// A later success or a malformed diagnostic must not erase an earlier
// failure from the census. SQL returns only counts over bounded labels.
func TestBindingFailureObservationCategories(t *testing.T) {
	r := writerProtocolRig(t)
	_, err := r.admin.Exec(r.ctx, `
        INSERT INTO kaname.binding_reconcile_observation
        (binding_id,generation,worker,claimed_at,queued_at,outcome,recovered,attempts,
            pool_in_use,pool_capacity,pool_waits,pool_wait_ns,pool_cancelled)
        SELECT 'private-binding',1,'private-pod',now(),now(),v.outcome,false,v.attempts::jsonb,1,10,0,0,0
        FROM (VALUES
            ('failed','[{"path":"accounts","conflict":"scope"},{"path":"global","failure":"54000"}]'),
            ('failed','[{"path":"snapshot","conflict":"snapshot"}]'),
            ('failed','[{"path":"private-path","failure":40001}]'),
            ('failed','[]'),
            ('deferred','[{"path":"accounts"}]'),
            ('converged','[{"path":"legacy"}]')) v(outcome,attempts)`)
	require.NoError(t, err)
	query, err := os.ReadFile("../../../../operator/test/kind/binding-observations.sql")
	require.NoError(t, err)
	var totals struct {
		Ack       int `json:"acknowledgements"`
		Unmatched int `json:"unmatched"`
		Confirmed int `json:"confirmed"`
		Distinct  int `json:"distinct_receipts"`
		Failures  struct {
			Failed   int            `json:"failed"`
			Deferred int            `json:"deferred"`
			Reasons  map[string]int `json:"by_reason"`
			Paths    map[string]int `json:"by_path"`
		} `json:"failure_observations"`
	}
	require.NoError(t, r.runtime.QueryRow(r.ctx, string(query), int64(0), time.Now().Add(time.Minute).UnixNano()).Scan(&totals))
	require.Equal(t, 6, totals.Ack)
	require.Equal(t, 6, totals.Unmatched)
	require.Zero(t, totals.Confirmed)
	require.Equal(t, 1, totals.Distinct)
	require.Equal(t, 4, totals.Failures.Failed)
	require.Equal(t, 1, totals.Failures.Deferred)
	require.Equal(t, map[string]int{"global": 1, "snapshot": 1, "accounts": 0, "legacy": 0, "missing": 1, "other": 1}, totals.Failures.Paths)
	require.Equal(t, map[string]int{"snapshot": 1, "scope": 0, "clock": 0, "40001": 0, "40P01": 0, "54000": 1, "55P03": 0, "57014": 0,
		"42501": 0, "22023": 0, "23505": 0, "deadline": 0, "missing": 1, "other": 1}, totals.Failures.Reasons)
}

// Read the same SQL as the 900-second Kind run. Use one fixed window so
// fixture isolation does not depend on when the test runner executes.
func TestBindingObservationEvidenceIntegrity(t *testing.T) {
	r := writerProtocolRig(t)
	query, err := os.ReadFile("../../../../operator/test/kind/binding-observations.sql")
	require.NoError(t, err)
	claimed := time.Date(2026, time.January, 1, 12, 0, 0, 0, time.UTC)
	insertCompletion := func(t *testing.T, tx pgx.Tx) {
		t.Helper()
		_, err := tx.Exec(r.ctx, `
			INSERT INTO kaname.binding_reconcile_completion
				(binding_id,first_generation,generation,outcome,worker,claimed_at,completed_at,recoveries)
			VALUES ('test-evidence',1,1,'converged','test-worker',$1,$1::timestamptz+interval '1 second',0)`, claimed)
		require.NoError(t, err)
	}
	insertObservation := func(t *testing.T, tx pgx.Tx, outcome, attempts string, recovered bool) {
		t.Helper()
		_, err := tx.Exec(r.ctx, `
			INSERT INTO kaname.binding_reconcile_observation
				(binding_id,generation,worker,claimed_at,finished_at,queued_at,outcome,recovered,attempts,
				pool_in_use,pool_capacity,pool_waits,pool_wait_ns,pool_cancelled)
			VALUES ('test-evidence',1,'test-worker',$1,$1::timestamptz+interval '3 seconds',$1,$2,$3,$4,1,10,0,0,0)`,
			claimed, outcome, recovered, attempts)
		require.NoError(t, err)
	}
	type report struct {
		Ack        int `json:"acknowledgements"`
		Confirmed  int `json:"confirmed"`
		Unmatched  int `json:"unmatched"`
		Incomplete int `json:"incomplete"`
	}
	type evidence struct {
		report
		Failures struct {
			Failed  int            `json:"failed"`
			Reasons map[string]int `json:"by_reason"`
			Paths   map[string]int `json:"by_path"`
		} `json:"failure_observations"`
		Conflicts map[string]int `json:"conflicts"`
	}
	read := func(t *testing.T, tx pgx.Tx) evidence {
		t.Helper()
		var totals evidence
		require.NoError(t, tx.QueryRow(r.ctx, string(query), claimed.UnixNano(),
			claimed.Add(2*time.Second).UnixNano()).Scan(&totals))
		return totals
	}
	const applied = `[{"path":"accounts","elapsed_ns":100,"lock_wait_ns":20,"lock_hold_ns":50,"apply_ns":30}]`
	const snapshotRead = `"before_primary_acquire_ns":1,"primary_acquire_ns":2,"before_rr_ns":1,` +
		`"rr_begin_ns":1,"rr_spool_setup_ns":2,"rr_capture_ns":7`
	const snapshotFinish = `"rr_finish_ns":2,"before_writer_admission_ns":0,` +
		`"spool_hijack_ns":2,"spool_close_ns":7,"after_spool_close_ns":0`
	const snapshotStages = snapshotRead + `,"rr_verify_ns":4,` + snapshotFinish
	const writerStages = snapshotStages + `,"after_writer_ns":1`
	const stagedApply = `{"path":"accounts","elapsed_ns":100,"lock_wait_ns":20,"lock_hold_ns":50,"apply_ns":30,` +
		`"staged":{` + writerStages + `,"epoch_guard_ns":8,"writer_prepare_ns":12}}`
	const stagedApplied = `[` + stagedApply + `]`
	for _, tc := range []struct {
		name, attempts             string
		recovered, incomplete      bool
		failureReason, failurePath string
		conflicts                  []string
	}{
		{name: "historical-applied", attempts: applied},
		{name: "snapshot-only", attempts: `[{"path":"snapshot","elapsed_ns":100}]`},
		{name: "locked-no-op", attempts: `[{"path":"global","elapsed_ns":100,"lock_wait_ns":20,"lock_hold_ns":50,"skipped_apply":true}]`},
		{name: "staged-applied", attempts: stagedApplied},
		{name: "staged-command-spool", attempts: strings.Replace(strings.Replace(stagedApplied,
			`"elapsed_ns":100`, `"elapsed_ns":105`, 1), `"rr_capture_ns":7`, `"rr_capture_ns":7,"rr_command_spool_ns":5`, 1)},
		{name: "staged-missing-binding", attempts: `[{"path":"snapshot","elapsed_ns":25,"staged":{` + snapshotRead + `,` + snapshotFinish + `}}]`},
		{name: "staged-locked-no-op", attempts: `[{"path":"global","elapsed_ns":80,"lock_wait_ns":20,"lock_hold_ns":30,"skipped_apply":true,` +
			`"staged":{` + writerStages + `,"epoch_guard_ns":8,"writer_prepare_ns":12,"pre_apply_rollback_ns":10}}]`},
		{name: "staged-retries-before-apply", conflicts: []string{"snapshot", "scope", "clock"}, attempts: `[
			{"path":"snapshot","elapsed_ns":29,"conflict":"snapshot","staged":{` + snapshotStages + `}},
			{"path":"accounts","elapsed_ns":50,"lock_wait_ns":20,"conflict":"scope","staged":{` + writerStages + `}},
			{"path":"accounts","elapsed_ns":62,"lock_wait_ns":20,"lock_hold_ns":12,"conflict":"clock",` +
			`"staged":{` + writerStages + `,"epoch_guard_ns":8,"pre_apply_rollback_ns":4}},` + stagedApply + `]`},
		{name: "staged-truncated", incomplete: true, attempts: `[{"path":"accounts","elapsed_ns":100,"lock_wait_ns":20,"lock_hold_ns":50,"apply_ns":30,
			"staged":{"before_primary_acquire_ns":0}}]`},
		{name: "staged-missing-zero-phase", incomplete: true, attempts: strings.Replace(stagedApplied, `,"after_spool_close_ns":0`, "", 1)},
		{name: "staged-missing-writer-verification", incomplete: true, attempts: strings.Replace(
			stagedApplied, `"rr_capture_ns":7,"rr_verify_ns":4`, `"rr_capture_ns":11`, 1)},
		{name: "staged-wrong-elapsed-sum", incomplete: true, attempts: strings.Replace(stagedApplied, `"elapsed_ns":100`, `"elapsed_ns":101`, 1)},
		{name: "staged-wrong-hold-sum", incomplete: true, attempts: strings.Replace(stagedApplied, `"lock_hold_ns":50`, `"lock_hold_ns":49`, 1)},
		{name: "staged-rollback-after-apply", incomplete: true, attempts: strings.Replace(
			stagedApplied, `"writer_prepare_ns":12`, `"writer_prepare_ns":12,"pre_apply_rollback_ns":0`, 1)},
		{name: "staged-unknown-phase", incomplete: true, attempts: strings.Replace(
			stagedApplied, `"spool_close_ns":7`, `"spool_close_ns":7,"unknown_ns":0`, 1)},
		{name: "staged-nonnumeric-phase", incomplete: true, attempts: strings.Replace(stagedApplied, `"spool_close_ns":7`, `"spool_close_ns":"7"`, 1)},
		{name: "staged-fractional-phase", incomplete: true, attempts: strings.Replace(stagedApplied, `"spool_close_ns":7`, `"spool_close_ns":7.0`, 1)},
		{name: "staged-negative-phase", incomplete: true, attempts: strings.Replace(
			stagedApplied, `"after_spool_close_ns":0,"after_writer_ns":1`, `"after_spool_close_ns":-1,"after_writer_ns":2`, 1)},
		{name: "legacy-with-staged-phases", incomplete: true, attempts: strings.Replace(stagedApplied, `"path":"accounts"`, `"path":"legacy"`, 1)},
		{name: "snapshot-and-admission-conflicts", conflicts: []string{"snapshot", "40001", "40P01"}, attempts: `[
			{"path":"snapshot","conflict":"snapshot","elapsed_ns":90},
			{"path":"accounts","conflict":"40001","elapsed_ns":90,"lock_wait_ns":20},
			{"path":"accounts","conflict":"40P01","elapsed_ns":90,"lock_wait_ns":20},
			{"path":"global","elapsed_ns":100,"lock_wait_ns":20,"lock_hold_ns":50,"apply_ns":30}]`},
		{name: "legacy-applied", attempts: `[{"path":"legacy","elapsed_ns":100,"lock_wait_ns":20,"lock_hold_ns":50,"apply_ns":30}]`},
		{name: "replayed", attempts: `[]`, recovered: true},
		{name: "recovered-after-failed-response", recovered: true, attempts: `[
			{"path":"accounts","elapsed_ns":100,"lock_wait_ns":20,"lock_hold_ns":50,"apply_ns":30,"failure":"other"}]`},
		{name: "recovered-after-capacity-error", recovered: true, failureReason: "54000", failurePath: "global", attempts: `[
			{"path":"global","elapsed_ns":100,"lock_wait_ns":20,"failure":"54000"}]`},
		{name: "capacity-error-before-success", recovered: true, incomplete: true, failureReason: "54000", failurePath: "global", attempts: `[
			{"path":"global","elapsed_ns":100,"lock_wait_ns":20,"failure":"54000"},
			{"path":"accounts","elapsed_ns":100,"lock_wait_ns":20,"lock_hold_ns":50,"apply_ns":30}]`},
		{name: "recovered-with-terminal-serialization-conflict", recovered: true, failureReason: "40001", failurePath: "accounts",
			conflicts: []string{"40001"}, attempts: `[{"path":"accounts","elapsed_ns":90,"lock_wait_ns":20,"conflict":"40001"}]`},
		{name: "recovered-with-terminal-deadlock", recovered: true, failureReason: "40P01", failurePath: "global",
			conflicts: []string{"40P01"}, attempts: `[{"path":"global","elapsed_ns":90,"lock_wait_ns":20,"conflict":"40P01"}]`},
		{name: "no-lock-or-apply", attempts: `[{"path":"accounts","elapsed_ns":100}]`, incomplete: true},
		{name: "no-wait", attempts: `[{"path":"accounts","elapsed_ns":100,"lock_hold_ns":50,"apply_ns":30}]`, incomplete: true},
		{name: "no-hold", attempts: `[{"path":"global","elapsed_ns":100,"lock_wait_ns":20,"apply_ns":30}]`, incomplete: true},
		{name: "no-apply", attempts: `[{"path":"accounts","elapsed_ns":100,"lock_wait_ns":20,"lock_hold_ns":50}]`, incomplete: true},
		{name: "legacy-no-apply", attempts: `[{"path":"legacy","elapsed_ns":100,"lock_wait_ns":20,"lock_hold_ns":50}]`, incomplete: true},
		{name: "fake-no-op-marker", attempts: `[{"path":"global","elapsed_ns":100,"lock_wait_ns":20,"lock_hold_ns":50,"skipped_apply":"true"}]`, incomplete: true},
		{name: "no-op-with-apply", attempts: `[{"path":"global","elapsed_ns":100,"lock_wait_ns":20,"lock_hold_ns":50,"apply_ns":30,"skipped_apply":true}]`, incomplete: true},
		{name: "wait-and-hold-exceed-elapsed", attempts: `[{"path":"accounts","elapsed_ns":100,"lock_wait_ns":90,"lock_hold_ns":50,"apply_ns":30}]`, incomplete: true},
		{name: "malformed-duration", attempts: `[{"path":"accounts","elapsed_ns":"invalid","lock_wait_ns":20,"lock_hold_ns":50,"apply_ns":30}]`, incomplete: true},
		{name: "terminal-conflict", attempts: `[{"path":"snapshot","conflict":"snapshot","elapsed_ns":100}]`, incomplete: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tx, err := r.admin.Begin(r.ctx)
			require.NoError(t, err)
			defer tx.Rollback(r.ctx)
			insertCompletion(t, tx)
			insertObservation(t, tx, "converged", tc.attempts, tc.recovered)
			expected := report{Ack: 1, Confirmed: 1}
			if tc.incomplete {
				expected.Incomplete = 1
			}
			totals := read(t, tx)
			require.Equal(t, expected, totals.report)
			if tc.failureReason == "" {
				require.Zero(t, totals.Failures.Failed)
			} else {
				require.Equal(t, 1, totals.Failures.Failed)
				require.Equal(t, 1, totals.Failures.Reasons[tc.failureReason])
				require.Equal(t, 1, totals.Failures.Paths[tc.failurePath])
			}
			for _, conflict := range tc.conflicts {
				require.Equal(t, 1, totals.Conflicts[conflict])
			}
		})
	}

	t.Run("duplicate-observations", func(t *testing.T) {
		tx, err := r.admin.Begin(r.ctx)
		require.NoError(t, err)
		defer tx.Rollback(r.ctx)
		insertCompletion(t, tx)
		insertObservation(t, tx, "converged", applied, false)
		insertObservation(t, tx, "converged", applied, false)
		require.Equal(t, report{Ack: 2, Unmatched: 2}, read(t, tx).report)
	})
	t.Run("outcome-mismatch", func(t *testing.T) {
		tx, err := r.admin.Begin(r.ctx)
		require.NoError(t, err)
		defer tx.Rollback(r.ctx)
		insertCompletion(t, tx)
		insertObservation(t, tx, "deferred", applied, false)
		require.Equal(t, report{Ack: 1, Unmatched: 1}, read(t, tx).report)
	})
	t.Run("post-commit-lookalike", func(t *testing.T) {
		tx, err := r.admin.Begin(r.ctx)
		require.NoError(t, err)
		defer tx.Rollback(r.ctx)
		insertCompletion(t, tx)
		require.NoError(t, tx.Commit(r.ctx))

		other, err := r.admin.Begin(r.ctx)
		require.NoError(t, err)
		defer other.Rollback(r.ctx)
		require.Equal(t, report{Ack: 1, Unmatched: 1}, read(t, other).report, "completion with no observation")
		insertObservation(t, other, "converged", applied, false)
		require.Equal(t, report{Ack: 1, Unmatched: 1}, read(t, other).report, "an observation added after commit cannot attest the ACK")
	})
}
