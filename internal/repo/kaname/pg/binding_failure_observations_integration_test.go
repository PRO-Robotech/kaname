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
	insertCompletion := func(t *testing.T, tx pgx.Tx, outcome string) {
		t.Helper()
		_, err := tx.Exec(r.ctx, `
			INSERT INTO kaname.binding_reconcile_completion
				(binding_id,first_generation,generation,outcome,worker,claimed_at,completed_at,recoveries)
			VALUES ('test-evidence',1,1,$2,'test-worker',$1,$1::timestamptz+interval '1 second',0)`, claimed, outcome)
		require.NoError(t, err)
	}
	insertObservation := func(t *testing.T, tx pgx.Tx, outcome, attempts string, recovered bool) {
		t.Helper()
		_, err := tx.Exec(r.ctx, `
			INSERT INTO kaname.binding_reconcile_observation
				(binding_id,generation,worker,claimed_at,finished_at,queued_at,outcome,recovered,attempts,
				pool_in_use,pool_capacity,pool_waits,pool_wait_ns,pool_cancelled)
			VALUES ('test-evidence',1,'test-worker',$1,
				$1::timestamptz+CASE WHEN $2='failed' THEN interval '1 second' ELSE interval '3 seconds' END,
				$1,$2,$3,$4,1,10,0,0,0)`,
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
	const stagedNoop = `{"path":"global","elapsed_ns":80,"lock_wait_ns":20,"lock_hold_ns":30,"skipped_apply":true,` +
		`"staged":{` + writerStages + `,"epoch_guard_ns":8,"writer_prepare_ns":12,"pre_apply_rollback_ns":10}}`
	const committed = `{"rejections_ns":1,"read_commands_ns":6,"execute_commands_ns":0,"receipt_ns":9,"commit_ns":14}`
	missingApply := `[{"staged_reached":126911,` + stagedApply[1:] + `]`
	stagedMasked := `[{"apply_phases":` + committed + `,"apply_reached":31,` + missingApply[2:]
	zeroSpool := strings.Replace(stagedMasked, `"rr_capture_ns":7`, `"rr_capture_ns":7,"rr_command_spool_ns":0`, 1)
	maskedZeroSpool := strings.Replace(zeroSpool, `"staged_reached":126911`, `"staged_reached":126975`, 1)
	empty := func(attempts string) string {
		return strings.Replace(attempts, `"path":"accounts"`, `"path":"accounts","empty_account":true`, 1)
	}
	project := strings.Replace(stagedMasked, `"path":"accounts"`, `"path":"global","project_verifier":"v2"`, 1)
	for _, tc := range []struct {
		name, attempts             string
		recovered, incomplete      bool
		failureReason, failurePath string
		conflicts                  []string
	}{
		{name: "historical-applied", attempts: applied},
		{name: "empty-account", attempts: empty(stagedMasked)},
		{name: "empty-account-global", attempts: strings.Replace(empty(stagedMasked), `"accounts"`, `"global"`, 1), incomplete: true},
		{name: "empty-account-no-receipt", attempts: empty(applied), incomplete: true},
		{name: "empty-account-has-spool", attempts: empty(maskedZeroSpool), incomplete: true},
		{name: "empty-account-invalid-flag", attempts: strings.Replace(empty(stagedMasked), `"empty_account":true`, `"empty_account":1`, 1), incomplete: true},
		{name: "project-v2", attempts: project},
		{name: "project-v3", attempts: strings.Replace(project, `"v2"`, `"v3"`, 1)},
		{name: "project-v4", attempts: strings.Replace(project, `"v2"`, `"v4"`, 1)},
		{name: "project-v5", attempts: strings.Replace(project, `"v2"`, `"v5"`, 1)},
		{name: "project-unknown", attempts: strings.Replace(project, `"v2"`, `"v6"`, 1), incomplete: true},
		{name: "project-null", attempts: strings.Replace(project, `"v2"`, `null`, 1), incomplete: true},
		{name: "project-on-local", attempts: strings.Replace(project, `"global"`, `"accounts"`, 1), incomplete: true},
		{name: "project-without-guard", attempts: strings.Replace(applied, `"accounts"`, `"global","project_verifier":"v3"`, 1), incomplete: true},
		{name: "snapshot-only", attempts: `[{"path":"snapshot","elapsed_ns":100}]`},
		{name: "locked-no-op", attempts: `[{"path":"global","elapsed_ns":100,"lock_wait_ns":20,"lock_hold_ns":50,"skipped_apply":true}]`},
		{name: "staged-applied", attempts: stagedApplied},
		{name: "staged-reached", attempts: stagedMasked},
		{name: "staged-reached-without-apply-timings", incomplete: true, attempts: missingApply},
		{name: "staged-zero-command-spool", attempts: maskedZeroSpool},
		{name: "staged-missing-zero-command-spool", incomplete: true, attempts: strings.Replace(
			maskedZeroSpool, `,"rr_command_spool_ns":0`, "", 1)},
		{name: "staged-extra-zero-command-spool", incomplete: true, attempts: zeroSpool},
		{name: "staged-mask-without-stages", incomplete: true, attempts: `[{"staged_reached":126911,` + applied[2:]},
		{name: "staged-null-mask", incomplete: true, attempts: strings.Replace(stagedMasked, "126911", "null", 1)},
		{name: "staged-string-mask", incomplete: true, attempts: strings.Replace(stagedMasked, "126911", `"126911"`, 1)},
		{name: "staged-fractional-mask", incomplete: true, attempts: strings.Replace(stagedMasked, "126911", "126911.0", 1)},
		{name: "staged-zero-mask", incomplete: true, attempts: strings.Replace(stagedMasked, "126911", "0", 1)},
		{name: "staged-unknown-mask-bit", incomplete: true, attempts: strings.Replace(stagedMasked, "126911", "389055", 1)},
		{name: "staged-command-spool", attempts: strings.Replace(strings.Replace(stagedApplied,
			`"elapsed_ns":100`, `"elapsed_ns":105`, 1), `"rr_capture_ns":7`, `"rr_capture_ns":7,"rr_command_spool_ns":5`, 1)},
		{name: "staged-missing-binding", attempts: `[{"path":"snapshot","elapsed_ns":25,"staged":{` + snapshotRead + `,` + snapshotFinish + `}}]`},
		{name: "staged-locked-no-op", attempts: `[` + stagedNoop + `]`},
		{name: "staged-retries-before-apply", conflicts: []string{"snapshot", "scope", "clock"}, attempts: `[
			{"path":"snapshot","elapsed_ns":29,"conflict":"snapshot","staged_reached":115647,"staged":{` + snapshotStages + `}},
			{"path":"accounts","elapsed_ns":50,"lock_wait_ns":20,"conflict":"scope","staged_reached":123839,"staged":{` + writerStages + `}},
			{"path":"accounts","elapsed_ns":62,"lock_wait_ns":20,"lock_hold_ns":12,"conflict":"clock","staged_reached":128959,` +
			`"staged":{` + writerStages + `,"epoch_guard_ns":8,"pre_apply_rollback_ns":4}},` + stagedApply + `]`},
		{name: "staged-conflict-before-primary", incomplete: true, attempts: `[
			{"path":"snapshot","elapsed_ns":10,"conflict":"40001","staged_reached":1,"staged":{"before_primary_acquire_ns":10}},
			` + stagedApply + `]`},
		{name: "staged-epoch-conflict-before-verify", incomplete: true, attempts: `[
			{"path":"snapshot","elapsed_ns":25,"conflict":"snapshot","staged_reached":115519,
			 "staged":{` + snapshotRead + `,` + snapshotFinish + `}},
			` + stagedApply + `]`},
		{name: "staged-serialization-before-verify", conflicts: []string{"40001"}, attempts: `[
			{"path":"snapshot","elapsed_ns":25,"conflict":"40001","staged_reached":115519,
			 "staged":{` + snapshotRead + `,` + snapshotFinish + `}},
			` + stagedApply + `]`},
		{name: "staged-domain-conflict-before-capture", incomplete: true, attempts: `[
			{"path":"snapshot","elapsed_ns":18,"conflict":"snapshot","staged_reached":115487,
			 "staged":{` + strings.Replace(snapshotRead, `,"rr_capture_ns":7`, "", 1) + `,` + snapshotFinish + `}},
			` + stagedApply + `]`},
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
			insertCompletion(t, tx, "converged")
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

	// An unsuccessful P8 turn has an observation but no completion.
	// Retain its timings without counting that turn as successful work.
	t.Run("terminal-snapshot-stage", func(t *testing.T) {
		const previous = `{"path":"snapshot","elapsed_ns":10,"conflict":"snapshot"}`
		const terminal = `{"path":"accounts","elapsed_ns":20,"lock_wait_ns":1,"conflict":"snapshot","conflict_stage":"epoch_lock"}`
		const local = `[` + previous + "," + previous + "," + terminal + `]`
		for _, tc := range []struct {
			name, attempts string
			recovered      bool
			incomplete     int
		}{
			{name: "local", attempts: local},
			{name: "global", attempts: `[` + previous + "," + strings.Replace(local[1:], "accounts", "global", 1)},
			{name: "historical", attempts: strings.Replace(local, `,"conflict_stage":"epoch_lock"`, "", 1)},
			{name: "recovered", attempts: local, recovered: true, incomplete: 1},
			{name: "nonterminal", attempts: `[` + terminal + "," + previous + "," + previous + `]`, incomplete: 1},
			{name: "unrelated", attempts: strings.Replace(local, `"snapshot","conflict_stage"`, `"scope","conflict_stage"`, 1), incomplete: 1},
			{name: "unknown", attempts: strings.Replace(local, "epoch_lock", "unknown", 1), incomplete: 1},
			{name: "malformed", attempts: strings.Replace(local, `"epoch_lock"`, `null`, 1), incomplete: 1},
		} {
			t.Run(tc.name, func(t *testing.T) {
				tx, err := r.admin.Begin(r.ctx)
				require.NoError(t, err)
				defer tx.Rollback(r.ctx)
				insertObservation(t, tx, "failed", tc.attempts, tc.recovered)
				got := read(t, tx)
				require.Equal(t, report{Ack: 1, Unmatched: 1, Incomplete: tc.incomplete}, got.report)
				require.Equal(t, 1, got.Failures.Failed)
			})
		}
	})

	t.Run("staged-cancelled-before-primary", func(t *testing.T) {
		tx, err := r.admin.Begin(r.ctx)
		require.NoError(t, err)
		defer tx.Rollback(r.ctx)
		insertObservation(t, tx, "failed", `[
			{"path":"snapshot","elapsed_ns":10,"failure":"deadline","staged_reached":1,"staged":{"before_primary_acquire_ns":10}}]`, false)
		require.Equal(t, report{Ack: 1, Unmatched: 1}, read(t, tx).report)
	})

	t.Run("spool-cleanup", func(t *testing.T) {
		// 1<<17 is the new reset bit and 1<<14 remains the hijack bit.
		reset := strings.NewReplacer(`"spool_hijack_ns":2`, `"spool_reset_ns":2`,
			`"staged_reached":126911`, `"staged_reached":241599`).Replace(stagedMasked)
		fallback := strings.NewReplacer(`"spool_hijack_ns":2`, `"spool_reset_ns":0,"spool_hijack_ns":2`,
			`"staged_reached":126911`, `"staged_reached":257983`).Replace(stagedMasked)
		commitRollback := strings.Replace(fallback, `"commit_ns":14},"apply_reached":31`,
			`"commit_ns":14,"rollback_ns":0},"apply_reached":63`, 1)
		for _, tc := range []struct {
			name, attempts, outcome string
			recovered, incomplete   bool
		}{
			{name: "reset-after-account-commit", attempts: reset},
			{name: "reset-after-global-commit", attempts: strings.Replace(reset, `"path":"accounts"`, `"path":"global"`, 1)},
			{name: "reset-and-fallback-hijack", attempts: fallback},
			{name: "lost-zero-reset", attempts: strings.Replace(fallback, `"spool_reset_ns":0,`, "", 1), incomplete: true},
			{name: "missing-mask", attempts: strings.Replace(reset, `"staged_reached":241599,`, "", 1), incomplete: true},
			{name: "mask-missing-reset-bit", attempts: strings.Replace(fallback, "257983", "126911", 1), incomplete: true},
			{name: "lost-after-close", attempts: strings.NewReplacer(`"after_spool_close_ns":0,`, "",
				"241599", "176063").Replace(reset), incomplete: true},
			{name: "lost-close", attempts: strings.NewReplacer(`"spool_close_ns":7,`, "",
				`"rr_capture_ns":7`, `"rr_capture_ns":14`, "241599", "208831").Replace(reset), incomplete: true},
			{name: "invalid-reset-duration", attempts: strings.Replace(reset, `"spool_reset_ns":2`, `"spool_reset_ns":2.0`, 1), incomplete: true},
			{name: "bad-elapsed-sum", attempts: strings.Replace(reset, `"elapsed_ns":100`, `"elapsed_ns":99`, 1), incomplete: true},
			{name: "no-commit-duration", attempts: strings.Replace(reset, `"receipt_ns":9,"commit_ns":14},"apply_reached":31`,
				`"receipt_ns":23},"apply_reached":15`, 1), incomplete: true},
			{name: "partial-commit-prefix", attempts: strings.NewReplacer(`"execute_commands_ns":0,`, "",
				`"apply_reached":31`, `"apply_reached":27`).Replace(reset), incomplete: true},
			{name: "rolled-back-commit", attempts: strings.Replace(commitRollback, `"path":"accounts"`,
				`"path":"accounts","conflict":"40001"`, 1), recovered: true, incomplete: true},
			{name: "commit-with-failure", attempts: strings.Replace(reset, `"path":"accounts"`,
				`"path":"accounts","failure":"other"`, 1), outcome: "deferred", incomplete: true},
			{name: "skipped-apply", attempts: `[{"staged_reached":262079,` +
				strings.Replace(stagedNoop[1:], `"spool_hijack_ns":2`, `"spool_reset_ns":0,"spool_hijack_ns":2`, 1) + `]`, incomplete: true},
			{name: "snapshot-only", attempts: `[{"path":"snapshot","elapsed_ns":29,"staged_reached":246719,
				"staged":{` + strings.Replace(snapshotStages, `"spool_hijack_ns":2`, `"spool_reset_ns":0,"spool_hijack_ns":2`, 1) +
				`}}]`, incomplete: true},
			{name: "without-snapshot", attempts: `[{"path":"snapshot","elapsed_ns":29,"staged_reached":131073,
				"staged":{"before_primary_acquire_ns":29,"spool_reset_ns":0}}]`, incomplete: true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				tx, err := r.admin.Begin(r.ctx)
				require.NoError(t, err)
				defer tx.Rollback(r.ctx)
				outcome := tc.outcome
				if outcome == "" {
					outcome = "converged"
				}
				insertCompletion(t, tx, outcome)
				insertObservation(t, tx, outcome, tc.attempts, tc.recovered)
				expected := report{Ack: 1}
				if outcome == "converged" {
					expected.Confirmed = 1
				}
				if tc.incomplete {
					expected.Incomplete = 1
				}
				require.Equal(t, expected, read(t, tx).report)
			})
		}
	})

	t.Run("apply-phases", func(t *testing.T) {
		const commitRollback = `{"rejections_ns":1,"read_commands_ns":6,"execute_commands_ns":0,"receipt_ns":9,"commit_ns":13,"rollback_ns":1}`
		const zeroCommit = `{"rejections_ns":0,"read_commands_ns":0,"execute_commands_ns":0,"receipt_ns":0,"commit_ns":0}`
		const laterReadRollback = `{"rejections_ns":1,"read_commands_ns":28,"execute_commands_ns":0,"rollback_ns":1}`
		const oldConflict = `{"path":"accounts","elapsed_ns":90,"lock_wait_ns":20,"conflict":"scope"}`
		stagedFailed := `{"failure":"other",` + stagedApply[1:]
		stagedConflict := `{"conflict":"40001",` + stagedApply[1:]
		stagedZero := strings.NewReplacer(`"elapsed_ns":100`, `"elapsed_ns":70`,
			`"lock_hold_ns":50`, `"lock_hold_ns":20`, `"apply_ns":30`, `"apply_ns":0`).Replace(stagedApply)
		withoutStage := strings.Trim(applied, "[]")
		for _, tc := range []struct {
			name, attempt, phases, reached, outcome      string
			recovered, previous, incomplete, omitReached bool
		}{
			{name: "successful-empty-execution", phases: committed},
			{name: "mixed-with-old-conflict", phases: committed, previous: true},
			{name: "successful-zero-apply", attempt: stagedZero, phases: zeroCommit},
			{name: "zero-apply-on-failure", attempt: `{"failure":"other",` + stagedZero[1:], outcome: "failed", reached: "33",
				phases: `{"rejections_ns":0,"rollback_ns":0}`},
			{name: "historical-zero-apply", attempt: stagedZero, incomplete: true},
			{name: "failure-in-rejections", attempt: stagedFailed, outcome: "failed", reached: "33",
				phases: `{"rejections_ns":29,"rollback_ns":1}`},
			{name: "failure-in-first-read", attempt: stagedFailed, outcome: "failed", reached: "35",
				phases: `{"rejections_ns":1,"read_commands_ns":28,"rollback_ns":1}`},
			{name: "failure-in-execution-or-later-read", attempt: stagedFailed, outcome: "failed", reached: "39",
				phases: `{"rejections_ns":1,"read_commands_ns":6,"execute_commands_ns":22,"rollback_ns":1}`},
			{name: "failure-after-empty-execution", attempt: stagedFailed, outcome: "failed", reached: "39",
				phases: laterReadRollback},
			{name: "omitted-empty-execution-before-rollback", attempt: stagedFailed, outcome: "failed", reached: "39",
				phases: strings.Replace(laterReadRollback, `"execute_commands_ns":0,`, "", 1), incomplete: true},
			{name: "failure-in-receipt", attempt: stagedFailed, outcome: "failed", reached: "47",
				phases: `{"rejections_ns":1,"read_commands_ns":6,"execute_commands_ns":0,"receipt_ns":22,"rollback_ns":1}`},
			{name: "commit-failure-and-rollback", attempt: stagedConflict, outcome: "failed", reached: "63", phases: commitRollback},
			{name: "recovered-commit-response", attempt: stagedFailed, recovered: true, reached: "63", phases: commitRollback},
			{name: "deferred-after-commit", attempt: stagedFailed, outcome: "deferred", phases: committed},
			{name: "without-apply", attempt: stagedNoop, phases: committed, incomplete: true},
			{name: "without-staged", attempt: withoutStage, phases: committed, incomplete: true},
			{name: "legacy", attempt: strings.Replace(withoutStage, "accounts", "legacy", 1), phases: committed, incomplete: true},
			{name: "legacy-zero-apply", attempt: strings.NewReplacer("accounts", "legacy", `"apply_ns":30`, `"apply_ns":0`).
				Replace(withoutStage), incomplete: true},
			{name: "without-mask", phases: committed, omitReached: true, incomplete: true},
			{name: "mask-without-phases", reached: "31", incomplete: true},
			{name: "null-mask", phases: committed, reached: "null", incomplete: true},
			{name: "string-mask", phases: committed, reached: `"31"`, incomplete: true},
			{name: "fractional-mask", phases: committed, reached: "31.0", incomplete: true},
			{name: "wrong-mask", phases: committed, reached: "63", incomplete: true},
			{name: "unknown-mask-bit", phases: committed, reached: "95", incomplete: true},
			{name: "null", phases: `null`, incomplete: true},
			{name: "array", phases: `["rejections_ns",30]`, incomplete: true},
			{name: "empty-object", phases: `{}`, incomplete: true},
			{name: "undeclared-phase", phases: strings.TrimSuffix(committed, "}") + `,"extra_ns":0}`, incomplete: true},
			{name: "string-time", phases: strings.Replace(committed, `"read_commands_ns":6`, `"read_commands_ns":"6"`, 1), incomplete: true},
			{name: "fractional-time", phases: strings.Replace(committed, `"read_commands_ns":6`, `"read_commands_ns":6.0`, 1), incomplete: true},
			{name: "null-time", phases: strings.Replace(committed, `"execute_commands_ns":0`, `"execute_commands_ns":null`, 1), incomplete: true},
			{name: "negative-time", phases: strings.Replace(committed, `"execute_commands_ns":0,"receipt_ns":9`,
				`"execute_commands_ns":-1,"receipt_ns":10`, 1), incomplete: true},
			{name: "overflow-time", phases: strings.Replace(committed, `"execute_commands_ns":0`,
				`"execute_commands_ns":9223372036854775808`, 1), incomplete: true},
			{name: "wrong-sum", phases: strings.Replace(committed, `"commit_ns":14`, `"commit_ns":13`, 1), incomplete: true},
			{name: "missing-rejections", phases: `{"read_commands_ns":7,"execute_commands_ns":0,"receipt_ns":9,"commit_ns":14}`,
				reached: "30", incomplete: true},
			{name: "missing-read", phases: `{"rejections_ns":7,"execute_commands_ns":0,"receipt_ns":9,"commit_ns":14}`,
				reached: "29", incomplete: true},
			{name: "missing-zero-execution", phases: strings.Replace(committed, `"execute_commands_ns":0,`, "", 1),
				reached: "27", incomplete: true},
			{name: "missing-receipt", phases: `{"rejections_ns":1,"read_commands_ns":6,"execute_commands_ns":0,"commit_ns":23}`,
				reached: "23", incomplete: true},
			{name: "missing-commit-on-success", phases: `{"rejections_ns":1,"read_commands_ns":6,"execute_commands_ns":0,"receipt_ns":23}`,
				reached: "15", incomplete: true},
			{name: "no-rollback-after-commit-failure", attempt: stagedFailed, outcome: "failed", phases: committed, incomplete: true},
			{name: "rollback-on-success", phases: commitRollback, reached: "63", incomplete: true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				tx, err := r.admin.Begin(r.ctx)
				require.NoError(t, err)
				defer tx.Rollback(r.ctx)
				outcome := tc.outcome
				if outcome == "" {
					outcome = "converged"
				}
				attempt := tc.attempt
				if attempt == "" {
					attempt = stagedApply
				}
				attempt = strings.TrimSuffix(attempt, "}")
				if tc.phases != "" {
					attempt += `,"apply_phases":` + tc.phases
				}
				reached := tc.reached
				if reached == "" && tc.phases != "" && !tc.omitReached {
					reached = "31"
				}
				if reached != "" {
					attempt += `,"apply_reached":` + reached
				}
				attempt += "}"
				if tc.previous {
					attempt = oldConflict + "," + attempt
				}
				// Failed observations have no durable completion row.
				if outcome != "failed" {
					insertCompletion(t, tx, outcome)
				}
				insertObservation(t, tx, outcome, "["+attempt+"]", tc.recovered)
				expected := report{Ack: 1}
				switch outcome {
				case "converged":
					expected.Confirmed = 1
				case "failed":
					expected.Unmatched = 1
				}
				if tc.incomplete {
					expected.Incomplete = 1
				}
				require.Equal(t, expected, read(t, tx).report)
			})
		}
	})

	t.Run("duplicate-observations", func(t *testing.T) {
		tx, err := r.admin.Begin(r.ctx)
		require.NoError(t, err)
		defer tx.Rollback(r.ctx)
		insertCompletion(t, tx, "converged")
		insertObservation(t, tx, "converged", applied, false)
		insertObservation(t, tx, "converged", applied, false)
		require.Equal(t, report{Ack: 2, Unmatched: 2}, read(t, tx).report)
	})
	t.Run("outcome-mismatch", func(t *testing.T) {
		tx, err := r.admin.Begin(r.ctx)
		require.NoError(t, err)
		defer tx.Rollback(r.ctx)
		insertCompletion(t, tx, "converged")
		insertObservation(t, tx, "deferred", applied, false)
		require.Equal(t, report{Ack: 1, Unmatched: 1}, read(t, tx).report)
	})
	t.Run("post-commit-lookalike", func(t *testing.T) {
		tx, err := r.admin.Begin(r.ctx)
		require.NoError(t, err)
		defer tx.Rollback(r.ctx)
		insertCompletion(t, tx, "converged")
		require.NoError(t, tx.Commit(r.ctx))

		other, err := r.admin.Begin(r.ctx)
		require.NoError(t, err)
		defer other.Rollback(r.ctx)
		require.Equal(t, report{Ack: 1, Unmatched: 1}, read(t, other).report, "completion with no observation")
		insertObservation(t, other, "converged", applied, false)
		require.Equal(t, report{Ack: 1, Unmatched: 1}, read(t, other).report, "an observation added after commit cannot attest the ACK")
	})
}
