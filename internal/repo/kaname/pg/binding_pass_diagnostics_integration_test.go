// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"encoding/json"
	"errors"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
)

func TestBindingPassDiagnosticsMatchPublishedAcknowledgement(t *testing.T) {
	f := newBindingCooldownFixture(t)
	ctx := f.ctx
	var start int64
	require.NoError(t, f.runtime.QueryRow(ctx,
		`SELECT floor(extract(epoch FROM statement_timestamp()))::bigint`).Scan(&start))
	pass, err := f.first.StartBindingPass(ctx, "startup", time.Hour)
	require.NoError(t, err)
	require.Equal(t, 2, pass.Size)

	// The observed generation can differ from the generation planned by P8.
	require.NoError(t, f.first.RequestBinding(ctx, f.hot, 70))
	engine := bindingStageEngine(t, f.protocolRig, nil)
	acknowledgeFailure := func(claim seed.BindingClaim, attempts ...seed.BindingAttemptTiming) {
		t.Helper()
		claim.Observation = &seed.BindingObservation{Attempts: attempts}
		outcome, err := f.first.AcknowledgeBinding(ctx, claim, seed.BindingConvergeOutcomeFailed)
		require.NoError(t, err)
		require.Equal(t, seed.BindingConvergeOutcomeFailed, outcome)
	}
	snapshot := func(stage string) seed.BindingAttemptTiming {
		return seed.BindingAttemptTiming{Path: "global", Conflict: "snapshot", ConflictStage: stage}
	}
	snapshotRetries := []seed.BindingAttemptTiming{
		snapshot("snapshot_capture"),
		{Path: "global", Conflict: "clock"},
		snapshot(""),
	}
	exhaustedSnapshot := func(stage string) []seed.BindingAttemptTiming {
		return append(snapshotRetries, snapshot(stage))
	}
	releaseBackoff := func() {
		t.Helper()
		tag, err := f.admin.Exec(ctx, `UPDATE kaname.binding_reconcile_work
			SET available_at=statement_timestamp() WHERE binding_id=$1`, f.hot)
		require.NoError(t, err)
		require.EqualValues(t, 1, tag.RowsAffected())
	}

	var firstFailure seed.BindingClaim
	for range pass.Size {
		claim := f.claim(t, f.first, time.Minute)
		require.True(t, claim.Pass == pass.ID, "P8 claim must belong to the planned pass")
		if claim.ID == f.hot {
			firstFailure = claim
			acknowledgeFailure(claim, exhaustedSnapshot("epoch_lock")...)
			continue
		}
		require.True(t, claim.ID == f.cold, "only the two planned bindings should be claimed")
		require.NoError(t, engine.ConvergeBinding(seed.WithBindingClaim(ctx, claim), f.cold))
		verificationFinishClaim(t, f.protocolRig, f.first, claim)
	}
	require.NotZero(t, firstFailure.Generation)
	releaseBackoff()
	terminal := f.claim(t, f.first, time.Minute)
	require.True(t, terminal.ID == f.hot && terminal.Pass == pass.ID)
	require.Equal(t, firstFailure.Generation, terminal.Generation)
	acknowledgeFailure(terminal, seed.BindingAttemptTiming{Path: "accounts", Conflict: "scope"},
		seed.BindingAttemptTiming{Path: "global", Failure: "54000"})

	result, done, err := f.peer.ReadBindingPass(ctx, pass)
	require.NoError(t, err)
	require.True(t, done && result.Executed)
	require.Equal(t, 2, result.BindingsExamined)
	require.Equal(t, 1, result.BindingsFailed)
	require.Equal(t, 1, result.BindingsReconciled)

	// Add another real ACK for the same binding after the pass has published.
	require.NoError(t, f.peer.RequestBinding(ctx, f.hot, 71))
	releaseBackoff()
	later := f.claim(t, f.first, time.Minute)
	require.True(t, later.ID == f.hot && later.Pass == "")
	require.Equal(t, terminal.Generation+1, later.Generation)
	acknowledgeFailure(later, exhaustedSnapshot("rebase_project_v1")...)

	var before, at string
	var hasExactACK bool
	require.NoError(t, f.admin.QueryRow(ctx, `
		SELECT extract(epoch FROM r.finished_at-interval '1 microsecond')::text,
		       extract(epoch FROM r.finished_at)::text,
		       c.generation+1=c.observed_generation AND EXISTS (
		           SELECT FROM kaname.binding_reconcile_observation o
		           WHERE o.binding_id=c.binding_id AND o.generation=c.observed_generation
		             AND o.outcome=c.result AND o.xmin=c.xmin)
		FROM kaname.binding_reconcile_report r JOIN kaname.binding_reconcile_census c USING (pass_id)
		WHERE c.pass_id=$1 AND c.binding_id=$2 AND c.result='failed'`, pass.ID, f.hot).Scan(&before, &at, &hasExactACK))
	require.True(t, hasExactACK, "the terminal ACK must prove the exact observed generation")
	check := func(t *testing.T, at string, want map[string]int) {
		t.Helper()
		for name, n := range readBindingPassDiagnostics(t, f.protocolRig, start, at) {
			require.Equal(t, want[name], n, "unexpected value for P8 counter %s", name)
			delete(want, name)
		}
		require.Empty(t, want, "expected P8 diagnostic counters are absent")
	}
	checkFailed := func(t *testing.T, extra ...string) {
		t.Helper()
		want := map[string]int{"matched": 1, "failed_members": 1, "converged_mismatch": 1, "witnessed_mismatch": 1}
		for _, name := range extra {
			want[name]++
		}
		check(t, at, want)
	}
	check(t, before, map[string]int{"matched": 0})
	checkFailed(t, "capacity_failure", "scope_superseded")

	tag, err := f.admin.Exec(ctx, `DELETE FROM kaname.binding_reconcile_observation o
		USING kaname.binding_reconcile_census c
		WHERE c.pass_id=$1 AND c.binding_id=$2 AND o.binding_id=c.binding_id
		  AND o.generation=c.observed_generation AND o.outcome=c.result AND o.xmin=c.xmin`, pass.ID, f.hot)
	require.NoError(t, err)
	require.EqualValues(t, 1, tag.RowsAffected())
	// The earlier attempt of this same generation and the later attempt of
	// the newer generation still exist. Neither explains the published pass.
	var otherStages []string
	require.NoError(t, f.admin.QueryRow(ctx, `
		SELECT array_agg(attempts->-1->>'conflict_stage' ORDER BY generation)
		FROM kaname.binding_reconcile_observation
		WHERE binding_id=$1 AND outcome='failed'`, f.hot).Scan(&otherStages))
	require.Equal(t, []string{"epoch_lock", "rebase_project_v1"}, otherStages)
	checkFailed(t, "observation_missing")

	known := exhaustedSnapshot("epoch_recheck")
	local := func(stage string) []seed.BindingAttemptTiming {
		return []seed.BindingAttemptTiming{
			{Path: "accounts", Conflict: "40001"},
			{Path: "accounts", Conflict: "snapshot"},
			{Path: "accounts", Conflict: "snapshot", ConflictStage: stage},
		}
	}
	withEarlierFailure := exhaustedSnapshot("epoch_recheck")
	withEarlierFailure[1] = seed.BindingAttemptTiming{Path: "global", Failure: "deadline"}
	withoutTerminalSnapshot := exhaustedSnapshot("epoch_recheck")
	withoutTerminalSnapshot[3].Conflict = "clock"
	ambiguousAttempt := exhaustedSnapshot("epoch_recheck")
	ambiguousAttempt[3].Failure = "54000"
	for _, tc := range []struct {
		name      string
		attempts  []seed.BindingAttemptTiming
		recovered bool
		copies    int
		want      []string
	}{
		{name: "known stage", attempts: known,
			want: []string{"snapshot_conflict", "retry_exhausted", "snapshot_stage_epoch_recheck"}},
		{name: "missing stage", attempts: exhaustedSnapshot(""),
			want: []string{"snapshot_conflict", "retry_exhausted", "snapshot_stage_unknown"}},
		{name: "unrecognized stage", attempts: exhaustedSnapshot("future_stage"),
			want: []string{"snapshot_conflict", "retry_exhausted", "snapshot_stage_unknown"}},
		{name: "three local attempts with typed exhaustion", attempts: local("epoch_lock"),
			want: []string{"snapshot_conflict", "retry_exhausted", "snapshot_stage_epoch_lock"}},
		{name: "three attempts without proof", attempts: local(""),
			want: []string{"snapshot_conflict", "retry_stop_unknown"}},
		{name: "three attempts with unrecognized stage", attempts: local("future_stage"),
			want: []string{"snapshot_conflict", "retry_stop_unknown"}},
		{name: "three attempts with only a stale stage", attempts: snapshotRetries,
			want: []string{"snapshot_conflict", "retry_stop_unknown"}},
		{name: "earlier failure", attempts: withEarlierFailure,
			want: []string{"snapshot_conflict", "retry_stop_unknown"}},
		{name: "different terminal conflict", attempts: withoutTerminalSnapshot,
			want: []string{"clock_conflict", "retry_exhausted"}},
		{name: "ambiguous attempt", attempts: ambiguousAttempt, want: []string{"attempt_ambiguous"}},
		{name: "recovered acknowledgement", attempts: known, recovered: true, want: []string{"attempt_ambiguous"}},
		{name: "ambiguous acknowledgement", attempts: known, copies: 2, want: []string{"observation_ambiguous"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			payload, err := json.Marshal(tc.attempts)
			require.NoError(t, err)
			copies := max(tc.copies, 1)
			// Vary the exact evidence on the same disposable report. The
			// census and new observation share an xmin as in a real ACK.
			// Observations from preceding transactions are still present.
			tag, err := f.admin.Exec(ctx, `
				WITH member AS (
					UPDATE kaname.binding_reconcile_census SET result=result
					WHERE pass_id=$1 AND binding_id=$2 AND result='failed'
					RETURNING binding_id, observed_generation, result
				)
				INSERT INTO kaname.binding_reconcile_observation
					(binding_id,generation,worker,claimed_at,queued_at,outcome,recovered,attempts,
					 pool_in_use,pool_capacity,pool_waits,pool_wait_ns,pool_cancelled)
				SELECT binding_id,observed_generation,'p8-diagnostic-test',now(),now(),result,$3::boolean,$4::jsonb,0,1,0,0,0
				FROM member CROSS JOIN generate_series(1,$5::integer)`,
				pass.ID, f.hot, tc.recovered, payload, copies)
			require.NoError(t, err)
			require.EqualValues(t, copies, tag.RowsAffected())
			checkFailed(t, tc.want...)
		})
	}
}

func readBindingPassDiagnostics(t *testing.T, r protocolRig, start int64, at string) map[string]int {
	t.Helper()
	const render = `
import importlib.util
import json
import sys

spec = importlib.util.spec_from_file_location("binding_pass_failures", sys.argv[1])
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
print(json.dumps(sorted(module.SQL_COUNTS)))
print(module.SQL.format(start=int(sys.argv[2]), at=float(sys.argv[3])))
`
	command := exec.CommandContext(r.ctx, "python3", "-I", "-B", "-c", render,
		"../../../../operator/test/kind/binding-pass-failures.py", strconv.FormatInt(start, 10), at)
	rendered, err := command.Output()
	require.NoError(t, err, "rendering P8 diagnostics SQL requires local python3")
	header, sql, ok := strings.Cut(string(rendered), "\n")
	var keys []string
	if !ok || json.Unmarshal([]byte(header), &keys) != nil || len(keys) == 0 {
		t.Fatal("P8 diagnostics SQL has no count field contract")
	}

	conn, err := r.admin.Acquire(r.ctx)
	require.NoError(t, err)
	defer conn.Release()
	results, err := conn.Conn().PgConn().Exec(r.ctx, sql).ReadAll()
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) {
			t.Fatalf("P8 diagnostics SQL failed with SQLSTATE %s", pgErr.Code)
		}
		t.Fatal("P8 diagnostics SQL failed")
	}
	if len(results) != 3 || len(results[1].Rows) != 1 || len(results[1].Rows[0]) != 1 {
		t.Fatal("P8 diagnostics SQL did not return one count object")
	}
	var counts map[string]int
	if err := json.Unmarshal(results[1].Rows[0][0], &counts); err != nil || len(counts) != len(keys) {
		t.Fatal("P8 diagnostics SQL did not return integer counters")
	}
	for _, name := range keys {
		if n, ok := counts[name]; !ok || n < 0 {
			t.Fatal("P8 diagnostics SQL returned unexpected counter fields")
		}
	}
	return counts
}
