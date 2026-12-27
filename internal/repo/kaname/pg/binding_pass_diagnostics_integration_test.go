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
			acknowledgeFailure(claim, seed.BindingAttemptTiming{Path: "accounts", Failure: "deadline"})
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
	acknowledgeFailure(later, seed.BindingAttemptTiming{Path: "accounts", Failure: "42501"})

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
	check := func(at string, want map[string]int) {
		t.Helper()
		for name, n := range readBindingPassDiagnostics(t, f.protocolRig, start, at) {
			require.Equal(t, want[name], n, "unexpected value for a P8 diagnostic counter")
			delete(want, name)
		}
		require.Empty(t, want, "expected P8 diagnostic counters are absent")
	}
	check(before, map[string]int{"matched": 0})
	base := map[string]int{"matched": 1, "failed_members": 1, "converged_mismatch": 1, "witnessed_mismatch": 1}
	check(at, map[string]int{
		"matched": 1, "failed_members": 1, "converged_mismatch": 1, "witnessed_mismatch": 1,
		"capacity_failure": 1, "scope_superseded": 1,
	})

	tag, err := f.admin.Exec(ctx, `DELETE FROM kaname.binding_reconcile_observation o
		USING kaname.binding_reconcile_census c
		WHERE c.pass_id=$1 AND c.binding_id=$2 AND o.binding_id=c.binding_id
		  AND o.generation=c.observed_generation AND o.outcome=c.result AND o.xmin=c.xmin`, pass.ID, f.hot)
	require.NoError(t, err)
	require.EqualValues(t, 1, tag.RowsAffected())
	// The earlier attempt of this same generation and the later attempt of
	// the newer generation still exist. Neither explains the published pass.
	base["observation_missing"] = 1
	check(at, base)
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
