// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
)

func TestBindingRestoredP8Obligations(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL 16")
	}
	r := writerProtocolRig(t)
	ctx := r.ctx
	var version int
	require.NoError(t, r.admin.QueryRow(ctx,
		"SELECT current_setting('server_version_num')::int / 10000").Scan(&version))
	require.Equal(t, 16, version)
	binding := stageBinding(t, r, r.a, true)
	stageBinding(t, r, r.b, false)

	fixture := func(name string) string {
		t.Helper()
		sql, err := os.ReadFile("../../../../operator/test/kind/pg-restore-p8-" + name + ".sql")
		require.NoError(t, err)
		return string(sql)
	}
	observe, check, cleanup := fixture("observe"), fixture("check"), fixture("cleanup")
	read := func(q interface {
		QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
	}) string {
		t.Helper()
		var result string
		require.NoError(t, q.QueryRow(ctx, check).Scan(&result))
		return result
	}
	publish := func(q *kanamepg.BindingWorkQueue, pass seed.BindingPass) {
		t.Helper()
		finishBindingSchedulePass(t, ctx, q, pass)
		report, done, err := q.ReadBindingPass(ctx, pass)
		require.NoError(t, err)
		require.True(t, done && report.Executed)
	}
	old := kanamepg.NewBindingWorkQueue(r.runtime, "source-api").ForRelease("source")
	previous, err := old.StartBindingPass(ctx, "startup", time.Hour)
	require.NoError(t, err)
	require.GreaterOrEqual(t, previous.Size, 2)
	publish(old, previous)

	_, err = r.admin.Exec(ctx, observe)
	require.NoError(t, err)
	t.Cleanup(func() {
		_, err := r.admin.Exec(context.WithoutCancel(ctx), cleanup)
		require.NoError(t, err)
	})
	require.JSONEq(t, `{"status":"pending"}`, read(r.admin), "a past P8 must not count")
	var observerVisible bool
	require.NoError(t, r.runtime.QueryRow(ctx, `SELECT has_schema_privilege(n.oid,'USAGE')
		FROM pg_namespace n WHERE n.nspname='kind_restore_p8'`).Scan(&observerVisible))
	require.False(t, observerVisible, "the fixture must leave runtime without access to its schema")

	worker := kanamepg.NewBindingWorkQueue(r.runtime, "restored-api").ForRelease("restored")
	require.NoError(t, worker.RequestBinding(ctx, binding, 10001))
	require.JSONEq(t, `{"status":"pending"}`, read(r.admin), "ordinary enqueues must not select a P8")
	pass, err := worker.StartBindingPass(ctx, "startup", time.Hour)
	require.NoError(t, err)
	require.NotEqual(t, previous.ID, pass.ID)
	require.JSONEq(t, `{"status":"pending"}`, read(r.admin), "a plan alone is not sufficient")
	require.NoError(t, worker.RequestBinding(ctx, binding, 10002))
	publish(worker, pass)

	var matches bool
	require.NoError(t, r.admin.QueryRow(ctx, `SELECT p.pass_id=$1 AND p.restored_pass_id=$2
		AND (p.expected->>$3)::bigint=c.generation AND c.generation<c.observed_generation
		FROM kind_restore_p8.plan p JOIN kaname.binding_reconcile_census c USING(pass_id)
		WHERE singleton AND c.binding_id=$3`, pass.ID, previous.ID, string(binding)).Scan(&matches))
	require.True(t, matches, "a coalesced ACK must cover the exact independently observed generation")
	got := read(r.admin)
	require.JSONEq(t, fmt.Sprintf(`{"status":"verified","controls":6,"expected":%[1]d,
		"planned":%[1]d,"converged":%[1]d,"witnessed":%[1]d,"failed":0,"deferred":0}`, pass.Size), got)

	next := kanamepg.NewBindingWorkQueue(r.runtime, "replacement-api").ForRelease("replacement")
	later, err := next.StartBindingPass(ctx, "startup", time.Hour)
	require.NoError(t, err)
	require.NotEqual(t, pass.ID, later.ID)
	publish(next, later)
	require.JSONEq(t, got, read(r.admin))

	for _, tc := range []struct {
		name string
		sql  string
	}{
		{"self-consistent smaller pass", `WITH removed AS (
			DELETE FROM kaname.binding_reconcile_census
			WHERE (pass_id,binding_id)=($1,$2) RETURNING binding_id
		)
		UPDATE kaname.binding_reconcile_report SET
			expected=expected-1,examined=examined-1,converged=converged-1,witnessed=witnessed-1,
			fingerprint=(SELECT encode(sha256(convert_to(json_agg(binding_id ORDER BY binding_id)::text,'UTF8')),'hex')
				FROM kaname.binding_reconcile_census
				WHERE pass_id=$1 AND binding_id NOT IN (SELECT binding_id FROM removed))
		WHERE pass_id=$1`},
		{"wrong planned generation", `UPDATE kaname.binding_reconcile_census
			SET generation=generation-1 WHERE (pass_id,binding_id)=($1,$2)`},
		{"missing receipt", `DELETE FROM kaname.binding_reconcile_completion a
			USING kaname.binding_reconcile_census c WHERE (c.pass_id,c.binding_id)=($1,$2)
			AND (a.binding_id,a.generation)=(c.binding_id,c.observed_generation)`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tx, err := r.admin.Begin(ctx)
			require.NoError(t, err)
			defer tx.Rollback(ctx)
			tag, err := tx.Exec(ctx, tc.sql, pass.ID, string(binding))
			require.NoError(t, err)
			require.EqualValues(t, 1, tag.RowsAffected())
			require.Contains(t, read(tx), `"status": "invalid"`)
		})
	}
	require.JSONEq(t, got, read(r.admin))
	_, err = r.admin.Exec(ctx, cleanup)
	require.NoError(t, err)
	var removed bool
	require.NoError(t, r.admin.QueryRow(ctx, `SELECT to_regnamespace('kind_restore_p8') IS NULL
		AND NOT EXISTS (SELECT FROM pg_trigger
			WHERE tgrelid='kaname.binding_reconcile_work'::regclass AND tgname='kind_restore_p8')`).Scan(&removed))
	require.True(t, removed)
}
