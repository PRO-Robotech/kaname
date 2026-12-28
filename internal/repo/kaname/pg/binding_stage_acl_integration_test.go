// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/PRO-Robotech/corelib/pgtest"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding/reconcile"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"
)

func TestBindingStageSpoolVerifierColumnGrants(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	dsn := pgtest.NewEmptyDB(t)
	ctx := t.Context()
	conn, err := pgx.Connect(ctx, dsn)
	require.NoError(t, err)
	defer conn.Close(ctx)
	tx, err := conn.Begin(ctx)
	require.NoError(t, err)
	defer tx.Rollback(ctx)

	// An isolated schema makes the verifier and runtime ordinary roles even
	// when the harness uses a superuser for its migrations.
	_, err = tx.Exec(ctx, `
		CREATE ROLE "Binding Verifier""Owner" NOLOGIN;
		CREATE ROLE binding_stage_runtime NOLOGIN;
		CREATE SCHEMA kaname AUTHORIZATION "Binding Verifier""Owner";
		SET LOCAL ROLE "Binding Verifier""Owner";
		CREATE TABLE kaname.authority_writer_protocol (id integer);
		SET LOCAL check_function_bodies=off;
		CREATE FUNCTION kaname.authority_binding_stage_sequence_prepare_v3(text,text[],jsonb,integer,integer)
		RETURNS jsonb LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp
		AS $$SELECT jsonb_agg(body ORDER BY seq) FROM pg_temp.kaname_binding_stage$$;
		GRANT USAGE ON SCHEMA kaname TO binding_stage_runtime;
		RESET ROLE;
	`)
	require.NoError(t, err)

	checkBothForms := func(name string, check func(*testing.T, string)) {
		t.Helper()
		t.Run(name, func(t *testing.T) {
			t.Run("commands", func(t *testing.T) { check(t, bindingStageSpoolSQL) })
			t.Run("empty", func(t *testing.T) { check(t, bindingStageEmptySpoolSQL) })
		})
	}
	checkBothForms("split roles", func(t *testing.T, ddl string) {
		stage, err := tx.Begin(ctx)
		require.NoError(t, err)
		defer stage.Rollback(ctx)
		_, err = stage.Exec(ctx, `SET LOCAL ROLE binding_stage_runtime`)
		require.NoError(t, err)
		_, err = stage.Exec(ctx, ddl)
		require.NoError(t, err)
		_, err = stage.Exec(ctx, `INSERT INTO pg_temp.kaname_binding_stage(seq,phase,body) VALUES(1,0,'42')`)
		require.NoError(t, err)
		var actual string
		require.NoError(t, stage.QueryRow(ctx, `SELECT kaname.authority_binding_stage_sequence_prepare_v3(NULL,NULL,NULL,NULL,NULL)::text`).Scan(&actual))
		require.Equal(t, `[42]`, actual)
		var excessive bool
		require.NoError(t, stage.QueryRow(ctx, `
			SELECT pg_catalog.has_table_privilege(r.oid,c.oid,'SELECT,INSERT,UPDATE,DELETE')
			    OR pg_catalog.has_column_privilege(r.oid,c.oid,'phase','SELECT')
			    OR pg_catalog.has_column_privilege(r.oid,c.oid,'body','SELECT WITH GRANT OPTION')
			FROM pg_catalog.pg_roles r, pg_catalog.pg_class c
			WHERE r.rolname='Binding Verifier"Owner' AND c.oid='pg_temp.kaname_binding_stage'::regclass
		`).Scan(&excessive))
		require.False(t, excessive)
	})
	t.Run("command batches and rollback", func(t *testing.T) {
		startCapture := func() pgx.Tx {
			t.Helper()
			stage, err := tx.Begin(ctx)
			require.NoError(t, err)
			t.Cleanup(func() { _ = stage.Rollback(ctx) })
			_, err = stage.Exec(ctx, `SET LOCAL ROLE binding_stage_runtime`)
			require.NoError(t, err)
			_, err = stage.Exec(ctx, bindingStageSpoolSQL)
			require.NoError(t, err)
			return stage
		}
		requireRowCount := func(stage pgx.Tx, want int) {
			t.Helper()
			var count int
			require.NoError(t, stage.QueryRow(ctx, `SELECT count(*) FROM pg_temp.kaname_binding_stage`).Scan(&count))
			require.Equal(t, want, count)
		}

		const oversizedIndex = 2*bindingStageSpoolRows + 3
		commands := make([]reconcile.BindingCommand, oversizedIndex+2)
		for i := range commands {
			kind := "record"
			if i%2 == 1 {
				kind = "delete"
			}
			commands[i] = reconcile.BindingCommand{Kind: kind, RuleFP: fmt.Sprintf("command-%d", i)}
		}
		commands[oversizedIndex].RuleFP = strings.Repeat("x", 2*bindingStageSpoolBytes)

		aborted := startCapture()
		abortedSpool := bindingStageCommandSpool{exec: aborted.Exec}
		for _, command := range commands[:bindingStageSpoolRows+1] {
			command.RuleFP = "aborted-" + command.RuleFP
			require.NoError(t, abortedSpool.emit(ctx, command))
		}
		requireRowCount(aborted, bindingStageSpoolRows)
		require.NoError(t, aborted.Rollback(ctx))

		stage := startCapture()
		requireRowCount(stage, 0)
		spool := bindingStageCommandSpool{exec: stage.Exec}
		for i, command := range commands {
			require.NoError(t, spool.emit(ctx, command))
			switch i {
			case bindingStageSpoolRows, 2 * bindingStageSpoolRows:
				requireRowCount(stage, i)
			case oversizedIndex:
				requireRowCount(stage, i+1)
			}
		}
		require.NoError(t, spool.flush(ctx))

		rows, err := stage.Query(ctx, `SELECT seq, phase, body::text FROM pg_temp.kaname_binding_stage ORDER BY seq`)
		require.NoError(t, err)
		defer rows.Close()
		for i, command := range commands {
			require.True(t, rows.Next(), "missing command %d", i+1)
			var seq int64
			var phase int32
			var body string
			require.NoError(t, rows.Scan(&seq, &phase, &body))
			require.Equal(t, int64(i+1), seq)
			require.Equal(t, int32(i%2), phase, "phase of command %d", seq)
			want, err := json.Marshal(command)
			require.NoError(t, err)
			require.JSONEq(t, string(want), body, "body of command %d", seq)
		}
		require.False(t, rows.Next(), "unexpected extra command")
		require.NoError(t, rows.Err())
	})
	checkBothForms("same owner", func(t *testing.T, ddl string) {
		stage, err := tx.Begin(ctx)
		require.NoError(t, err)
		defer stage.Rollback(ctx)
		_, err = stage.Exec(ctx, `SET LOCAL ROLE "Binding Verifier""Owner"`)
		require.NoError(t, err)
		_, err = stage.Exec(ctx, ddl)
		require.NoError(t, err)
	})
	checkBothForms("broad default grants", func(t *testing.T, ddl string) {
		stage, err := tx.Begin(ctx)
		require.NoError(t, err)
		defer stage.Rollback(ctx)
		_, err = stage.Exec(ctx, `SET LOCAL ROLE binding_stage_runtime; ALTER DEFAULT PRIVILEGES GRANT SELECT ON TABLES TO PUBLIC`)
		require.NoError(t, err)
		_, err = stage.Exec(ctx, ddl)
		var invalidGrant *pgconn.PgError
		require.ErrorAs(t, err, &invalidGrant)
		require.Equal(t, "42501", invalidGrant.Code)
		require.Equal(t, "binding stage verifier column grants differ", invalidGrant.Message)
	})
}
