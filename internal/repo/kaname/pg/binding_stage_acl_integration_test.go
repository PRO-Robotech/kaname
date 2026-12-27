// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"testing"

	"github.com/PRO-Robotech/corelib/pgtest"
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

	t.Run("split roles", func(t *testing.T) {
		stage, err := tx.Begin(ctx)
		require.NoError(t, err)
		defer stage.Rollback(ctx)
		_, err = stage.Exec(ctx, `SET LOCAL ROLE binding_stage_runtime`)
		require.NoError(t, err)
		_, err = stage.Exec(ctx, bindingStageSpoolSQL)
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
	t.Run("same owner", func(t *testing.T) {
		stage, err := tx.Begin(ctx)
		require.NoError(t, err)
		defer stage.Rollback(ctx)
		_, err = stage.Exec(ctx, `SET LOCAL ROLE "Binding Verifier""Owner"`)
		require.NoError(t, err)
		_, err = stage.Exec(ctx, bindingStageSpoolSQL)
		require.NoError(t, err)
	})
	t.Run("broad default grants", func(t *testing.T) {
		stage, err := tx.Begin(ctx)
		require.NoError(t, err)
		defer stage.Rollback(ctx)
		_, err = stage.Exec(ctx, `SET LOCAL ROLE binding_stage_runtime; ALTER DEFAULT PRIVILEGES GRANT SELECT ON TABLES TO PUBLIC`)
		require.NoError(t, err)
		_, err = stage.Exec(ctx, bindingStageSpoolSQL)
		var invalidGrant *pgconn.PgError
		require.ErrorAs(t, err, &invalidGrant)
		require.Equal(t, "42501", invalidGrant.Code)
		require.Equal(t, "binding stage verifier column grants differ", invalidGrant.Message)
	})
}
