// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/stretchr/testify/require"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/PRO-Robotech/kaname/internal/migrations"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/testsupport/catalogfixture"
)

func TestSelectorVerbsQueue_UpgradeKeepsPendingAndGrantsRuntime(t *testing.T) {
	if testing.Short() {
		t.Skip("нужен Postgres")
	}
	const version = 20261226170000
	ctx, admin, owner := authorityTestDB(t, migrationStage{source: migrations.FS, version: version - 1})
	db := stdlib.OpenDB(*admin.Config().ConnConfig)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	provider := stagedMigrationProvider(t, db, migrations.FS)

	_, err := admin.Exec(ctx, `
	    INSERT INTO kaname.role_selector_verbs_pending (role_id)
	    SELECT id FROM kaname.roles LIMIT 1 ON CONFLICT DO NOTHING;
	    CREATE ROLE aa_selector_runtime LOGIN NOINHERIT;
	    CREATE ROLE aa_selector_executor LOGIN NOINHERIT;
	    SELECT kaname.authority_protocol_grant_runtime('aa_selector_runtime'::regrole);
	    INSERT INTO kaname.authority_role_actor_login VALUES
	      (true,'aa_selector_runtime'::regrole,'aa_selector_runtime','aa_selector_executor'::regrole,'aa_selector_executor');
	    ALTER DEFAULT PRIVILEGES IN SCHEMA kaname GRANT SELECT,INSERT,UPDATE,DELETE ON TABLES TO aa_selector_executor;
	    ALTER DEFAULT PRIVILEGES IN SCHEMA kaname GRANT SELECT ON TABLES TO PUBLIC;
	`)
	require.NoError(t, err)
	t.Cleanup(func() {
		_, cleanupErr := admin.Exec(context.WithoutCancel(ctx), `DELETE FROM kaname.authority_role_actor_login;
		    DROP OWNED BY aa_selector_runtime,aa_selector_executor;
		    DROP ROLE aa_selector_runtime,aa_selector_executor`)
		require.NoError(t, cleanupErr)
	})
	var pending int
	require.NoError(t, admin.QueryRow(ctx, `SELECT count(*) FROM kaname.role_selector_verbs_pending`).Scan(&pending))
	require.Positive(t, pending)

	up, err := provider.UpByOne(ctx)
	require.NoError(t, err)
	require.EqualValues(t, version, up.Source.Version)
	var staged int
	require.NoError(t, admin.QueryRow(ctx, `SELECT count(*) FROM kaname.role_selector_verbs_work
	    WHERE lease_token IS NULL AND completed IS NULL`).Scan(&staged))
	require.Equal(t, pending, staged)
	var isolated bool
	require.NoError(t, admin.QueryRow(ctx, `SELECT bool_and(
	    NOT has_table_privilege('aa_selector_executor',name,'SELECT,INSERT,UPDATE,DELETE'))
	    FROM unnest(ARRAY['kaname.role_selector_verbs_work','kaname.role_selector_verbs_completion']) AS t(name)`).Scan(&isolated))
	require.True(t, isolated)

	projected, err := seed.RegrainQueuedSelectorVerbs(ctx, owner, admin, catalogfixture.Facts())
	require.NoError(t, err)
	require.Equal(t, pending, projected.Regrained)

	_, err = admin.Exec(ctx, `UPDATE kaname.role_selector_verbs_completion
	    SET finished_at = clock_timestamp() - interval '2 days'`)
	require.NoError(t, err)
	cfg := admin.Config()
	cfg.ConnConfig.RuntimeParams["role"] = "aa_selector_runtime"
	runtime, err := pgxpool.NewWithConfig(ctx, cfg)
	require.NoError(t, err)
	defer runtime.Close()
	empty, err := seed.RegrainQueuedSelectorVerbs(ctx, kanamepg.New(runtime, nil), runtime, catalogfixture.Facts())
	require.NoError(t, err)
	require.Empty(t, empty)

	var receipts int
	require.NoError(t, admin.QueryRow(ctx, `SELECT count(*) FROM kaname.role_selector_verbs_completion`).Scan(&receipts))
	require.Less(t, receipts, pending, "runtime удаляет просроченные квитанции после обновления")
}
