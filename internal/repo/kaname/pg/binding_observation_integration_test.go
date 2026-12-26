// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"testing"
	"time"

	"github.com/PRO-Robotech/kaname/internal/migrations"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/stretchr/testify/require"
)

func TestBindingObservationsUpgradeGrants(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL 16")
	}
	const version = 20261226110000
	ctx, admin, _ := authorityTestDB(t, migrationStage{source: migrations.FS, version: 20261226100000})
	db := stdlib.OpenDB(*admin.Config().ConnConfig)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	provider := stagedMigrationProvider(t, db, migrations.FS)
	_, err := admin.Exec(ctx, `
		CREATE ROLE aa_observe_runtime LOGIN NOINHERIT;
		CREATE ROLE aa_observe_executor LOGIN NOINHERIT;
		CREATE ROLE aa_observe_report NOLOGIN;
		SELECT kaname.authority_protocol_grant_runtime('aa_observe_runtime'::regrole);
		INSERT INTO kaname.authority_role_actor_login VALUES
		  (true,'aa_observe_runtime'::regrole,'aa_observe_runtime','aa_observe_executor'::regrole,'aa_observe_executor');
		ALTER DEFAULT PRIVILEGES IN SCHEMA kaname GRANT SELECT,INSERT,UPDATE,DELETE ON TABLES TO aa_observe_executor;
		ALTER DEFAULT PRIVILEGES IN SCHEMA kaname GRANT SELECT ON TABLES TO PUBLIC;
		GRANT SELECT,INSERT,UPDATE,DELETE ON kaname.binding_reconcile_work TO aa_observe_executor;
		GRANT SELECT ON kaname.binding_reconcile_completion TO PUBLIC;
		GRANT SELECT ON kaname.binding_reconcile_report TO aa_observe_report;
		CREATE TABLE kaname.aa_observe_unrelated (id int);
	`)
	require.NoError(t, err)
	t.Cleanup(func() {
		_, err := admin.Exec(context.WithoutCancel(ctx), `DELETE FROM kaname.authority_role_actor_login;
			DROP OWNED BY aa_observe_runtime,aa_observe_executor,aa_observe_report;
			DROP ROLE aa_observe_runtime,aa_observe_executor,aa_observe_report`)
		require.NoError(t, err)
	})
	cfg := admin.Config()
	cfg.ConnConfig.RuntimeParams["role"] = "aa_observe_runtime"
	runtime, err := pgxpool.NewWithConfig(ctx, cfg)
	require.NoError(t, err)
	defer runtime.Close()
	for attempt := 0; attempt < 2; attempt++ {
		up, err := provider.UpByOne(ctx)
		require.NoError(t, err)
		require.EqualValues(t, version, up.Source.Version)
		var correct bool
		require.NoError(t, admin.QueryRow(ctx, `
			SELECT bool_and(NOT has_table_privilege('aa_observe_executor',name,'SELECT,INSERT,UPDATE,DELETE'))
				AND bool_and(has_table_privilege('aa_observe_runtime',name,'SELECT')
					AND has_table_privilege('aa_observe_runtime',name,'INSERT')
					AND has_table_privilege('aa_observe_runtime',name,'DELETE'))
				AND has_table_privilege('aa_observe_report','kaname.binding_reconcile_report','SELECT')
				AND has_table_privilege('aa_observe_executor','kaname.aa_observe_unrelated','INSERT')
				AND NOT has_table_privilege('aa_observe_report','kaname.binding_reconcile_observation','SELECT')
			FROM unnest(ARRAY['kaname.binding_reconcile_observation','kaname.binding_reconcile_completion',
					'kaname.binding_reconcile_work','kaname.binding_reconcile_report']) AS t(name)
		`).Scan(&correct))
		require.True(t, correct, "remove broad defaults on worker receipts while preserving the enrolled runtime and unrelated grants")
		_, err = admin.Exec(ctx, `UPDATE kaname.binding_reconcile_schedule SET started_at=NULL WHERE kind='sweep';
			INSERT INTO kaname.binding_reconcile_observation
				(binding_id,generation,worker,claimed_at,finished_at,queued_at,outcome,recovered,attempts,
				pool_in_use,pool_capacity,pool_waits,pool_wait_ns,pool_cancelled)
			SELECT 'observation',n,'worker',now(),now()-(n-1)*interval '3 hours',now(),'converged',true,
				'[]'::jsonb,1,10,0,0,0 FROM generate_series(1,2) n`)
		require.NoError(t, err)
		require.NoError(t, runtime.QueryRow(ctx, `SELECT current_user='aa_observe_runtime'
			AND NOT has_table_privilege(current_user,'kaname.binding_reconcile_observation','UPDATE')`).Scan(&correct))
		require.True(t, correct)
		require.NoError(t, kanamepg.NewBindingWorkQueue(runtime, "worker").ScheduleSelectors(ctx, time.Minute))
		require.NoError(t, runtime.QueryRow(ctx, `SELECT count(*)=1 AND min(generation)=1
			FROM kaname.binding_reconcile_observation`).Scan(&correct))
		require.True(t, correct, "a real schedule must delete only expired evidence under the upgraded runtime grants")
		down, err := provider.Down(ctx)
		require.NoError(t, err)
		require.EqualValues(t, version, down.Source.Version)
		require.NoError(t, admin.QueryRow(ctx, `SELECT to_regclass('kaname.binding_reconcile_observation') IS NULL
			AND NOT has_table_privilege('aa_observe_executor','kaname.binding_reconcile_work','SELECT,UPDATE')`).Scan(&correct))
		require.True(t, correct)
	}
}
