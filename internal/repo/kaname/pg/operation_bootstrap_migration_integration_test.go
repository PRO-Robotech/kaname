// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/pgtest"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
)

const bootstrapMigrationOrigin = `CREATE SCHEMA kaname_bootstrap;` + bootstrapMigrationObjects

const bootstrapMigrationObjects = `
	CREATE MATERIALIZED VIEW kaname_bootstrap.database_origin AS
		SELECT pg_catalog.gen_random_uuid() AS instance_id;
	CREATE TABLE kaname_bootstrap.creation (
		singleton boolean PRIMARY KEY CHECK (singleton),
		origin uuid NOT NULL,
		provisioning_id uuid NOT NULL,
		database_oid oid NOT NULL,
		database_name name NOT NULL,
		owner_oid oid NOT NULL,
		owner_name name NOT NULL,
		installation_uid text NOT NULL,
		target_version bigint NOT NULL,
		phase text NOT NULL CHECK (phase IN ('created','started','migrated','consumed','retired')),
		operation_instance uuid,
		operation_epoch uuid,
		initializer text,
		migration_ledger text
	);
	INSERT INTO kaname_bootstrap.creation
	SELECT true, instance_id, gen_random_uuid(), d.oid, d.datname, d.datdba, current_user,
		'test-installation', 20261227070000, 'started', NULL, NULL, 'test-revision', NULL
	FROM kaname_bootstrap.database_origin CROSS JOIN pg_catalog.pg_database d
	WHERE d.datname=current_database();`

type bootstrapMigrationProof struct{ phase, instance, epoch string }

func TestOperationBootstrapMigration(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL 16 and an isolated database")
	}
	stage, previous := historicalMigrationStage(t, "_operation_execution.sql")
	require.EqualValues(t, 20261227065930, previous)
	require.EqualValues(t, 20261227070000, stage.version)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	control, err := pgx.Connect(ctx, pgtest.NewEmptyDB(t))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, control.Close(context.Background())) })
	var pgVersion int
	require.NoError(t, control.QueryRow(ctx, `SELECT current_setting('server_version_num')::int`).Scan(&pgVersion))
	require.Equal(t, 16, pgVersion/10000)
	owner := activeActiveUpgradeCreateLogin(t, ctx, control, "bootstrap_owner")
	runtime := activeActiveUpgradeCreateLogin(t, ctx, control, "bootstrap_runtime")
	r, provider := activeActiveUpgradeDatabase(t, ctx, control, owner, runtime, stage)
	_, err = provider.UpTo(ctx, previous)
	require.NoError(t, err)
	baseline := userUnblockUpgradeLedger(t, r, provider, previous)

	exec := func(t *testing.T, sql string) {
		t.Helper()
		_, err := r.admin.Exec(ctx, sql)
		require.NoError(t, err)
	}
	readPendingPair := func(t *testing.T) bootstrapMigrationProof {
		t.Helper()
		var pending bool
		var pair bootstrapMigrationProof
		require.NoError(t, r.admin.QueryRow(ctx, `SELECT response_review_pending, operation_instance::text, operation_epoch::text
			FROM ONLY kaname.delivery_protocol WHERE singleton`).Scan(&pending, &pair.instance, &pair.epoch))
		require.True(t, pending)
		return pair
	}
	up := func(t *testing.T) bootstrapMigrationProof {
		t.Helper()
		applied, err := provider.UpTo(ctx, stage.version)
		require.NoError(t, err)
		activeActiveUpgradeApplied(t, []int64{stage.version}, applied)
		return readPendingPair(t)
	}
	down := func(t *testing.T) {
		t.Helper()
		rolledBack, err := provider.Down(ctx)
		require.NoError(t, err)
		require.Equal(t, stage.version, rolledBack.Source.Version)
		require.Equal(t, baseline, userUnblockUpgradeLedger(t, r, provider, previous))
	}
	proof := func(t *testing.T) bootstrapMigrationProof {
		t.Helper()
		var p bootstrapMigrationProof
		require.NoError(t, r.admin.QueryRow(ctx, `SELECT phase, coalesce(operation_instance::text,''),
			coalesce(operation_epoch::text,'') FROM ONLY kaname_bootstrap.creation WHERE singleton`).
			Scan(&p.phase, &p.instance, &p.epoch))
		return p
	}
	trusted := func(t *testing.T, want bool) {
		t.Helper()
		var got bool
		require.NoError(t, r.admin.QueryRow(ctx, `SELECT kaname_reconcile._operation_bootstrap_origin_v1()`).Scan(&got))
		require.Equal(t, want, got)
	}

	t.Run("owner can migrate without a witness", func(t *testing.T) {
		up(t)
		trusted(t, false)
		var absent bool
		require.NoError(t, r.admin.QueryRow(ctx, `SELECT to_regnamespace('kaname_bootstrap') IS NULL`).Scan(&absent))
		require.True(t, absent)
		down(t)
	})

	t.Run("plain up cannot bind a started proof and retirement survives reapplication", func(t *testing.T) {
		// A launcher started, then died before the next transaction. An
		// independent Goose run has no reservation of that initializer.
		exec(t, bootstrapMigrationOrigin)
		exec(t, `ALTER DEFAULT PRIVILEGES IN SCHEMA kaname_reconcile GRANT EXECUTE ON FUNCTIONS TO `+
			pgx.Identifier{r.role}.Sanitize()+` WITH GRANT OPTION`)
		first := up(t)
		trusted(t, true)
		started := bootstrapMigrationProof{phase: "started"}
		require.Equal(t, started, proof(t))
		var private bool
		require.NoError(t, r.admin.QueryRow(ctx, `SELECT NOT has_function_privilege($1,
			'kaname_reconcile._operation_bootstrap_origin_v1()', 'EXECUTE')`, r.role).Scan(&private))
		require.True(t, private)
		_, err := r.runtime.Exec(ctx, `UPDATE ONLY kaname_bootstrap.creation SET phase='consumed'`)
		requireAccessDefinitionSQLState(t, err, "42501")

		// Inject a late failure, after the Down has attempted to retire the proof.
		upLedger := userUnblockUpgradeLedger(t, r, provider, stage.version)
		exec(t, `CREATE VIEW kaname.bootstrap_rollback_dependency AS SELECT * FROM kaname.operation_execution_instance`)
		_, err = provider.Down(ctx)
		require.ErrorContains(t, err, "because other objects depend on it")
		require.Equal(t, started, proof(t))
		require.Equal(t, upLedger, userUnblockUpgradeLedger(t, r, provider, stage.version))
		require.Equal(t, first, readPendingPair(t))
		exec(t, `DROP VIEW kaname.bootstrap_rollback_dependency`)

		down(t)
		require.Equal(t, bootstrapMigrationProof{phase: "retired"}, proof(t))
		second := up(t)
		require.NotEqual(t, first.instance, second.instance)
		require.NotEqual(t, first.epoch, second.epoch)
		require.Equal(t, bootstrapMigrationProof{phase: "retired"}, proof(t))
		down(t)
		exec(t, `DROP SCHEMA kaname_bootstrap CASCADE;
			ALTER DEFAULT PRIVILEGES IN SCHEMA kaname_reconcile REVOKE EXECUTE ON FUNCTIONS FROM `+pgx.Identifier{r.role}.Sanitize())
	})

	for _, tc := range []struct {
		name                  string
		mutate                string
		validCatalogAndOrigin bool
	}{
		{"created", `UPDATE ONLY kaname_bootstrap.creation SET phase='created', initializer=NULL`, true},
		{"started without an initializer", `UPDATE ONLY kaname_bootstrap.creation SET initializer=NULL`, true},
		{"previously migrated", `UPDATE ONLY kaname_bootstrap.creation SET phase='migrated',
			operation_instance=gen_random_uuid(), operation_epoch=gen_random_uuid()`, true},
		{"logical restore", `REFRESH MATERIALIZED VIEW kaname_bootstrap.database_origin`, false},
		{"database mismatch", `UPDATE ONLY kaname_bootstrap.creation SET database_oid=0`, false},
		{"no creation id", `ALTER TABLE kaname_bootstrap.creation DROP COLUMN provisioning_id`, false},
		{"invalid creation id", `UPDATE ONLY kaname_bootstrap.creation SET provisioning_id='00000000-0000-0000-0000-000000000000'`, false},
		{"old target", `UPDATE ONLY kaname_bootstrap.creation SET target_version=20261227065000`, false},
		{"unpopulated origin", `REFRESH MATERIALIZED VIEW kaname_bootstrap.database_origin WITH NO DATA`, false},
		{"same-name ordinary view", `DROP MATERIALIZED VIEW kaname_bootstrap.database_origin;
			CREATE VIEW kaname_bootstrap.database_origin AS SELECT origin AS instance_id FROM kaname_bootstrap.creation`, false},
		{"same-name materialized copy", `DROP MATERIALIZED VIEW kaname_bootstrap.database_origin;
			CREATE MATERIALIZED VIEW kaname_bootstrap.database_origin AS
			SELECT origin AS instance_id FROM kaname_bootstrap.creation`, false},
		{"update trigger", `CREATE FUNCTION kaname_bootstrap.forbid_update() RETURNS trigger LANGUAGE plpgsql AS $$
			BEGIN RAISE EXCEPTION 'untrusted witness update'; END $$;
			CREATE TRIGGER untrusted_update BEFORE UPDATE ON kaname_bootstrap.creation
			FOR EACH ROW EXECUTE FUNCTION kaname_bootstrap.forbid_update()`, false},
		{"rewrite rule", `CREATE RULE untrusted_update AS ON UPDATE TO kaname_bootstrap.creation DO INSTEAD NOTHING`, false},
		{"inheritance", `CREATE TABLE kaname_bootstrap.child () INHERITS (kaname_bootstrap.creation)`, false},
		{"generated column", `ALTER TABLE kaname_bootstrap.creation ADD COLUMN generated_length integer
			GENERATED ALWAYS AS (length(phase)) STORED`, false},
		{"foreign table grant", `GRANT UPDATE ON kaname_bootstrap.creation TO ` + pgx.Identifier{r.role}.Sanitize(), false},
		{"foreign column grant", `GRANT UPDATE (phase) ON kaname_bootstrap.creation TO ` + pgx.Identifier{r.role}.Sanitize(), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			exec(t, bootstrapMigrationOrigin)
			exec(t, tc.mutate)
			prior := proof(t)
			up(t)
			trusted(t, tc.validCatalogAndOrigin)
			require.Equal(t, prior, proof(t))
			down(t)
			if tc.validCatalogAndOrigin {
				require.Equal(t, bootstrapMigrationProof{phase: "retired"}, proof(t))
			} else {
				require.Equal(t, prior, proof(t))
			}
			exec(t, `DROP SCHEMA kaname_bootstrap CASCADE`)
		})
	}

	t.Run("same-name schema owned by a different login", func(t *testing.T) {
		setupConfig := control.Config().Copy()
		setupConfig.Database = r.admin.Config().ConnConfig.Database
		setup, err := pgx.ConnectConfig(ctx, setupConfig)
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, setup.Close(context.Background())) })
		_, err = setup.Exec(ctx, `CREATE SCHEMA kaname_bootstrap AUTHORIZATION `+pgx.Identifier{r.role}.Sanitize())
		require.NoError(t, err)
		_, err = r.runtime.Exec(ctx, bootstrapMigrationObjects)
		require.NoError(t, err)
		_, err = r.runtime.Exec(ctx, `UPDATE ONLY kaname_bootstrap.creation SET owner_name=$1`, owner.name)
		require.NoError(t, err)
		up(t)
		trusted(t, false)
		down(t)
		var phase string
		require.NoError(t, r.runtime.QueryRow(ctx, `SELECT phase FROM ONLY kaname_bootstrap.creation`).Scan(&phase))
		require.Equal(t, "started", phase)
		_, err = r.runtime.Exec(ctx, `DROP SCHEMA kaname_bootstrap CASCADE`)
		require.NoError(t, err)
	})
}
