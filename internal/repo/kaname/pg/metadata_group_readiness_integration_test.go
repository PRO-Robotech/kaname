// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/PRO-Robotech/kaname/internal/migrations"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/testsupport/migrationsteps"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/stretchr/testify/require"
)

func TestGroupMetadataReadinessRejectsChangedRoutinesAndPartialFacades(t *testing.T) {
	t.Run("current verifier", verifyCurrentGroupMetadataRoutines)
	t.Run("registry downgrade", verifyGroupMetadataDowngrade)
}

func verifyCurrentGroupMetadataRoutines(t *testing.T) {
	r := writerProtocolRig(t)
	full, _ := fullContractActivate(t, r)
	factory, err := kanamepg.NewMetadataMutationWriters(r.ctx, full, r.bundle)
	require.NoError(t, err)
	ports, err := factory.WithInstalledGroupAccessLabels(r.ctx)
	require.NoError(t, err)
	require.NotNil(t, ports)

	// Если клиент вызовет изменённое тело до проверки pg_proc, PostgreSQL вернёт
	// исключение. Отказ по отпечатку должен происходить до выполнения обеих функций.
	for _, signature := range []string{
		"kaname.authority_metadata_group_access_label_ready_v1()",
		"kaname.authority_metadata_group_access_label_ready_v2()",
		"kaname.authority_metadata_group_access_label_ready_v3()",
		"kaname.authority_metadata_group_access_label_ready_v4()",
		"kaname.authority_metadata_group_access_label_ready_v5()",
		"kaname._authority_metadata_group_exports_v1(oid,boolean)",
	} {
		t.Run(signature, func(t *testing.T) {
			var original, changed string
			require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT pg_get_functiondef(p.oid),
				replace(pg_get_functiondef(p.oid),p.prosrc,$2) FROM pg_catalog.pg_proc p WHERE p.oid=$1::regprocedure`,
				signature, "BEGIN RAISE EXCEPTION 'readiness canary invoked' USING ERRCODE='55000'; END;").Scan(&original, &changed))
			require.NotEqual(t, original, changed)
			_, err := r.admin.Exec(r.ctx, changed)
			require.NoError(t, err)
			t.Cleanup(func() {
				_, err := r.admin.Exec(r.ctx, original)
				require.NoError(t, err)
			})
			ports, err := factory.WithInstalledGroupAccessLabels(r.ctx)
			require.Nil(t, ports)
			require.ErrorIs(t, err, kaname.ErrSemanticIdentityUnavailable)
			var serverErr *pgconn.PgError
			require.False(t, errors.As(err, &serverErr), "изменённое тело было вызвано до проверки")
		})
	}
}

func verifyGroupMetadataDowngrade(t *testing.T) {
	// RegistryTip ends before the account ID migration. Check that the
	// original SQL was ready, while this binary refuses its old fingerprints.
	source := migrationsteps.FS(t)
	r := writerProtocolRig(t, migrationStage{source: source})
	full, _ := fullContractActivate(t, r)
	factory, err := kanamepg.NewMetadataMutationWriters(r.ctx, full, r.bundle)
	require.NoError(t, err)
	var ready bool
	require.NoError(t, r.runtime.QueryRow(r.ctx,
		"SELECT kaname.authority_metadata_group_access_label_ready_v2()").Scan(&ready))
	require.True(t, ready)
	ports, err := factory.WithInstalledGroupAccessLabels(r.ctx)
	require.ErrorIs(t, err, kaname.ErrSemanticIdentityUnavailable)
	require.Nil(t, ports)

	// Настоящий Down возвращает все шесть фасадов к закрытому ABI 07000.
	// Для каждой частичной выдачи проверяем запуск с тем же обычным LOGIN.
	db := stdlib.OpenDB(*r.admin.Config().ConnConfig)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	provider := stagedMigrationProvider(t, db, source)
	latest, err := provider.GetDBVersion(r.ctx)
	require.NoError(t, err)
	_, err = provider.DownTo(r.ctx, 20261128007000)
	require.NoError(t, err)
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(r.ctx), 30*time.Second)
		defer cancel()
		_, err := provider.UpTo(cleanup, latest)
		require.NoError(t, err)
	})
	ports, err = factory.WithInstalledGroupAccessLabels(r.ctx)
	require.NoError(t, err)
	require.Nil(t, ports)

	role := pgx.Identifier{r.role}.Sanitize()
	for _, signature := range []string{
		"kaname.authority_metadata_group_prepare_v1(text,text,text,jsonb,jsonb,text,text,jsonb,text[],integer,integer,integer)",
		"kaname.authority_metadata_group_retention_inputs_v1(jsonb,boolean,text,text,integer,integer,integer)",
		"kaname.authority_metadata_group_reserve_v1(jsonb,text,text,text,integer,integer,integer)",
		"kaname.authority_metadata_group_ordinary_reserve_v1(text,text,text,jsonb,jsonb,text,text,text,integer,integer,integer)",
		"kaname.authority_metadata_group_accept_v1(text,text,integer,integer,integer)",
		"kaname.authority_metadata_group_write_v1(text)",
	} {
		t.Run(signature, func(t *testing.T) {
			_, err := r.admin.Exec(r.ctx, "GRANT EXECUTE ON FUNCTION "+signature+" TO "+role)
			require.NoError(t, err)
			t.Cleanup(func() {
				_, err := r.admin.Exec(r.ctx, "REVOKE EXECUTE ON FUNCTION "+signature+" FROM "+role)
				require.NoError(t, err)
			})
			ports, err := factory.WithInstalledGroupAccessLabels(r.ctx)
			require.ErrorIs(t, err, kaname.ErrSemanticIdentityUnavailable)
			require.Nil(t, ports)
		})
	}
}

func TestFullGroupReadinessVerifiesGen1Guard(t *testing.T) {
	r := writerProtocolRig(t)
	full, _ := fullContractActivate(t, r)
	factory, err := kanamepg.NewMetadataMutationWriters(r.ctx, full, r.bundle)
	require.NoError(t, err)
	ready := func(t *testing.T) {
		t.Helper()
		ports, err := factory.WithInstalledGroupAccessLabels(r.ctx)
		require.NoError(t, err)
		require.NotNil(t, ports)
	}
	ready(t)

	const trigger = `CREATE OR REPLACE TRIGGER group_gen1_metadata_grant AFTER UPDATE ON kaname.groups
		FOR EACH ROW WHEN (OLD.labels IS DISTINCT FROM NEW.labels)
		EXECUTE FUNCTION kaname._authority_group_gen1_label_guard_v1()`
	const operation = "kaname.operation_track_instance()"
	const installOperation = "CREATE OR REPLACE TRIGGER operation_instance_changed AFTER INSERT OR DELETE OR UPDATE OF "
	const onGroup = " ON kaname.groups FOR EACH ROW EXECUTE FUNCTION " + operation + "; "
	const always = "ALTER TABLE kaname.groups ENABLE ALWAYS TRIGGER operation_instance_changed"
	const restoreOperation = installOperation + "id" + onGroup + always
	var originalOperation string
	require.NoError(t, r.admin.QueryRow(r.ctx, "SELECT pg_get_functiondef($1::regprocedure)", operation).Scan(&originalOperation))
	const fence = "kaname.account_scope_requires_active()"
	const installFence = "CREATE OR REPLACE TRIGGER account_scope_requires_active AFTER INSERT OR UPDATE OR DELETE ON kaname.groups FOR EACH ROW EXECUTE FUNCTION " + fence
	var originalFence string
	require.NoError(t, r.admin.QueryRow(r.ctx, "SELECT pg_get_functiondef($1::regprocedure)", fence).Scan(&originalFence))
	const pageUpdate = `CREATE TRIGGER page_changes_update AFTER UPDATE ON kaname.groups
		REFERENCING OLD TABLE AS old_page_rows NEW TABLE AS new_page_rows
		FOR EACH STATEMENT EXECUTE FUNCTION kaname_history.queue_page_changes()`
	const enablePageUpdate = "ALTER TABLE kaname.groups ENABLE ALWAYS TRIGGER page_changes_update"
	const dropPageUpdate = "DROP TRIGGER page_changes_update ON kaname.groups"
	const hidePageProbe = "ALTER FUNCTION kaname.authority_metadata_group_access_label_ready_v5() RENAME TO authority_metadata_group_access_label_ready_v5_test"
	const restorePageProbe = "ALTER FUNCTION kaname.authority_metadata_group_access_label_ready_v5_test() RENAME TO authority_metadata_group_access_label_ready_v5"
	const guard = "kaname._authority_group_gen1_label_guard_v1()"
	var original string
	require.NoError(t, r.admin.QueryRow(r.ctx, "SELECT pg_get_functiondef($1::regprocedure)", guard).Scan(&original))
	cases := []struct {
		name, alter, restore string
	}{
		{"suspension missing", "DROP TRIGGER account_scope_requires_active ON kaname.groups", installFence},
		{"suspension disabled", "ALTER TABLE kaname.groups DISABLE TRIGGER account_scope_requires_active", "ALTER TABLE kaname.groups ENABLE TRIGGER account_scope_requires_active"},
		{"suspension update only", "CREATE OR REPLACE TRIGGER account_scope_requires_active AFTER UPDATE ON kaname.groups FOR EACH ROW EXECUTE FUNCTION " + fence, installFence},
		{"suspension body", "CREATE OR REPLACE FUNCTION " + fence + ` RETURNS trigger LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$ BEGIN RETURN NULL; END; $$`, originalFence},
		{"suspension ACL", "GRANT EXECUTE ON FUNCTION " + fence + " TO PUBLIC", "REVOKE EXECUTE ON FUNCTION " + fence + " FROM PUBLIC"},
		{"operation disabled", "ALTER TABLE kaname.groups DISABLE TRIGGER operation_instance_changed", always},
		{"operation not always", "ALTER TABLE kaname.groups ENABLE TRIGGER operation_instance_changed", always},
		{"operation missing", "DROP TRIGGER operation_instance_changed ON kaname.groups", restoreOperation},
		{"operation column", installOperation + "labels" + onGroup + always, restoreOperation},
		{"operation truncate disabled", "ALTER TABLE kaname.groups DISABLE TRIGGER operation_instance_truncated",
			"ALTER TABLE kaname.groups ENABLE ALWAYS TRIGGER operation_instance_truncated"},
		{"operation body", "CREATE OR REPLACE FUNCTION " + operation + ` RETURNS trigger LANGUAGE plpgsql VOLATILE
			SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$ BEGIN RETURN NULL; END; $$`, originalOperation},
		{"disabled", "ALTER TABLE kaname.groups DISABLE TRIGGER group_gen1_metadata_grant",
			"ALTER TABLE kaname.groups ENABLE TRIGGER group_gen1_metadata_grant"},
		{"replica", "ALTER TABLE kaname.groups ENABLE REPLICA TRIGGER group_gen1_metadata_grant",
			"ALTER TABLE kaname.groups ENABLE TRIGGER group_gen1_metadata_grant"},
		{"removed", "DROP TRIGGER group_gen1_metadata_grant ON kaname.groups", trigger},
		{"predicate", `CREATE OR REPLACE TRIGGER group_gen1_metadata_grant AFTER UPDATE ON kaname.groups
			FOR EACH ROW WHEN (OLD.description IS DISTINCT FROM NEW.description) EXECUTE FUNCTION ` + guard, trigger},
		{"replacement", `CREATE OR REPLACE TRIGGER group_gen1_metadata_grant AFTER UPDATE ON kaname.groups
			FOR EACH ROW WHEN (OLD.labels IS DISTINCT FROM NEW.labels)
			EXECUTE FUNCTION pg_catalog.suppress_redundant_updates_trigger()`, trigger},
		{"body", `CREATE OR REPLACE FUNCTION ` + guard + ` RETURNS trigger LANGUAGE plpgsql VOLATILE
			SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$ BEGIN RETURN NULL; END; $$`, original},
		{"page revisions trigger missing", dropPageUpdate, pageUpdate + "; " + enablePageUpdate},
		{"page revisions trigger disabled", "ALTER TABLE kaname.groups DISABLE TRIGGER page_changes_update", enablePageUpdate},
		{"page revisions flush disabled", "ALTER TABLE kaname_history.page_changes DISABLE TRIGGER page_changes_flush",
			"ALTER TABLE kaname_history.page_changes ENABLE ALWAYS TRIGGER page_changes_flush"},
		{"page revisions queue ACL", "GRANT EXECUTE ON FUNCTION kaname_history.queue_page_changes() TO PUBLIC",
			"REVOKE EXECUTE ON FUNCTION kaname_history.queue_page_changes() FROM PUBLIC"},
		{"page revisions probe and update trigger missing", dropPageUpdate + "; " + hidePageProbe,
			restorePageProbe + "; " + pageUpdate + "; " + enablePageUpdate},
		{"unknown update trigger", `CREATE TRIGGER unexpected_group_update BEFORE UPDATE ON kaname.groups
			FOR EACH ROW EXECUTE FUNCTION pg_catalog.suppress_redundant_updates_trigger()`,
			"DROP TRIGGER unexpected_group_update ON kaname.groups"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := r.admin.Exec(r.ctx, tc.alter)
			require.NoError(t, err)
			t.Cleanup(func() {
				_, err := r.admin.Exec(r.ctx, tc.restore)
				require.NoError(t, err)
			})
			ports, err := factory.WithInstalledGroupAccessLabels(r.ctx)
			require.ErrorIs(t, err, kaname.ErrSemanticIdentityUnavailable)
			require.Nil(t, ports)
		})
	}
	t.Run("without original direct grant", func(t *testing.T) {
		const acl = " ON FUNCTION kaname.authority_metadata_group_access_label_ready_v1() "
		role := pgx.Identifier{r.role}.Sanitize()
		_, err := r.admin.Exec(r.ctx, "REVOKE EXECUTE"+acl+"FROM "+role)
		require.NoError(t, err)
		t.Cleanup(func() {
			_, err := r.admin.Exec(r.ctx, "GRANT EXECUTE"+acl+"TO "+role)
			require.NoError(t, err)
		})
		var enabled bool
		require.NoError(t, r.runtime.QueryRow(r.ctx,
			"SELECT kaname.authority_metadata_group_access_label_ready_v5()").Scan(&enabled))
		require.False(t, enabled)
	})
	ready(t)

	t.Run("preceding schema", func(t *testing.T) {
		db := stdlib.OpenDB(*r.admin.Config().ConnConfig)
		t.Cleanup(func() { require.NoError(t, db.Close()) })
		provider := stagedMigrationProvider(t, db, migrations.FS)
		version, err := provider.GetDBVersion(r.ctx)
		require.NoError(t, err)
		restoreStagedMigrationAtCleanup(t, provider, version)
		_, err = provider.DownTo(r.ctx, 20261224042000)
		require.NoError(t, err)
		ready(t)
	})
	ready(t)
}
