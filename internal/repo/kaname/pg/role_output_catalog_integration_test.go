// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"testing"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/corelib/pgtest"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
)

func TestRoleOutputWriterCatalog(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL 16 and an isolated database")
	}
	stage, previous := historicalMigrationStage(t, "_role_output_reservation.sql")
	require.EqualValues(t, 20261228044308, previous)
	require.EqualValues(t, 20261228044311, stage.version)
	ctx := t.Context()
	control, err := pgx.Connect(ctx, pgtest.NewEmptyDB(t))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, control.Close(context.Background())) })
	var pgVersion int
	require.NoError(t, control.QueryRow(ctx, `SELECT current_setting('server_version_num')::int`).Scan(&pgVersion))
	require.Equal(t, 16, pgVersion/10000)
	t.Logf("PostgreSQL server_version_num=%d", pgVersion)

	owner := activeActiveUpgradeCreateLogin(t, ctx, control, "role_catalog_owner")
	runtime := activeActiveUpgradeCreateLogin(t, ctx, control, "role_catalog_app")
	executor := activeActiveUpgradeCreateLogin(t, ctx, control, "role_catalog_executor")
	other := activeActiveUpgradeCreateLogin(t, ctx, control, "role_catalog_other")
	r, provider := activeActiveUpgradeDatabase(t, ctx, control, owner, runtime, stage)
	_, err = provider.UpTo(ctx, stage.version)
	require.NoError(t, err)

	exec := func(t *testing.T, sql string) {
		t.Helper()
		_, err := r.admin.Exec(ctx, sql)
		require.NoError(t, err)
	}
	var actor string
	actor, r.a = kac127SeedUserAndAccount(t, ctx, r.admin, "rolecat")
	r = activeActiveUpgradePrepare(t, r, executor.name, true)
	require.Equal(t, actor, groupCreationOwner(t, r, lifecycleOwner(r)))
	install := beginRoleGen1Probe(t, ctx, r.admin)
	_, err = install.Exec(ctx, `SELECT kaname.authority_protocol_drain();
		SELECT kaname.authority_binding_gen1_metadata_install_v1();
		SELECT kaname.authority_role_gen1_install_v1()`)
	require.NoError(t, err)
	require.NoError(t, install.Commit(ctx))

	otherName := pgx.Identifier{other.name}.Sanitize()
	exec(t, "GRANT USAGE ON SCHEMA kaname TO "+otherName)
	seat := userUnblockUpgradeSeat(t, r, executor)
	outsider := userUnblockUpgradeSeat(t, r, other)
	seats := []roleOutputUpgradeSeat{
		{"runtime", r.runtime}, {"role_executor", seat}, {"outsider", outsider},
	}
	base, err := kanamepg.NewEnrolledBindingMetadataWriter(ctx, r.repo, kanamepg.New(seat, nil), r.bundle)
	require.NoError(t, err)
	ready := func(t *testing.T) *kanamepg.EnrolledRoleMutationWriter {
		t.Helper()
		writer, err := kanamepg.NewEnrolledRoleMutationWriter(ctx, base)
		require.NoError(t, err)
		require.NotNil(t, writer)
		return writer
	}
	create := func(t *testing.T, name string) {
		t.Helper()
		id := domain.RoleID(ids.NewID(domain.PrefixRole))
		role, err := ready(t).ApplyRoleMutation(declarerCtx(ctx, actor), kaname.RoleMutationRequest{
			Role: domain.Role{
				ID: id, AccountID: domain.AccountID(r.a), Name: domain.RoleName(name),
				Rules: domain.Rules{{Module: "iam", Resources: []string{"group"}, Verbs: []string{"get"}}},
			},
			Create: true, Rules: true,
		})
		require.NoError(t, err)
		require.Equal(t, id, role.ID)
		var storedName string
		require.NoError(t, r.runtime.QueryRow(ctx, `SELECT name FROM ONLY kaname.roles WHERE id=$1 AND account_id=$2`, id, r.a).Scan(&storedName))
		require.Equal(t, name, storedName)
		var audits, reconciles int
		require.NoError(t, r.admin.QueryRow(ctx, `SELECT
			(SELECT count(*) FROM ONLY kaname.audit_outbox
			 WHERE event_payload->>'resource_id'=$1 AND event_payload->>'actor'=$2 AND event_type='iam.role.created'),
			(SELECT count(*) FROM ONLY kaname.resource_reconcile_outbox
			 WHERE object_type='iam.role' AND object_id=$1 AND event_type='mirror.upsert')`, id, actor).Scan(&audits, &reconciles))
		require.Equal(t, 1, audits)
		require.Equal(t, 1, reconciles)
	}

	// Keep a committed role and its outputs as a control even when a single
	// rejection case is selected with -run.
	create(t, "role_catalog_seed")
	reject := func(t *testing.T) {
		t.Helper()
		before := roleOutputWriterState(t, r)
		writer, err := kanamepg.NewEnrolledRoleMutationWriter(ctx, base)
		require.ErrorIs(t, err, kaname.ErrSemanticIdentityUnavailable)
		require.Nil(t, writer)
		require.Equal(t, before, roleOutputWriterState(t, r), "refusal preserves roles and both output queues")
	}

	installedEntry := roleOutputUpgradeCatalog(t, r, roleOutputUpgradeEntry)
	installedGuard := roleOutputUpgradeCatalog(t, r, roleOutputUpgradeGuard)
	require.NotZero(t, installedEntry.oid)
	require.NotZero(t, installedGuard.oid)
	var helperDDL string
	require.NoError(t, r.admin.QueryRow(ctx, `SELECT pg_get_functiondef($1::regprocedure)`, roleOutputUpgradeGuard).Scan(&helperDDL))
	dropHelper := "DROP FUNCTION " + roleOutputUpgradeGuard
	restoreHelper := func(t *testing.T) {
		t.Helper()
		exec(t, helperDDL)
		exec(t, "REVOKE ALL ON FUNCTION "+roleOutputUpgradeGuard+" FROM PUBLIC")
	}

	down, err := provider.Down(ctx)
	require.NoError(t, err)
	require.Equal(t, "down", down.Direction)
	require.Equal(t, stage.version, down.Source.Version)
	userUnblockUpgradeLedger(t, r, provider, previous)
	oldEntry := roleOutputUpgradeCatalog(t, r, roleOutputUpgradeEntry)
	require.Equal(t, installedEntry.oid, oldEntry.oid)
	require.NotEqual(t, installedEntry.digest, oldEntry.digest)
	require.Zero(t, roleOutputUpgradeCatalog(t, r, roleOutputUpgradeGuard).oid)

	t.Run("old-complete", func(t *testing.T) {
		roleOutputUpgradePrivileges(t, r, seats, false)
		create(t, "role_catalog_old")
	})
	if !t.Run("old-with-helper", func(t *testing.T) {
		restoreHelper(t)
		t.Cleanup(func() { exec(t, dropHelper) })
		require.Equal(t, oldEntry, roleOutputUpgradeCatalog(t, r, roleOutputUpgradeEntry))
		require.Equal(t, installedGuard.digest, roleOutputUpgradeCatalog(t, r, roleOutputUpgradeGuard).digest)
		reject(t)
	}) {
		return
	}

	up, err := provider.UpTo(ctx, stage.version)
	require.NoError(t, err)
	activeActiveUpgradeApplied(t, []int64{stage.version}, up)
	userUnblockUpgradeLedger(t, r, provider, stage.version)
	require.Equal(t, installedEntry.digest, roleOutputUpgradeCatalog(t, r, roleOutputUpgradeEntry).digest)
	require.Equal(t, installedGuard.digest, roleOutputUpgradeCatalog(t, r, roleOutputUpgradeGuard).digest)

	t.Run("new-complete", func(t *testing.T) {
		roleOutputUpgradePrivileges(t, r, seats, true)
		create(t, "role_catalog_new")
	})
	if !t.Run("new-without-helper", func(t *testing.T) {
		exec(t, dropHelper)
		t.Cleanup(func() { restoreHelper(t) })
		require.Zero(t, roleOutputUpgradeCatalog(t, r, roleOutputUpgradeGuard).oid)
		require.Equal(t, installedEntry.digest, roleOutputUpgradeCatalog(t, r, roleOutputUpgradeEntry).digest)
		reject(t)
	}) {
		return
	}

	for _, drift := range []struct{ name, signature string }{
		{"entry-body-drift", roleOutputUpgradeEntry},
		{"helper-body-drift", roleOutputUpgradeGuard},
	} {
		t.Run(drift.name, func(t *testing.T) {
			ready(t)
			body := userUnblockUpgradeBody(t, r, drift.signature)
			userUnblockUpgradeSetBody(t, r, drift.signature, body+"\n-- catalog body drift")
			t.Cleanup(func() { userUnblockUpgradeSetBody(t, r, drift.signature, body) })
			reject(t)
		})
	}
	for _, drift := range []struct{ name, signature, grantee string }{
		{"entry-public-acl", roleOutputUpgradeEntry, "PUBLIC"},
		{"entry-foreign-acl", roleOutputUpgradeEntry, otherName},
		{"helper-public-acl", roleOutputUpgradeGuard, "PUBLIC"},
		{"helper-foreign-acl", roleOutputUpgradeGuard, otherName},
	} {
		t.Run(drift.name, func(t *testing.T) {
			ready(t)
			exec(t, "GRANT EXECUTE ON FUNCTION "+drift.signature+" TO "+drift.grantee)
			t.Cleanup(func() { exec(t, "REVOKE EXECUTE ON FUNCTION "+drift.signature+" FROM "+drift.grantee) })
			var permitted bool
			require.NoError(t, outsider.QueryRow(ctx, `SELECT has_function_privilege(current_user,$1,'EXECUTE')`, drift.signature).Scan(&permitted))
			require.True(t, permitted)
			reject(t)
		})
	}
	ownerName := pgx.Identifier{owner.name}.Sanitize()
	for _, drift := range []struct{ name, signature string }{
		{"entry-owner-acl", roleOutputUpgradeEntry},
		{"helper-owner-acl", roleOutputUpgradeGuard},
	} {
		t.Run(drift.name, func(t *testing.T) {
			ready(t)
			exec(t, "REVOKE EXECUTE ON FUNCTION "+drift.signature+" FROM "+ownerName)
			t.Cleanup(func() { exec(t, "GRANT EXECUTE ON FUNCTION "+drift.signature+" TO "+ownerName) })
			var permitted bool
			require.NoError(t, r.admin.QueryRow(ctx, `SELECT has_function_privilege(current_user,$1,'EXECUTE')`, drift.signature).Scan(&permitted))
			require.False(t, permitted)
			reject(t)
		})
	}
	ready(t)

	t.Run("siem-callback-pairs", func(t *testing.T) {
		const event = "kaname.workload_siem_account_event()"
		previousGuard := userUnblockUpgradeBody(t, r, roleOutputUpgradeGuard)
		previousEvent := userUnblockUpgradeBody(t, r, event)
		siemStage, siemPrevious := historicalMigrationStage(t, "_registration_siem.sql")
		_, err := provider.UpTo(ctx, siemStage.version)
		require.NoError(t, err)
		userUnblockUpgradeLedger(t, r, provider, siemStage.version)
		currentGuard := userUnblockUpgradeBody(t, r, roleOutputUpgradeGuard)
		currentEvent := userUnblockUpgradeBody(t, r, event)
		require.NotEqual(t, previousGuard, currentGuard)
		require.NotEqual(t, previousEvent, currentEvent)
		create(t, "role_catalog_siem_current")

		t.Run("previous-guard-current-event", func(t *testing.T) {
			userUnblockUpgradeSetBody(t, r, roleOutputUpgradeGuard, previousGuard)
			t.Cleanup(func() { userUnblockUpgradeSetBody(t, r, roleOutputUpgradeGuard, currentGuard) })
			require.Equal(t, currentEvent, userUnblockUpgradeBody(t, r, event))
			reject(t)
		})
		t.Run("current-guard-previous-event", func(t *testing.T) {
			userUnblockUpgradeSetBody(t, r, event, previousEvent)
			t.Cleanup(func() { userUnblockUpgradeSetBody(t, r, event, currentEvent) })
			require.Equal(t, currentGuard, userUnblockUpgradeBody(t, r, roleOutputUpgradeGuard))
			reject(t)
		})

		_, err = provider.Down(ctx)
		require.NoError(t, err)
		userUnblockUpgradeLedger(t, r, provider, siemPrevious)
		require.Equal(t, previousGuard, userUnblockUpgradeBody(t, r, roleOutputUpgradeGuard))
		require.Equal(t, previousEvent, userUnblockUpgradeBody(t, r, event))
		create(t, "role_catalog_siem_previous")
	})
}

func roleOutputWriterState(t *testing.T, r protocolRig) string {
	t.Helper()
	var state string
	require.NoError(t, r.admin.QueryRow(r.ctx, `WITH roles AS (
		SELECT r.xmin::text AS version, to_jsonb(r) AS row, r.id FROM ONLY kaname.roles r WHERE account_id=$1
	)
	SELECT jsonb_build_array(
		(SELECT jsonb_agg(jsonb_build_array(version,row) ORDER BY id) FROM roles),
		(SELECT jsonb_agg(to_jsonb(a) ORDER BY a.id) FROM ONLY kaname.audit_outbox a
		 JOIN roles r ON r.id=a.event_payload->>'resource_id'),
		(SELECT jsonb_agg(to_jsonb(q) ORDER BY q.id) FROM ONLY kaname.resource_reconcile_outbox q
		 JOIN roles r ON r.id=q.object_id WHERE q.object_type='iam.role')
	)::text`, r.a).Scan(&state))
	return state
}
