// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build integration

package pg_test

import (
	"testing"

	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
)

func TestGroupChangeEnrolledUpgradeAndRollback(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	initial, _ := historicalMigrationStage(t, "_membership_writer_enrollment.sql")
	upgrade, _ := historicalMigrationStage(t, "_group_operation_execute.sql")
	r, owner := writerProtocolRigBeforePreparation(t, initial)
	provider := historicalMigrationProvider(t, r, initial)
	require.NoError(t, owner.PrepareAuthorityBundle(r.ctx, r.bundle))
	seat, seatName, _ := roleActorFiniteLogin(t, r)
	seatRepo := kanamepg.New(seat, nil)

	installGroup := func(installBinding bool) {
		t.Helper()
		err := pgx.BeginTxFunc(r.ctx, r.admin, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
			if _, err := tx.Exec(r.ctx, `SELECT kaname.authority_protocol_drain()`); err != nil {
				return err
			}
			if installBinding {
				if _, err := tx.Exec(r.ctx, `SELECT kaname.authority_binding_gen1_metadata_install_v1()`); err != nil {
					return err
				}
			}
			_, err := tx.Exec(r.ctx, `SELECT kaname.authority_group_gen1_metadata_install_v1()`)
			return err
		})
		require.NoError(t, err)
	}
	installGroup(true)
	require.NoError(t, owner.EnrollMembershipAccess(r.ctx, seatRepo, kanamepg.WriterEnrollment{
		Bundle: r.bundle, RuntimeRole: r.role, ExecutorRole: seatName,
	}))
	base, err := kanamepg.NewEnrolledBindingMetadataWriter(r.ctx, r.repo, seatRepo, r.bundle)
	require.NoError(t, err)
	restoreStagedMigrationAtCleanup(t, provider, upgrade.version)

	var runtimeOID uint32
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT oid FROM pg_roles WHERE rolname=$1`, r.role).Scan(&runtimeOID))
	identity := r.bundle.Identity()
	const groupPort = "kaname.group_operation_execute(text,text,text,text,text,text,text,timestamptz,boolean)"
	check := func(version int64, portPresent, seatHasPort bool) {
		t.Helper()
		actualVersion, err := provider.GetDBVersion(r.ctx)
		require.NoError(t, err)
		require.Equal(t, version, actualVersion)
		var ready bool
		require.NoError(t, seat.QueryRow(r.ctx, `SELECT kaname.membership_access_ready($1::oid,$2,$3,$4,$5,$6,$7)`,
			runtimeOID, r.role, identity.ModelID, identity.CatalogID, identity.ProjectorVersion, int64(0), "").Scan(&ready))
		require.True(t, ready, "the already enrolled Membership writer must stay ready")

		var present, seatExecute, runtimeExecute, groupExecute bool
		require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT port IS NOT NULL,
    coalesce(has_function_privilege($1::name,port::oid,'EXECUTE'),false),
    coalesce(has_function_privilege($2::name,port::oid,'EXECUTE'),false),
    has_function_privilege($1::name,'kaname.authority_group_gen1_metadata_execute_v1(jsonb,timestamptz)','EXECUTE')
    AND has_function_privilege($1::name,'kaname.authority_group_gen1_protected_write_v1(text,timestamptz)','EXECUTE')
 FROM (SELECT to_regprocedure($3) AS port) p`, seatName, r.role, groupPort).
			Scan(&present, &seatExecute, &runtimeExecute, &groupExecute))
		require.Equal(t, portPresent, present)
		require.Equal(t, seatHasPort, seatExecute)
		require.False(t, runtimeExecute)
		require.True(t, groupExecute, "the existing Group grant must survive the round trip")
		for _, table := range []string{"kaname.operations", "kaname.operation_admissions"} {
			var direct bool
			require.NoError(t, seat.QueryRow(r.ctx, `SELECT
    has_table_privilege(session_user,$1::text,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
    OR has_any_column_privilege(session_user,$1::text,'SELECT,INSERT,UPDATE,REFERENCES')`, table).Scan(&direct))
			require.False(t, direct, "Group and Membership executors may not access %s directly", table)
		}
		groupWriter, err := kanamepg.NewEnrolledGroupMetadataWriter(r.ctx, base)
		if seatHasPort {
			require.NoError(t, err)
			require.NotNil(t, groupWriter)
		} else {
			require.Error(t, err)
			require.Nil(t, groupWriter)
		}
	}

	check(initial.version, false, false)
	_, err = provider.UpTo(r.ctx, upgrade.version)
	require.NoError(t, err)
	check(upgrade.version, true, true)
	_, err = provider.DownTo(r.ctx, initial.version)
	require.NoError(t, err)
	check(initial.version, false, false)
	_, err = provider.UpTo(r.ctx, upgrade.version)
	require.NoError(t, err)
	check(upgrade.version, true, true)

	_, err = r.admin.Exec(r.ctx, "REVOKE EXECUTE ON FUNCTION "+groupPort+" FROM "+pgx.Identifier{seatName}.Sanitize())
	require.NoError(t, err)
	check(upgrade.version, true, false)
	installGroup(false)
	check(upgrade.version, true, true)
}
