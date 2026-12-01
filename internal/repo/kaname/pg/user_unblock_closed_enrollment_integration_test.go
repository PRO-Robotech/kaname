// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
)

func TestUserUnblockClosedEnrollment(t *testing.T) {
	const enroll = `SELECT kaname.authority_user_unblock_closed_enroll_v1($1::regrole,$2::regrole,$3,$4,$5,$6,$7)`
	const ready = `SELECT kaname.authority_user_unblock_closed_ready_v1($1,$2,$3,$4,$5,$6,$7)`
	const configure = `SELECT kaname.authority_role_actor_login_configure_v1($1::regrole,$2::regrole)`

	r, owner := writerProtocolRigBeforePreparation(t)
	id := r.bundle.Identity()

	var oid uint32
	var login string
	require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT r.oid,r.rolname::text FROM pg_roles r
		WHERE r.rolname=session_user AND current_user=session_user`).Scan(&oid, &login))
	require.Equal(t, r.role, login)
	read := func(t *testing.T, pool *pgxpool.Pool, runtimeOID uint32, runtimeName string, revision int64, digest string) bool {
		t.Helper()
		var result bool
		require.NoError(t, pool.QueryRow(r.ctx, ready, runtimeOID, runtimeName, id.ModelID, id.CatalogID, id.ProjectorVersion, revision, digest).Scan(&result))
		return result
	}
	denied := func(t *testing.T, pool *pgxpool.Pool) {
		t.Helper()
		var result bool
		err := pool.QueryRow(r.ctx, ready, oid, login, id.ModelID, id.CatalogID, id.ProjectorVersion, int64(0), "").Scan(&result)
		requireAccessDefinitionSQLState(t, err, "42501")
	}
	enrollmentArgs := func(seat string, revision int64, digest string) []any {
		return []any{r.role, seat, id.ModelID, id.CatalogID, id.ProjectorVersion, revision, digest}
	}
	checkPrivate := func(t *testing.T, seat string) {
		t.Helper()
		var calls int
		require.NoError(t, r.admin.QueryRow(r.ctx, `
			SELECT count(*) FROM pg_proc p
			WHERE p.pronamespace='kaname'::regnamespace
			  AND (starts_with(p.proname::text,'_authority_user_unblock_') OR p.proname='authority_user_unblock_closed_enroll_v1')
			  AND (has_function_privilege($1::name,p.oid,'EXECUTE') OR has_function_privilege($2::name,p.oid,'EXECUTE'))`,
			r.role, seat).Scan(&calls))
		require.Zero(t, calls, "private source, pending and effect functions stay private after enrollment")
	}

	seat, seatName, _ := roleActorFiniteLogin(t, r)
	args := enrollmentArgs(seatName, 0, "")
	_, err := r.admin.Exec(r.ctx, enroll, args...)
	requireAccessDefinitionSQLState(t, err, "42501")
	require.NoError(t, owner.PrepareAuthorityBundle(r.ctx, r.bundle))

	t.Run("prepared", func(t *testing.T) {
		denied(t, seat)
		_, err := r.runtime.Exec(r.ctx, enroll, args...)
		requireAccessDefinitionSQLState(t, err, "42501")
		_, err = r.admin.Exec(r.ctx, enroll, enrollmentArgs(r.role, 0, "")...)
		requireAccessDefinitionSQLState(t, err, "42501")
		_, err = r.admin.Exec(r.ctx, enroll, args...)
		require.NoError(t, err)
		require.True(t, read(t, seat, oid, login, 0, ""))
		require.False(t, read(t, seat, 0, login, 0, ""))
		require.False(t, read(t, seat, oid, login+"-other", 0, ""))
		require.False(t, read(t, seat, oid, login, 1, "sha256:"+id.ModelID))
		denied(t, r.runtime)
		checkPrivate(t, seatName)
	})
	t.Run("owner-graph-drift", func(t *testing.T) {
		// A changed owner function setting must make the enrollment check fail.
		tx, err := r.admin.Begin(r.ctx)
		require.NoError(t, err)
		defer tx.Rollback(r.ctx)
		ownerProbe := `SELECT kaname._authority_user_unblock_enrollment_storage_v1()`
		var intact bool
		require.NoError(t, tx.QueryRow(r.ctx, ownerProbe).Scan(&intact))
		require.True(t, intact)
		_, err = tx.Exec(r.ctx, `ALTER FUNCTION kaname._authority_user_unblock_effect_v1(uuid,text,timestamptz,bytea)
			SET search_path=pg_catalog`)
		require.NoError(t, err)
		require.NoError(t, tx.QueryRow(r.ctx, ownerProbe).Scan(&intact))
		require.False(t, intact)
		require.NoError(t, tx.Rollback(r.ctx))
		require.True(t, read(t, seat, oid, login, 0, ""))
	})
	t.Run("active", func(t *testing.T) {
		require.NoError(t, owner.ActivateAuthorityBundle(r.ctx, r.bundle))
		require.True(t, read(t, seat, oid, login, 0, ""))
	})
	t.Run("static-full", func(t *testing.T) {
		require.NoError(t, owner.CloseAuthorityBundle(r.ctx))
		fullContractActivate(t, r)
		require.True(t, read(t, seat, oid, login, 0, ""))
	})
	t.Run("published-full", func(t *testing.T) {
		published, err := owner.BootstrapCatalogPublication(r.ctx, r.bundle, nil)
		require.NoError(t, err)
		require.False(t, read(t, seat, oid, login, 0, ""))
		require.False(t, read(t, seat, oid, login, published.Revision, "sha256:stale"))
		require.True(t, read(t, seat, oid, login, published.Revision, published.Digest))

		t.Run("pair-refresh", func(t *testing.T) {
			_, err := r.admin.Exec(r.ctx, configure, r.role, seatName)
			require.NoError(t, err)
			require.False(t, read(t, seat, oid, login, 0, ""))
			require.False(t, read(t, seat, oid, login, published.Revision, "sha256:stale"))
			require.True(t, read(t, seat, oid, login, published.Revision, published.Digest))
			denied(t, r.runtime)
			_, err = r.admin.Exec(r.ctx, enroll, args...)
			requireAccessDefinitionSQLState(t, err, "42501")
			_, err = r.admin.Exec(r.ctx, enroll, enrollmentArgs(seatName, published.Revision, published.Digest)...)
			require.NoError(t, err)
			require.True(t, read(t, seat, oid, login, published.Revision, published.Digest))
		})
		t.Run("pair-transfer", func(t *testing.T) {
			replacement, replacementName, _ := roleActorFiniteLogin(t, r)
			denied(t, seat)
			denied(t, replacement)
			_, err := r.admin.Exec(r.ctx, enroll, enrollmentArgs(seatName, published.Revision, published.Digest)...)
			requireAccessDefinitionSQLState(t, err, "42501")
			_, err = r.admin.Exec(r.ctx, enroll, enrollmentArgs(replacementName, published.Revision, published.Digest)...)
			require.NoError(t, err)
			require.True(t, read(t, replacement, oid, login, published.Revision, published.Digest))
			denied(t, seat)
			denied(t, r.runtime)
			checkPrivate(t, replacementName)
		})
	})
}
