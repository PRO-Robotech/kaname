// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"testing"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/migrations"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
	"github.com/stretchr/testify/require"
)

func TestNamedBindingCoordinateGuard(t *testing.T) {
	ctx, pool, repo := authorityTestDB(t)
	owner := mustSeedUser(t, ctx, pool, "named-binding-guard")
	account := seedAccount(t, ctx, repo, "named-binding-guard", owner)
	first := domain.ResourceRef{Type: "compute.instance", ID: "ins-named-guard-a"}
	second := domain.ResourceRef{Type: first.Type, ID: "ins-named-guard-b"}
	const target = `jsonb_build_object('resources',jsonb_build_array(jsonb_build_object('type',$1::text,'id',$2::text)))`

	withGuard := func(t *testing.T, ref domain.ResourceRef, check func()) {
		t.Helper()
		tx, err := pool.Begin(ctx)
		require.NoError(t, err)
		lifecycleRollback(t, tx)
		var held bool
		require.NoError(t, tx.QueryRow(ctx, `SELECT pg_try_advisory_xact_lock(1262569309,
		 hashtext(jsonb_build_array($1::text,$2::text)::text COLLATE "C"))`, ref.Type, ref.ID).Scan(&held))
		require.True(t, held)
		check()
		require.NoError(t, tx.Rollback(ctx))
	}
	requireConflict := func(t *testing.T, err error) {
		t.Helper()
		var pgErr *pgconn.PgError
		require.ErrorAs(t, err, &pgErr)
		require.Equal(t, "40001", pgErr.Code)
		require.Equal(t, "named binding target is being read", pgErr.Message)
	}
	insert := func(t *testing.T, ref domain.ResourceRef) (domain.AccessBinding, error) {
		t.Helper()
		return insertBindingWithTarget(t, ctx, repo, domain.AccessBindingID(ids.NewID(domain.PrefixAccessBinding)),
			owner, string(account.ID), domain.AccessTarget{Resources: []domain.ResourceRef{ref}})
	}

	t.Run("unregistered coordinate conflicts while its neighbour commits", func(t *testing.T) {
		withGuard(t, first, func() {
			_, err := insert(t, first)
			requireConflict(t, err)
			_, err = insert(t, second)
			require.NoError(t, err)
		})
	})
	b, err := insert(t, first)
	require.NoError(t, err)
	t.Run("a retarget needs both live images", func(t *testing.T) {
		for _, ref := range []domain.ResourceRef{first, second} {
			withGuard(t, ref, func() {
				_, err := pool.Exec(ctx, `UPDATE kaname.access_bindings SET target=`+target+`,
				 target_digest=$3,narrowed_at=clock_timestamp() WHERE id=$4`, second.Type, second.ID,
					(domain.AccessTarget{Resources: []domain.ResourceRef{second}}).Digest(), string(b.ID))
				requireConflict(t, err)
			})
		}
		var stillFirst bool
		require.NoError(t, pool.QueryRow(ctx, `SELECT target=`+target+` FROM kaname.access_bindings WHERE id=$3`,
			first.Type, first.ID, string(b.ID)).Scan(&stillFirst))
		require.True(t, stillFirst)
	})
	t.Run("metadata delete and expiry preserve the captured live tuple", func(t *testing.T) {
		withGuard(t, first, func() {
			for _, query := range []string{
				`UPDATE kaname.access_bindings SET deletion_protection=true WHERE id=$1`,
				`DELETE FROM kaname.access_bindings WHERE id=$1`,
				`UPDATE kaname.access_bindings SET status='REVOKED',revoked_at=clock_timestamp(),revocation_reason='EXPIRED' WHERE id=$1`,
			} {
				_, err := pool.Exec(ctx, query, string(b.ID))
				requireConflict(t, err)
			}
		})
		var unchanged bool
		require.NoError(t, pool.QueryRow(ctx, `SELECT status='ACTIVE' AND revoked_at IS NULL AND NOT deletion_protection
		 FROM kaname.access_bindings WHERE id=$1`, string(b.ID)).Scan(&unchanged))
		require.True(t, unchanged)
	})
}

func TestNamedBindingCoordinateGuardMigrationRoundTrip(t *testing.T) {
	ctx, pool, _ := authorityTestDB(t)
	db := stdlib.OpenDB(*pool.Config().ConnConfig)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	provider, err := goose.NewProvider(goose.DialectPostgres, db, migrations.FS,
		goose.WithTableName("public.goose_db_version"))
	require.NoError(t, err)
	const version int64 = 20261130005000
	latest, err := provider.GetDBVersion(ctx)
	require.NoError(t, err)
	require.GreaterOrEqual(t, int64(latest), version)
	t.Cleanup(func() {
		_, err := provider.UpTo(ctx, latest)
		require.NoError(t, err)
	})
	_, err = provider.DownTo(ctx, version)
	require.NoError(t, err)
	var ready bool
	require.NoError(t, pool.QueryRow(ctx, `SELECT kaname._authority_full_contract_storage_v3()
	 AND kaname.authority_access_label_storage_valid_v1()
	 AND kaname._authority_binding_named_target_storage_v1()`).Scan(&ready))
	require.True(t, ready)
	removed, err := provider.Down(ctx)
	require.NoError(t, err)
	require.Equal(t, version, removed.Source.Version)
	require.NoError(t, pool.QueryRow(ctx, `SELECT kaname._authority_full_contract_storage_v3()
	 AND kaname.authority_access_label_storage_valid_v1()
	 AND to_regprocedure('kaname._authority_binding_named_target_storage_v1()') IS NULL`).Scan(&ready))
	require.True(t, ready)
	_, err = provider.UpTo(ctx, version)
	require.NoError(t, err)
	require.NoError(t, pool.QueryRow(ctx, `SELECT kaname._authority_full_contract_storage_v3()
	 AND kaname.authority_access_label_storage_valid_v1()
	 AND kaname._authority_binding_named_target_storage_v1()`).Scan(&ready))
	require.True(t, ready)
}

func TestNamedBindingCoordinateGuardTypedLatch(t *testing.T) {
	r := writerProtocolRig(t)
	require.NoError(t, lifecycleOwner(r).ActivateAuthorityBundle(r.ctx, r.bundle))
	writer, err := r.runtime.Begin(r.ctx)
	require.NoError(t, err)
	lifecycleRollback(t, writer)
	r.enter(t, writer, r.intent(r.a), "participant")

	var held bool
	require.NoError(t, writer.QueryRow(r.ctx, `SELECT EXISTS(
	 SELECT FROM pg_catalog.pg_locks WHERE pid=pg_backend_pid() AND locktype='relation' AND granted
	  AND relation='kaname.authority_producer_population_latch'::regclass AND mode='ShareLock'
	)`).Scan(&held))
	require.True(t, held)

	reader, err := r.admin.Begin(r.ctx)
	require.NoError(t, err)
	lifecycleRollback(t, reader)
	_, err = reader.Exec(r.ctx, `LOCK TABLE kaname.authority_producer_population_latch IN ROW EXCLUSIVE MODE NOWAIT`)
	var pgErr *pgconn.PgError
	require.ErrorAs(t, err, &pgErr)
	require.Equal(t, "55P03", pgErr.Code)
}
