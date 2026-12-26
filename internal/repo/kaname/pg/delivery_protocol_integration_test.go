// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
)

const testDeliveryProtocolRead = `SELECT generation::text, leased, pending FROM ONLY kaname.delivery_protocol WHERE singleton`

// This is the conditional UPDATE issued by kaname-launch on the owner connection.
const testDeliveryProtocolActivate = `UPDATE ONLY kaname.delivery_protocol SET leased=true,pending=false
 WHERE singleton AND pending AND NOT leased AND generation=$1::uuid RETURNING generation::text, leased, pending`

type testDeliveryProtocolState struct {
	generation string
	leased     bool
	pending    bool
}

func (s *testDeliveryProtocolState) scan(row pgx.Row) error {
	return row.Scan(&s.generation, &s.leased, &s.pending)
}

func deliveryProtocolRead(t *testing.T, ctx context.Context, pool *pgxpool.Pool) testDeliveryProtocolState {
	t.Helper()
	var state testDeliveryProtocolState
	require.NoError(t, state.scan(pool.QueryRow(ctx, testDeliveryProtocolRead)))
	require.NotEqual(t, "00000000-0000-0000-0000-000000000000", state.generation)
	require.NotEmpty(t, state.generation)
	return state
}

func deliveryProtocolRuntime(t *testing.T, ctx context.Context, owner *pgxpool.Pool) (*pgxpool.Pool, string) {
	t.Helper()
	role := "delivery_runtime_" + ids.NewID("rol")
	password := ids.NewID("pwd")
	quoted := pgx.Identifier{role}.Sanitize()
	_, err := owner.Exec(ctx, "CREATE ROLE "+quoted+" LOGIN PASSWORD '"+password+"' NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS")
	require.NoError(t, err)
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_, _ = owner.Exec(cleanup, "DROP OWNED BY "+quoted)
		_, _ = owner.Exec(cleanup, "DROP ROLE "+quoted)
	})
	_, err = owner.Exec(ctx, `SELECT kaname.authority_protocol_grant_runtime($1::regrole)`, role)
	require.NoError(t, err)
	config := owner.Config()
	config.ConnConfig.User = role
	config.ConnConfig.Password = password
	config.AfterConnect = nil
	pool, err := pgxpool.NewWithConfig(ctx, config)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	return pool, role
}

func requireDeliveryProtocolRuntimeAccess(t *testing.T, r protocolRig, want testDeliveryProtocolState) {
	t.Helper()
	var ordinaryLogin bool
	require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT current_user=session_user AND current_user=$1
 AND NOT (rolsuper OR rolcreaterole OR rolbypassrls)
 AND NOT pg_has_role(current_user,(SELECT relowner FROM pg_class WHERE oid='kaname.delivery_protocol'::regclass),'MEMBER')
 FROM pg_roles WHERE rolname=current_user`, r.role).Scan(&ordinaryLogin))
	require.True(t, ordinaryLogin)

	t.Run("claim-lock", func(t *testing.T) {
		tx, err := r.runtime.Begin(r.ctx)
		require.NoError(t, err)
		defer attestationLocksetRollback(tx)
		var state testDeliveryProtocolState
		require.NoError(t, state.scan(tx.QueryRow(r.ctx, testDeliveryProtocolRead+` FOR SHARE`)))
		require.Equal(t, want, state)
		_, err = r.admin.Exec(r.ctx, testDeliveryProtocolRead+` FOR UPDATE NOWAIT`)
		requireAccessDefinitionSQLState(t, err, "55P03")
	})
	for _, stmt := range []struct{ name, sql string }{
		{"insert", `INSERT INTO kaname.delivery_protocol(singleton,leased,pending) VALUES (true,false,true)`},
		{"update", `UPDATE ONLY kaname.delivery_protocol SET singleton=true WHERE singleton`},
		{"delete", `DELETE FROM ONLY kaname.delivery_protocol WHERE singleton`},
		{"truncate", `TRUNCATE TABLE ONLY kaname.delivery_protocol`},
	} {
		t.Run(stmt.name, func(t *testing.T) {
			_, err := r.runtime.Exec(r.ctx, stmt.sql)
			requireAccessDefinitionSQLState(t, err, "42501")
		})
	}
	require.Equal(t, want, deliveryProtocolRead(t, r.ctx, r.admin))
}

func TestDeliveryProtocolFreshRuntimeAccess(t *testing.T) {
	stage, previous := historicalMigrationStage(t, "_delivery_protocol.sql")
	ctx, admin, owner := authorityTestDB(t, stage)
	var census string
	require.NoError(t, admin.QueryRow(ctx, `SELECT jsonb_build_object(
 'accounts',(SELECT count(*) FROM kaname.accounts),
 'enrollments',(SELECT count(*) FROM kaname.authority_role_actor_login),
 'mail',(SELECT count(*) FROM kaname.invite_mail_outbox),
 'audit',(SELECT jsonb_agg(to_jsonb(a) ORDER BY event_type,status,attempted,sent,actor_empty,system_tenant,origin)
   FROM (SELECT event_type,status,attempts<>0 AS attempted,sent_at IS NOT NULL AS sent,
      coalesce(event_payload->>'actor'='',false) AS actor_empty,
      tenant_account_id='acc1a18042d81fb438d6' AS system_tenant,
      CASE WHEN event_payload->>'reason' LIKE 'module identity leaves the applied schema:%' THEN 'module retirement'
           WHEN event_payload->>'reason' LIKE 'limit authority left the service:%' THEN 'limit reader retirement'
           WHEN event_payload->>'reason' LIKE 'the quota reader right this group was created for is revoked%' THEN 'quota reader retirement'
           ELSE 'other' END AS origin,count(*) AS count
    FROM kaname.audit_outbox GROUP BY 1,2,3,4,5,6,7) a))::text`).Scan(&census))
	state := deliveryProtocolRead(t, ctx, admin)
	t.Logf("fresh delivery evidence counts %s", census)
	require.True(t, state.leased)
	require.False(t, state.pending)

	runtime, name := deliveryProtocolRuntime(t, ctx, admin)
	r := protocolRig{ctx: ctx, admin: admin, runtime: runtime, repo: kanamepg.New(runtime, nil), role: name, bundle: semanticBundleDB(t, ctx, admin)}
	require.NoError(t, owner.PrepareAuthorityBundle(ctx, r.bundle))
	require.NoError(t, owner.ActivateAuthorityBundle(ctx, r.bundle))
	roleActorFiniteLogin(t, r)
	t.Run("Gen1", func(t *testing.T) {
		var contract int
		require.NoError(t, admin.QueryRow(ctx, `SELECT required_contract FROM kaname.authority_writer_contract WHERE singleton`).Scan(&contract))
		require.Equal(t, 1, contract)
		requireDeliveryProtocolRuntimeAccess(t, r, state)
	})
	require.NoError(t, owner.CloseAuthorityBundle(ctx))
	fullContractActivate(t, r)
	t.Run("FULL", func(t *testing.T) {
		var contract int
		require.NoError(t, admin.QueryRow(ctx, `SELECT required_contract FROM kaname.authority_writer_contract WHERE singleton`).Scan(&contract))
		require.Equal(t, 2, contract)
		requireDeliveryProtocolRuntimeAccess(t, r, state)
	})
	provider := historicalMigrationProvider(t, r, stage)
	const intents = `SELECT (SELECT count(*) FROM kaname.audit_outbox), (SELECT count(*) FROM kaname.invite_mail_outbox)`
	var auditBefore, mailBefore, auditAfter, mailAfter int
	require.NoError(t, admin.QueryRow(ctx, intents).Scan(&auditBefore, &mailBefore))
	require.Equal(t, state, deliveryProtocolRead(t, ctx, admin))
	_, err := provider.Down(ctx)
	require.NoError(t, err, "the common protocol can roll back before dependent delivery tables exist")
	version, err := provider.GetDBVersion(ctx)
	require.NoError(t, err)
	require.Equal(t, previous, version)
	require.NoError(t, admin.QueryRow(ctx, intents).Scan(&auditAfter, &mailAfter))
	require.Equal(t, auditBefore, auditAfter)
	require.Equal(t, mailBefore, mailAfter)
}

func TestDeliveryProtocolUpgradeOwnerTransitionAndRoundTrip(t *testing.T) {
	stage, previous := historicalMigrationStage(t, "_delivery_protocol.sql")
	require.Equal(t, int64(20261226210000), previous)
	preStage := migrationStage{source: stage.source, version: previous}
	r := writerProtocolRig(t, preStage)
	roleActorFiniteLogin(t, r)
	require.NoError(t, lifecycleOwner(r).ActivateAuthorityBundle(r.ctx, r.bundle))
	provider := historicalMigrationProvider(t, r, preStage)
	restoreStagedMigrationAtCleanup(t, provider, stage.version)
	var absent bool
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT to_regclass('kaname.delivery_protocol') IS NULL`).Scan(&absent))
	require.True(t, absent)
	_, err := provider.UpTo(r.ctx, stage.version)
	require.NoError(t, err)
	pending := deliveryProtocolRead(t, r.ctx, r.admin)
	require.False(t, pending.leased)
	require.True(t, pending.pending)
	var tableWrite, singletonUpdate, leasedUpdate bool
	require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT
 has_table_privilege('kaname.delivery_protocol','INSERT,UPDATE,DELETE,TRUNCATE,TRIGGER'),
 has_column_privilege('kaname.delivery_protocol','singleton','UPDATE'),
 has_column_privilege('kaname.delivery_protocol','leased','UPDATE')`).Scan(&tableWrite, &singletonUpdate, &leasedUpdate))
	require.False(t, tableWrite)
	require.True(t, singletonUpdate)
	require.False(t, leasedUpdate)
	requireDeliveryProtocolRuntimeAccess(t, r, pending)

	var next testDeliveryProtocolState
	err = next.scan(r.runtime.QueryRow(r.ctx, testDeliveryProtocolActivate, pending.generation))
	requireAccessDefinitionSQLState(t, err, "42501")
	err = next.scan(r.admin.QueryRow(r.ctx, testDeliveryProtocolActivate, "00000000-0000-0000-0000-000000000000"))
	require.ErrorIs(t, err, pgx.ErrNoRows)
	require.NoError(t, next.scan(r.admin.QueryRow(r.ctx, testDeliveryProtocolActivate, pending.generation)))
	require.Equal(t, testDeliveryProtocolState{generation: pending.generation, leased: true}, next)
	err = next.scan(r.admin.QueryRow(r.ctx, testDeliveryProtocolActivate, pending.generation))
	require.ErrorIs(t, err, pgx.ErrNoRows, "a delivery generation can be activated only once")

	_, err = r.admin.Exec(r.ctx, `UPDATE ONLY kaname.delivery_protocol SET leased=false,pending=false WHERE singleton`)
	require.NoError(t, err)
	err = next.scan(r.admin.QueryRow(r.ctx, testDeliveryProtocolActivate, pending.generation))
	require.ErrorIs(t, err, pgx.ErrNoRows, "an earlier approval cannot resume a paused installation")
	require.Equal(t, testDeliveryProtocolState{generation: pending.generation}, deliveryProtocolRead(t, r.ctx, r.admin))

	_, err = provider.Down(r.ctx)
	require.NoError(t, err)
	version, err := provider.GetDBVersion(r.ctx)
	require.NoError(t, err)
	require.Equal(t, previous, version)
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT to_regclass('kaname.delivery_protocol') IS NULL
 AND to_regprocedure('kaname.guard_delivery_protocol()') IS NULL`).Scan(&absent))
	require.True(t, absent)
	_, err = provider.UpTo(r.ctx, stage.version)
	require.NoError(t, err)
	newPending := deliveryProtocolRead(t, r.ctx, r.admin)
	require.NotEqual(t, pending.generation, newPending.generation)
	require.False(t, newPending.leased)
	require.True(t, newPending.pending)
	err = next.scan(r.admin.QueryRow(r.ctx, testDeliveryProtocolActivate, pending.generation))
	require.ErrorIs(t, err, pgx.ErrNoRows, "rollback and reapplication invalidate the previous approval")
	require.Equal(t, newPending, deliveryProtocolRead(t, r.ctx, r.admin))
	require.NoError(t, next.scan(r.runtime.QueryRow(r.ctx, testDeliveryProtocolRead+` FOR SHARE`)))
	require.Equal(t, newPending, next)
}
