// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"

	"github.com/PRO-Robotech/corelib/pgtest"
	"github.com/PRO-Robotech/corelib/tokenpolicy"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/migrations"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
)

// Pin both the live guard and its rollback preflight to the platform policy.
func TestSigningKey_RetirementPolicyMatchesGuard(t *testing.T) {
	sql, err := migrations.FS.ReadFile("20261227040000_signing_retirement_observation.sql")
	require.NoError(t, err)
	require.Zero(t, tokenpolicy.KeyRemovalGrace%time.Minute)
	const guard = "clock_timestamp() - interval '%d minutes'"
	require.Equal(t, 2, strings.Count(string(sql), fmt.Sprintf(guard, tokenpolicy.KeyRemovalGrace/time.Minute)))
}

// K01. Compare the values written through the old columns and the privileges
// actually seen by the two logins, without logging any signing material.
func TestSigningKey_RetirementGuardOnFreshAndPopulatedDatabase(t *testing.T) {
	if testing.Short() {
		t.Skip("requires two PostgreSQL 16 installations")
	}
	stage, previous := historicalMigrationStage(t, "_signing_retirement_observation.sql")
	require.EqualValues(t, 20261227030000, previous)
	ctx := t.Context()
	control, err := pgx.Connect(ctx, pgtest.NewEmptyDB(t))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, control.Close(context.Background())) })
	owner := activeActiveUpgradeCreateLogin(t, ctx, control, "retire_owner")
	runtime := activeActiveUpgradeCreateLogin(t, ctx, control, "retire_worker")
	writer := activeActiveUpgradeCreateLogin(t, ctx, control, "retire_writer")
	fresh, install := activeActiveUpgradeDatabase(t, ctx, control, owner, runtime, stage)
	_, err = install.UpTo(ctx, stage.version)
	require.NoError(t, err)
	fresh = activeActiveUpgradePrepare(t, fresh, writer.name, false)
	requireReviewPending(t, fresh, false)
	populated, upgrade := activeActiveUpgradeDatabase(t, ctx, control, owner, runtime, stage)
	_, err = upgrade.UpTo(ctx, previous)
	require.NoError(t, err)
	populated = activeActiveUpgradePrepare(t, populated, writer.name, false)
	requireReviewPending(t, populated, false)
	permissions := func(r protocolRig) string {
		t.Helper()
		var acl string
		require.NoError(t, r.runtime.QueryRow(ctx, `SELECT jsonb_build_array(pg_get_userbyid(relowner),relacl::text,
   has_table_privilege(oid,'SELECT'),has_table_privilege(oid,'INSERT'),has_table_privilege(oid,'UPDATE'),
   has_table_privilege(oid,'DELETE'),has_table_privilege(oid,'TRIGGER'))::text
   FROM pg_catalog.pg_class WHERE oid='kaname.token_signing_keys'::regclass`).Scan(&acl))
		return acl
	}
	acl := permissions(populated)
	for _, r := range []protocolRig{populated, fresh} {
		for _, state := range []domain.SigningKeyState{domain.SigningKeyActive, domain.SigningKeyPublished, domain.SigningKeyRetired, domain.SigningKeyCompromised} {
			seedKey(t, r.runtime, "kaname-"+string(state), state)
		}
		tag, err := r.runtime.Exec(ctx, `INSERT INTO kaname.token_signing_keys
   (kid,algorithm,state,public_key_pem,private_key_wrapped,created_at,not_after,removed_at)
   SELECT 'kaname-REMOVED',algorithm,'REMOVED',public_key_pem,private_key_wrapped,created_at,not_after,statement_timestamp()
   FROM kaname.token_signing_keys WHERE state='COMPROMISED'`)
		require.NoError(t, err)
		require.EqualValues(t, 1, tag.RowsAffected())
		_, err = r.runtime.Exec(ctx, `UPDATE kaname.token_signing_keys SET created_at=now()-interval '4 days', retired_at=now()-interval '3 days' WHERE state='RETIRED'`)
		require.NoError(t, err)
	}
	digest := func() string {
		t.Helper()
		var sum string
		require.NoError(t, populated.runtime.QueryRow(ctx, `SELECT encode(sha256(convert_to(
   jsonb_agg(to_jsonb(k)-'retirement_seen_at'-'retirement_xid' ORDER BY kid)::text,'UTF8')),'hex')
   FROM kaname.token_signing_keys k`).Scan(&sum))
		return sum
	}
	published := func(r protocolRig) []domain.PublishedKey {
		t.Helper()
		require.Equal(t, 1, countActive(t, r.runtime))
		keys, err := kanamepg.NewSigningKeyRepo(r.runtime).PublishedSet(ctx)
		require.NoError(t, err)
		var ids []domain.KeyID
		for _, k := range keys {
			ids = append(ids, k.KID)
		}
		require.ElementsMatch(t, []domain.KeyID{"kaname-ACTIVE", "kaname-PUBLISHED", "kaname-RETIRED"}, ids)
		return keys
	}
	before, keys := digest(), published(populated)
	protocol := deliveryProtocolRead(t, ctx, populated.admin)
	applied, err := upgrade.UpTo(ctx, stage.version)
	require.NoError(t, err)
	activeActiveUpgradeApplied(t, []int64{stage.version}, applied)
	require.Equal(t, protocol, deliveryProtocolRead(t, ctx, populated.admin))
	requireReviewPending(t, populated, true)
	for _, r := range []protocolRig{populated, fresh} {
		require.Equal(t, acl, permissions(r))
		var n, seen, xids int
		require.NoError(t, r.runtime.QueryRow(ctx, `SELECT count(*), count(retirement_seen_at),count(retirement_xid)
     FROM kaname.token_signing_keys`).Scan(&n, &seen, &xids))
		require.Equal(t, 5, n)
		require.Zero(t, seen)
		if r.admin == populated.admin {
			require.Zero(t, xids)
		} else {
			require.Equal(t, 1, xids)
		}
		tag, err := r.runtime.Exec(ctx, `UPDATE kaname.token_signing_keys SET state='REMOVED', removed_at=now()
    WHERE kid='kaname-RETIRED' AND state='RETIRED'`)
		require.NoError(t, err)
		require.Zero(t, tag.RowsAffected())
		_, err = r.runtime.Exec(ctx, `ALTER TABLE kaname.token_signing_keys DISABLE TRIGGER signing_retirement_observation`)
		requireAccessDefinitionSQLState(t, err, "42501")
		_, err = r.runtime.Exec(ctx, `ALTER FUNCTION kaname.guard_signing_retirement_v1() RENAME TO other_guard`)
		requireAccessDefinitionSQLState(t, err, "42501")
		published(r)
	}
	require.Equal(t, before, digest())
	require.ElementsMatch(t, keys, published(populated))
}
