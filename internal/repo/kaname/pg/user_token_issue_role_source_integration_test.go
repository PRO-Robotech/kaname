// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"slices"
	"testing"
	"time"

	"github.com/PRO-Robotech/kaname/internal/authzmap"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/stretchr/testify/require"
)

func TestUserTokenIssueRoleSourceCannotGrantPortableCredential(t *testing.T) {
	r, _ := writerProtocolRigBeforePreparation(t)
	var actor string
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT owner_user_id FROM kaname.accounts WHERE id=$1`, r.a).Scan(&actor))
	otherRecipient := seedMemberUser(t, r.ctx, r.admin, r.a, "portable-credential-other-recipient")
	seed := tokenStorageTx(t, r.ctx, r.admin)
	role, binding := seedUserTokenLegacyHolder(t, r, seed, actor, "iam.user.*.update")
	require.NoError(t, seed.Commit(r.ctx))
	const holder = `SELECT allowed,logical_rows FROM kaname._authority_user_token_issue_holder_v1('user',$1,$2,$3)`
	for _, verb := range []string{"admin", "update", "get"} {
		t.Run("verb "+verb, func(t *testing.T) {
			tx := tokenStorageTx(t, r.ctx, r.admin)
			perm := "iam.user.*." + verb
			_, err := tx.Exec(r.ctx, `UPDATE kaname.roles SET permissions=jsonb_build_array($2::text) WHERE id=$1`, role, perm)
			require.NoError(t, err)
			var allows bool
			var cost int
			require.NoError(t, tx.QueryRow(r.ctx, holder, actor, time.Now(), 4096).Scan(&allows, &cost))
			expected := authzmap.BindingScopeRelations("cluster", domain.Role{Permissions: domain.Permissions{domain.Permission(perm)}})
			require.Equal(t, verb != "get", slices.Contains(expected, authzmap.Relation("system_admin")))
			require.False(t, allows)
			require.Positive(t, cost)
		})
	}
	for _, tc := range []struct {
		name, statement string
		args            []any
	}{
		{"role retired", `UPDATE kaname.roles SET live=false,retired_at=transaction_timestamp(),retired_reason='TEST' WHERE id=$1`, []any{role}},
		{"new rules suppress legacy permissions", `UPDATE kaname.roles SET rules='[{"module":"iam","resources":["user"],"verbs":["get"]}]' WHERE id=$1`, []any{role}},
		{"projection still pending", `INSERT INTO kaname.role_selector_verbs_pending(role_id) VALUES($1)`, []any{role}},
		{"different recipient with original emitted tuple", `UPDATE kaname.access_binding_subjects SET subject_id=$2 WHERE binding_id=$1`, []any{binding, otherRecipient}},
		{"different ledger subject", `UPDATE kaname.access_binding_emitted_tuples SET fga_user='user:other' WHERE binding_id=$1`, []any{binding}},
		{"resource subset", `UPDATE kaname.access_bindings SET target='{"resources":[{"type":"iam.user","id":"u"}]}' WHERE id=$1`, []any{binding}},
		{"expired binding", `UPDATE kaname.access_bindings SET created_at='2001-01-01',expires_at='2002-01-01' WHERE id=$1`, []any{binding}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tx := tokenStorageTx(t, r.ctx, r.admin)
			_, err := tx.Exec(r.ctx, tc.statement, tc.args...)
			require.NoError(t, err)
			var allows bool
			var cost int
			require.NoError(t, tx.QueryRow(r.ctx, holder, actor, time.Now(), 4096).Scan(&allows, &cost))
			require.False(t, allows)
		})
	}
	t.Run("shared work limit", func(t *testing.T) {
		tx := tokenStorageTx(t, r.ctx, r.admin)
		_, err := tx.Exec(r.ctx, holder, actor, time.Now(), 0)
		tokenStorageState(t, err, "54000")
	})
}

func TestUserTokenIssueWriteCodeRejectsDrift(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	pool, ctx := newCredQuotaDB(t)
	const query = `SELECT kaname._authority_user_token_issue_write_code_v1()`
	var ready bool
	require.NoError(t, pool.QueryRow(ctx, query).Scan(&ready))
	require.True(t, ready)
	for _, tc := range []struct{ name, statement string }{
		{"source role exposure", `GRANT EXECUTE ON FUNCTION kaname._authority_user_token_issue_holder_v1(text,text,timestamptz,integer) TO PUBLIC`},
		{"different apply caller", `ALTER FUNCTION kaname._authority_user_token_issue_apply_v1(text,text,kaname.user_oauth_clients,text,text,text,text,bigint,text,timestamptz,integer) SECURITY DEFINER`},
		{"alternate signed receipt", `CREATE FUNCTION kaname._authority_user_token_issue_receipt_v1(text) RETURNS boolean LANGUAGE sql AS $$SELECT false$$`},
		{"underlying reservation drift", `ALTER TABLE kaname.user_oauth_clients DISABLE TRIGGER authority_user_token_unique`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tx := tokenStorageTx(t, ctx, pool)
			_, err := tx.Exec(ctx, tc.statement)
			require.NoError(t, err)
			var intact bool
			require.NoError(t, tx.QueryRow(ctx, query).Scan(&intact))
			require.False(t, intact)
		})
	}
}
