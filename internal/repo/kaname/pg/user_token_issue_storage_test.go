// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"bytes"
	"context"
	"encoding/json"
	"testing"
	"time"

	coredb "github.com/PRO-Robotech/corelib/db"
	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/corelib/pgtest"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"
)

// Обычный InsertForActiveOwner, два настоящих индекса, quota trigger и запись
// аудита с заранее выбранным ID используют одно соединение и одну TX.
func TestUserTokenIssueStoragePublishesReservedAuditForInsertedCredential(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	pool, err := coredb.NewPool(ctx, pgtest.NewDB(t))
	require.NoError(t, err)
	defer pool.Close()
	// Подготовку и сверку образа вызывает владелец схемы. Обе операции остаются частными.
	var restricted int
	require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM pg_proc p
 WHERE p.oid=ANY(ARRAY[
 'kaname._authority_user_token_issue_prepare_image_v1(text,text,kaname.user_oauth_clients,text)'::regprocedure,
 'kaname._authority_user_token_issue_matches_image_v1(text,text,text,text)'::regprocedure])
 AND NOT p.prosecdef AND NOT EXISTS(
 SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner)`).Scan(&restricted))
	require.Equal(t, 2, restricted)
	bundle := nativeBoundaryBundle(t)
	for _, tc := range []struct {
		name         string
		kind         domain.CredentialKind
		rollbackKeys bool
		change       func(*domain.UserOAuthClient)
	}{
		{name: "KEYPAIR", kind: domain.CredentialKindKeypair},
		{name: "SECRET", kind: domain.CredentialKindSecret},
		{name: "released savepoint", kind: domain.CredentialKindSecret, rollbackKeys: true},
		{name: "different public key", kind: domain.CredentialKindKeypair, change: func(r *domain.UserOAuthClient) { r.PublicKeyPEM += "-other" }},
		{name: "longer secret lifetime", kind: domain.CredentialKindSecret, change: func(r *domain.UserOAuthClient) { *r.ExpiresAt = r.ExpiresAt.Add(time.Hour) }},
		{name: "different issuance moment", kind: domain.CredentialKindKeypair, change: func(r *domain.UserOAuthClient) { r.CreatedAt = r.CreatedAt.Add(-time.Minute) }},
		{name: "marked used at issuance", kind: domain.CredentialKindKeypair, change: func(r *domain.UserOAuthClient) { used := r.CreatedAt; r.LastUsedAt = &used }},
		{name: "different labels", kind: domain.CredentialKindSecret, change: func(r *domain.UserOAuthClient) { r.Labels["scope"] = "changed" }},
		{name: "different name", kind: domain.CredentialKindKeypair, change: func(r *domain.UserOAuthClient) { r.Name = "other" }},
		{name: "different description", kind: domain.CredentialKindKeypair, change: func(r *domain.UserOAuthClient) { r.Description = "other" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			kind := tc.kind
			tx, err := pool.Begin(ctx)
			require.NoError(t, err)
			defer func() { _ = tx.Rollback(ctx) }()
			id := ids.NewID(domain.PrefixUser)
			_, err = tx.Exec(ctx, `INSERT INTO kaname.users(id,account_id,external_id,email,display_name,invite_status,email_verified_at)
SELECT $1,id,$1,$1||'@example.invalid',$1,'ACTIVE',clock_timestamp() FROM kaname.accounts ORDER BY id LIMIT 1`, id)
			require.NoError(t, err)
			principal := operations.Principal{Type: "user", ID: id}
			call := operations.WithPrincipal(ctx, principal)
			actor := domain.Subject{Type: domain.SubjectTypeUser, ID: domain.SubjectID(id)}
			expiry := time.Now().UTC().Add(time.Hour)
			row := domain.UserOAuthClient{ID: domain.UserOAuthClientID(ids.NewID(domain.PrefixUserOAuthClient)), UserID: domain.UserID(id), CreatedByUserID: domain.UserID(id), CredentialKind: kind, CreatedAt: time.Now().UTC(), ExpiresAt: &expiry, Name: "fixture", Labels: domain.Labels{"scope": "initial"}}
			if kind == domain.CredentialKindKeypair {
				row.KeyAlgorithm = "ES256"
				row.PublicKeyPEM = "fixture-public-key"
			} else {
				row.SecretHash = bytes.Repeat([]byte{17}, 32)
			}
			a, err := prepareUserTokenIssueAuthority(call, bundle, actor, row.UserID, newNativePolicyQuestions())
			require.NoError(t, err)
			s, err := a.waitStorage(call, tx, &relverdict.AdministrativeReadBudget{}, row)
			require.NoError(t, err)
			require.NoError(t, s.audit.Validate())
			var prepared int
			require.NoError(t, tx.QueryRow(ctx, `SELECT count(*) FROM ONLY pg_temp.kaname_user_token_issue_image
 WHERE credential=$1 AND audit=$2 AND backend=pg_backend_pid() AND transaction_id=pg_current_xact_id_if_assigned()
 AND octet_length(image_digest)=32`, string(row.ID), string(s.audit)).Scan(&prepared))
			require.Equal(t, 1, prepared)
			require.ErrorIs(t, s.emit(call), kaname.ErrInvalidAuthorityFencePlan)
			if tc.rollbackKeys {
				_, err = tx.Exec(ctx, `SAVEPOINT before_keys`)
				require.NoError(t, err)
			}
			require.NoError(t, s.reserveCredential(call))
			if tc.rollbackKeys {
				_, err = tx.Exec(ctx, `ROLLBACK TO SAVEPOINT before_keys`)
				require.NoError(t, err)
				var refused *pgconn.PgError
				require.ErrorAs(t, s.emit(call), &refused)
				require.Equal(t, "42501", refused.Code)
				return
			}
			require.ErrorIs(t, s.emit(call), kaname.ErrSourceUnconfirmed)
			if tc.change != nil {
				tc.change(&row)
			}
			_, err = NewUserOAuthClientRepo(pool).InsertForActiveOwner(call, tx, principal, row)
			require.NoError(t, err)
			if tc.change != nil {
				require.ErrorIs(t, s.emit(call), kaname.ErrSourceUnconfirmed)
				var auditExists bool
				require.NoError(t, tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM kaname.audit_outbox WHERE id=$1)`, string(s.audit)).Scan(&auditExists))
				require.False(t, auditExists)
				return
			}
			// Тот же INSERT и тот же backend под другим актором/ID аудита не принадлежат этой подготовке.
			for _, other := range [][2]string{{"other", string(s.audit)}, {id, "different-audit"}} {
				var matches bool
				require.NoError(t, tx.QueryRow(ctx, `SELECT kaname._authority_user_token_issue_matches_image_v1('user',$1,$2,$3)`,
					other[0], string(row.ID), other[1]).Scan(&matches))
				require.False(t, matches)
			}
			require.NoError(t, s.emit(call))
			require.ErrorIs(t, s.emit(call), kaname.ErrInvalidAuthorityFencePlan)
			event := shared.UserTokenIssuedAuditEvent(id, row.UserID, row.ID, row.KeyAlgorithm)
			want, err := json.Marshal(event.Payload)
			require.NoError(t, err)
			var typ string
			var payload []byte
			require.NoError(t, tx.QueryRow(ctx, `SELECT event_type,event_payload FROM kaname.audit_outbox WHERE id=$1`, string(s.audit)).Scan(&typ, &payload))
			require.Equal(t, event.EventType, typ)
			require.JSONEq(t, string(want), string(payload))
			require.NoError(t, tx.Rollback(ctx))
			var remains bool
			require.NoError(t, pool.QueryRow(ctx, `SELECT EXISTS(SELECT FROM kaname.user_oauth_clients WHERE id=$1) OR EXISTS(SELECT FROM kaname.audit_outbox WHERE id=$2)`, string(row.ID), string(s.audit)).Scan(&remains))
			require.False(t, remains)
		})
	}
}
