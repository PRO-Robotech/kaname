// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"testing"

	"github.com/PRO-Robotech/corelib/operations"
	usertokens "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/user_tokens"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/clients"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/fga_outbox"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestUserTokenIssueRPCEnrolledGen1(t *testing.T) {
	r, owner := writerProtocolRigBeforePreparation(t)
	self := seedMemberUser(t, r.ctx, r.admin, r.a, "gen1-token-self")
	editor := seedMemberUser(t, r.ctx, r.admin, r.a, "gen1-token-account-editor")
	admin := seedMemberUser(t, r.ctx, r.admin, r.a, "gen1-token-cloud-admin")
	folded := seedMemberUser(t, r.ctx, r.admin, r.a, "gen1-token-role-editor")
	seed := tokenStorageTx(t, r.ctx, r.admin)
	_, err := seed.Exec(r.ctx, `UPDATE kaname.users SET email_verified_at=transaction_timestamp() WHERE id=ANY($1::text[])`, []string{self, editor, admin, folded})
	require.NoError(t, err)
	_, err = seed.Exec(r.ctx, `INSERT INTO kaname.cluster_admin_grants(id,cluster_id,subject_type,subject_id,granted_by)
VALUES($1,$2,'user',$3,$3)`, domain.NewKac127ID(domain.PrefixClusterAdminGrant), domain.ClusterSingletonID, admin)
	require.NoError(t, err)
	require.NoError(t, fga_outbox.EmitWriteTx(r.ctx, seed, []clients.RelationTuple{
		{User: "user:" + self, Relation: "subject", Object: "iam_user:" + self},
		{User: "user:" + admin, Relation: "system_admin", Object: "cluster:" + domain.ClusterSingletonID},
	}))
	seedUserTokenLegacyHolder(t, r, seed, folded, "vpc.network.*.update")
	require.NoError(t, seed.Commit(r.ctx))
	sevenCRUDSystemRelation(t, r, editor, "account", r.a, "editor")
	sevenCRUDSystemRelation(t, r, self, "account", r.b, "viewer")
	presentation := newUserTokenIssuePresentation(t, r, self, editor)
	require.NoError(t, owner.PrepareAuthorityBundle(r.ctx, r.bundle))
	seatPool, seatName, _ := roleActorFiniteLogin(t, r)
	seat := kanamepg.New(seatPool, nil)
	ops := shared.NewTerminalRefusalRepo(operations.NewRepo(r.runtime, "kaname"))
	issue := usertokens.NewIssueUserTokenUseCase(kanamepg.NewUserOAuthClientRepo(r.runtime), kanamepg.NewPoolTxBeginner(r.runtime), ops).
		WithIssuanceClock(kanamepg.NewSharedClock(r.runtime)).WithOwnIssuance()
	guarded := usertokens.NewHandler(issue, nil, nil).RequireIssueWriter()
	request := &iamv1.IssueUserTokenRequest{
		UserId: self, TtlSeconds: 300, CredentialKind: iamv1.CredentialKind_CREDENTIAL_KIND_SECRET,
	}
	asSelf := operations.WithPrincipal(r.ctx, operations.Principal{Type: "user", ID: self})
	asEditor := operations.WithPrincipal(r.ctx, operations.Principal{Type: "user", ID: editor})
	asFolded := operations.WithPrincipal(r.ctx, operations.Principal{Type: "user", ID: folded})
	_, err = kanamepg.NewStagedUserTokenIssueWriter(r.ctx, r.repo, seat, r.bundle)
	require.ErrorIs(t, err, kaname.ErrSemanticIdentityUnavailable)
	op, err := guarded.Issue(asSelf, request)
	require.Nil(t, op)
	require.Equal(t, codes.Unavailable, status.Code(err))

	id := r.bundle.Identity()
	const install = `SELECT kaname.authority_user_token_issue_install_v1($1::regrole,$2::regrole,$3,$4,$5,0,'')`
	_, err = r.runtime.Exec(r.ctx, install, r.role, seatName, id.ModelID, id.CatalogID, id.ProjectorVersion)
	tokenStorageState(t, err, "42501")
	_, err = r.admin.Exec(r.ctx, install, r.role, seatName, id.ModelID, id.CatalogID, id.ProjectorVersion)
	require.NoError(t, err)
	active, err := r.repo.UserTokenIssueAdmissionActive(r.ctx)
	require.NoError(t, err)
	require.True(t, active)
	const gen1Entry = "kaname.authority_user_token_issue_enter_gen1_v1(text,text,text,jsonb,oid,text)"
	const genericEntry = "kaname.authority_protocol_enter_full_v2(text,text[],jsonb,text,text,text,text,text,jsonb)"
	var seatCanEnter, seatCanEnterGeneric, runtimeCanEnter bool
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT has_function_privilege($1,$3,'EXECUTE'),
	   has_function_privilege($1,$4,'EXECUTE'),has_function_privilege($2,$3,'EXECUTE')`,
		seatName, r.role, gen1Entry, genericEntry).Scan(&seatCanEnter, &seatCanEnterGeneric, &runtimeCanEnter))
	require.True(t, seatCanEnter)
	require.False(t, seatCanEnterGeneric)
	require.False(t, runtimeCanEnter)
	var runtimeCanTruncate bool
	require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT has_table_privilege(current_user,
		'kaname.user_oauth_clients','TRUNCATE')`).Scan(&runtimeCanTruncate))
	require.True(t, runtimeCanTruncate, "the row writer guard must carry the protection even with stock runtime grants")

	var expected int
	for _, phase := range []string{"prepared", "active"} {
		t.Run(phase, func(t *testing.T) {
			if phase == "active" {
				require.NoError(t, owner.ActivateAuthorityBundle(r.ctx, r.bundle))
			}
			writer, err := kanamepg.NewStagedUserTokenIssueWriter(r.ctx, r.repo, seat, r.bundle)
			require.NoError(t, err)
			handler, err := guarded.WithIssueWriter(writer)
			require.NoError(t, err)

			denied, err := handler.Issue(asEditor, request)
			require.NoError(t, err)
			require.EqualValues(t, codes.PermissionDenied, denied.GetError().GetCode())
			require.Nil(t, denied.GetResponse())
			methodAllowed, err := presentation.checker.Check(asFolded, "user:"+folded, "system_admin", "cluster:"+domain.ClusterSingletonID)
			require.NoError(t, err)
			require.True(t, methodAllowed)
			denied, err = handler.Issue(asFolded, request)
			require.NoError(t, err)
			require.EqualValues(t, codes.PermissionDenied, denied.GetError().GetCode())
			require.Nil(t, denied.GetResponse())
			for _, kind := range []iamv1.CredentialKind{iamv1.CredentialKind_CREDENTIAL_KIND_SECRET, iamv1.CredentialKind_CREDENTIAL_KIND_KEYPAIR} {
				issued, err := handler.Issue(asSelf, &iamv1.IssueUserTokenRequest{
					UserId: self, TtlSeconds: 300, CredentialKind: kind,
				})
				require.NoError(t, err)
				var response iamv1.IssueUserTokenResponse
				if kind == iamv1.CredentialKind_CREDENTIAL_KIND_SECRET {
					require.True(t, issued.GetDone())
					require.Nil(t, issued.GetError())
					require.NoError(t, issued.GetResponse().UnmarshalTo(&response))
				} else {
					completed := awaitOperation(t, asSelf, ops, issued.GetId())
					require.Nil(t, completed.Error)
					require.NoError(t, completed.Response.UnmarshalTo(&response))
				}
				require.Equal(t, kind, response.GetToken().GetCredentialKind())
				presentation.requirePortableHolder(t, r, &response, self)
				expected++

				var credentials, audits, exact int
				require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT
				 (SELECT count(*) FROM ONLY kaname.user_oauth_clients WHERE user_id=$1),
				 (SELECT count(*) FROM ONLY kaname.audit_outbox WHERE event_type='iam.user_token.issued'
				   AND event_payload->>'user_id'=$1),
				 (SELECT count(*) FROM ONLY kaname.user_oauth_clients c JOIN ONLY kaname.audit_outbox a
				   ON a.event_type='iam.user_token.issued' AND a.event_payload->>'token_id'=c.id
				   AND a.event_payload->>'actor'=c.user_id AND a.xmin=c.xmin
				   WHERE c.user_id=$1 AND c.id=$2
				     AND CASE c.credential_kind WHEN 'SECRET' THEN octet_length(c.secret_hash)=32
				         WHEN 'KEYPAIR' THEN c.key_algorithm='ES256' AND c.public_key_pem<>'' ELSE false END)`,
					self, response.GetToken().GetId()).Scan(&credentials, &audits, &exact))
				require.Equal(t, [3]int{expected, expected, 1}, [3]int{credentials, audits, exact})
			}

			if phase == "prepared" {
				t.Run("admin-source-expires-during-storage-wait", func(t *testing.T) {
					requireUserTokenIssueAdminSourceExpiresOnWait(t, r, handler, presentation, request, admin, seatName)
				})
				expected++
			}

			_, err = r.runtime.Exec(r.ctx, `TRUNCATE ONLY kaname.user_oauth_clients`)
			tokenStorageState(t, err, "42501")
		})
	}
}
