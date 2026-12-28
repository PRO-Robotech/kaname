// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"testing"
	"time"

	operationpb "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/corelib/operations"
	usertokens "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/user_tokens"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/authzsnapshot"
	"github.com/PRO-Robotech/kaname/internal/clients"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/fga_outbox"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

func TestUserTokenIssueRPCEnrolledFullWriterCommitsAndRefusesFallback(t *testing.T) {
	r, owner := writerProtocolRigBeforePreparation(t)
	user := string(mustSeedUser(t, r.ctx, r.admin, "enrolled-user-token"))
	recoveryOwner := string(mustSeedUser(t, r.ctx, r.admin, "issue-recovery-owner"))
	outsider := string(mustSeedUser(t, r.ctx, r.admin, "enrolled-user-token-outsider"))
	folded := string(mustSeedUser(t, r.ctx, r.admin, "enrolled-user-token-role-editor"))
	seed := tokenStorageTx(t, r.ctx, r.admin)
	_, err := seed.Exec(r.ctx, `UPDATE kaname.users SET email_verified_at=transaction_timestamp() WHERE id IN ($1,$2,$3,$4)`, user, outsider, folded, recoveryOwner)
	require.NoError(t, err)
	require.NoError(t, fga_outbox.EmitWriteTx(r.ctx, seed, []clients.RelationTuple{
		{User: "user:" + user, Relation: "subject", Object: "iam_user:" + user},
		{User: "user:" + recoveryOwner, Relation: "subject", Object: "iam_user:" + recoveryOwner},
	}))
	seedUserTokenLegacyHolder(t, r, seed, folded, "vpc.network.*.update")
	require.NoError(t, seed.Commit(r.ctx))
	sevenCRUDSystemRelation(t, r, user, "account", r.b, "viewer")
	presentation := newUserTokenIssuePresentation(t, r, user, outsider)
	historyAdmin := seedCredentialHistoryAdmin(t, r)
	require.NoError(t, owner.PrepareAuthorityBundle(r.ctx, r.bundle))
	seat, name, _ := roleActorFiniteLogin(t, r)
	seat, commits := observeIssuanceCommits(t, r, seat)
	ordinary, _ := fullContractActivate(t, r)
	repo := kanamepg.New(seat, nil)
	contract, err := kanamepg.NewFullWriterContract(r.ctx, repo, r.bundle)
	require.NoError(t, err)
	full, err := repo.WithFullWriterContract(contract)
	require.NoError(t, err)
	enrolled, err := kanamepg.NewRolePolicyWriters(r.ctx, ordinary, full, r.bundle)
	require.NoError(t, err)
	_, err = kanamepg.NewEnrolledUserTokenIssueWriter(r.ctx, enrolled, 0, "")
	require.ErrorIs(t, err, kaname.ErrSemanticIdentityUnavailable)
	const prewait = `kaname.authority_user_token_issue_prewait_v1(text,text,kaname.user_oauth_clients,text,text,text,text,bigint,text)`
	const execute = `kaname.authority_user_token_issue_execute_v1(text,text,kaname.user_oauth_clients,text,text,text,text,bigint,text,timestamptz,integer)`
	const install = `SELECT kaname.authority_user_token_issue_install_v1($1::regrole,$2::regrole,$3,$4,$5,$6,$7)`
	const uninstall = `SELECT kaname.authority_user_token_issue_uninstall_v1()`
	id := r.bundle.Identity()
	var canonical, broadened, narrowed, unrelated bool
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT
	 kaname._authority_user_token_issue_model_v1(model_source),
	 kaname._authority_user_token_issue_model_v1(replace(model_source,'define token_issuer: subject','define token_issuer: subject or admin')),
	 kaname._authority_user_token_issue_model_v1(replace(model_source,'define system_admin: [user, service_account]','define system_admin: [user]')),
	 kaname._authority_user_token_issue_model_v1(model_source || E'\ntype extra_publication_type\n  relations\n    define reader: [user]\n')
	 FROM kaname.authority_bundle_handoff WHERE singleton`).Scan(&canonical, &broadened, &narrowed, &unrelated))
	require.True(t, canonical)
	require.False(t, broadened)
	require.False(t, narrowed)
	require.True(t, unrelated)
	direct := func() error {
		t.Helper()
		tx := tokenStorageTx(t, r.ctx, r.runtime)
		_, err := tx.Exec(r.ctx, `INSERT INTO kaname.user_oauth_clients
		 (id,user_id,description,created_by_user_id,created_at,expires_at,public_key_pem,key_algorithm,name,labels,credential_kind,secret_hash)
		 VALUES ($1,$2,'',$2,now(),now()+interval '1 hour','','','compatibility','{}','SECRET',sha256(convert_to($1,'UTF8')))`,
			ids.NewID(domain.PrefixUserOAuthClient), user)
		require.NoError(t, tx.Rollback(r.ctx))
		return err
	}
	require.NoError(t, direct())
	_, err = r.runtime.Exec(r.ctx, install, r.role, name, id.ModelID, id.CatalogID, id.ProjectorVersion, 0, "")
	tokenStorageState(t, err, "42501")
	_, err = r.admin.Exec(r.ctx, install, name, r.role, id.ModelID, id.CatalogID, id.ProjectorVersion, 0, "")
	tokenStorageState(t, err, "42501")
	// Foreign grant makes activation fail atomically. Existing writers still
	// work, and the executor has acquired no command through the failed install.
	_, err = r.admin.Exec(r.ctx, "GRANT EXECUTE ON FUNCTION "+prewait+" TO "+pgx.Identifier{r.role}.Sanitize())
	require.NoError(t, err)
	_, err = r.admin.Exec(r.ctx, install, r.role, name, id.ModelID, id.CatalogID, id.ProjectorVersion, 0, "")
	tokenStorageState(t, err, "55000")
	var seatCanExecute bool
	require.NoError(t, seat.QueryRow(r.ctx, `SELECT has_function_privilege(current_user,$1,'EXECUTE')`, execute).Scan(&seatCanExecute))
	require.False(t, seatCanExecute)
	require.NoError(t, direct())
	_, err = r.admin.Exec(r.ctx, "REVOKE EXECUTE ON FUNCTION "+prewait+" FROM "+pgx.Identifier{r.role}.Sanitize())
	require.NoError(t, err)
	_, err = r.admin.Exec(r.ctx, install, r.role, name, id.ModelID, id.CatalogID, id.ProjectorVersion, 0, "")
	require.NoError(t, err)
	tokenStorageState(t, direct(), "42501")
	// Raw INSERT remains an ordinary table privilege needed by the original
	// business contract. The table guard enforces the signed entry on use.
	var ordinaryCanInsert bool
	require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT has_table_privilege(current_user,'kaname.user_oauth_clients','INSERT')`).Scan(&ordinaryCanInsert))
	require.True(t, ordinaryCanInsert)
	var ordinaryCanExecute bool
	require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT has_function_privilege(current_user,$1,'EXECUTE')
	 OR has_function_privilege(current_user,$2,'EXECUTE')`, prewait, execute).Scan(&ordinaryCanExecute))
	require.False(t, ordinaryCanExecute)
	writer, err := kanamepg.NewEnrolledUserTokenIssueWriter(r.ctx, enrolled, 0, "")
	require.NoError(t, err)
	ops := operationRecoveryRepo(t, r.runtime)
	uc := usertokens.NewIssueUserTokenUseCase(kanamepg.NewUserOAuthClientRepo(r.runtime), kanamepg.NewPoolTxBeginner(r.runtime), ops).
		WithIssuanceClock(kanamepg.NewSharedClock(r.runtime)).WithOwnIssuance().WithIssueWriter(writer)
	handler := usertokens.NewHandler(uc, nil, nil)
	call := operations.WithPrincipal(r.ctx, operations.Principal{Type: "user", ID: user})
	other := operations.WithPrincipal(r.ctx, operations.Principal{Type: "user", ID: outsider})
	foldedPrincipal := operations.Principal{Type: "user", ID: folded}
	asFolded := operations.WithPrincipal(r.ctx, foldedPrincipal)
	denied, err := handler.Issue(other, &iamv1.IssueUserTokenRequest{UserId: user, TtlSeconds: 3600, CredentialKind: iamv1.CredentialKind_CREDENTIAL_KIND_SECRET})
	require.NoError(t, err)
	require.EqualValues(t, codes.PermissionDenied, denied.GetError().GetCode())
	require.Nil(t, denied.GetResponse())
	methodAllowed, err := presentation.checker.Check(asFolded, "user:"+folded, "system_admin", "cluster:"+domain.ClusterSingletonID)
	require.NoError(t, err)
	require.True(t, methodAllowed)
	denied, err = handler.Issue(asFolded, &iamv1.IssueUserTokenRequest{
		UserId: user, TtlSeconds: 3600, CredentialKind: iamv1.CredentialKind_CREDENTIAL_KIND_SECRET,
	})
	require.NoError(t, err)
	require.EqualValues(t, codes.PermissionDenied, denied.GetError().GetCode())
	require.Nil(t, denied.GetResponse())
	for _, kind := range []iamv1.CredentialKind{iamv1.CredentialKind_CREDENTIAL_KIND_SECRET, iamv1.CredentialKind_CREDENTIAL_KIND_KEYPAIR} {
		op, err := handler.Issue(call, &iamv1.IssueUserTokenRequest{UserId: user, TtlSeconds: 3600, CredentialKind: kind})
		require.NoError(t, err)
		response := requireUserTokenDirectIssue(t, call, ops, op, kind)
		commits.requireUserIssue(t, op.GetId())
		presentation.requirePortableHolder(t, r, response, user)
		var exact bool
		require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT EXISTS(SELECT FROM kaname.user_oauth_clients c
 JOIN kaname.audit_outbox a ON a.event_type='iam.user_token.issued' AND a.event_payload->>'resource_id'=c.id
 WHERE c.id=$1 AND c.user_id=$2 AND a.event_payload->>'actor'=$2)`, response.GetToken().GetId(), user).Scan(&exact))
		require.True(t, exact)
	}
	t.Run("commit-recovery", func(t *testing.T) {
		route := credentialRecoveryRoute{
			table: "kaname.user_oauth_clients", targetColumn: "user_id", target: recoveryOwner, event: "iam.user_token.issued", auditKey: "resource_id",
			actor: recoveryOwner, outsider: outsider, admin: historyAdmin,
			issuer: func(t *testing.T, runtime, executor *pgxpool.Pool) credentialRecoveryCall {
				roles := groupCreationRoleWriters(t, r, ordinary, executor)
				writer, err := kanamepg.NewEnrolledUserTokenIssueWriter(r.ctx, roles, 0, "")
				require.NoError(t, err)
				ops := operationRecoveryRepo(t, runtime)
				uc := usertokens.NewIssueUserTokenUseCase(kanamepg.NewUserOAuthClientRepo(runtime), kanamepg.NewPoolTxBeginner(runtime), ops).
					WithIssuanceClock(kanamepg.NewSharedClock(runtime)).WithOwnIssuance().WithIssueWriter(writer)
				h := usertokens.NewHandler(uc, nil, nil)
				return func(ctx context.Context, kind iamv1.CredentialKind, name string) (*operationpb.Operation, error) {
					return h.Issue(ctx, &iamv1.IssueUserTokenRequest{UserId: recoveryOwner, TtlSeconds: 3600, CredentialKind: kind, Name: name})
				}
			},
		}
		testCredentialCommitRecovery(t, r, seat, route)
		t.Run("substituted-admissions", func(t *testing.T) {
			testCredentialAdmissionSubstitutions(t, r, route)
		})
		t.Run("cancel-wins", func(t *testing.T) {
			testCredentialIssueLosesFence(t, r, seat, route, true)
		})
		t.Run("recovery-wins", func(t *testing.T) {
			testCredentialIssueLosesFence(t, r, seat, route, false)
		})
		t.Run("independent-admissions", func(t *testing.T) {
			testCredentialIssueQuota(t, r, seat, route, "iam.user.credential")
		})
	})
	active, err := owner.BootstrapCatalogPublication(r.ctx, r.bundle, nil)
	require.NoError(t, err)
	snapshot, err := kanamepg.NewCatalogRepo(r.runtime).LoadActivePublication(call)
	require.NoError(t, err)
	pinned, err := authzsnapshot.WithContext(call, &snapshot)
	require.NoError(t, err)
	publishedRepo := func(base *kanamepg.Repository) *kanamepg.Repository {
		t.Helper()
		c, err := kanamepg.NewPublishedFullWriterContract(pinned, base, active)
		require.NoError(t, err)
		published, err := base.WithFullWriterContract(c)
		require.NoError(t, err)
		return published
	}
	_, err = r.admin.Exec(r.ctx, install, r.role, name, id.ModelID, id.CatalogID, id.ProjectorVersion, 0, "")
	tokenStorageState(t, err, "42501")
	_, err = r.admin.Exec(r.ctx, install, r.role, name, id.ModelID, id.CatalogID, id.ProjectorVersion, active.Revision, active.Digest)
	require.NoError(t, err)
	newSeat, err := kanamepg.NewRolePolicyWriters(pinned, publishedRepo(r.repo), publishedRepo(repo), active.Bundle)
	require.NoError(t, err)
	writer, err = kanamepg.NewEnrolledUserTokenIssueWriter(pinned, newSeat, active.Revision, active.Digest)
	require.NoError(t, err)
	publishedHandler := usertokens.NewHandler(uc.WithIssueWriter(writer), nil, nil)
	request := &iamv1.IssueUserTokenRequest{UserId: user, TtlSeconds: 3600, CredentialKind: iamv1.CredentialKind_CREDENTIAL_KIND_SECRET}
	denied, err = publishedHandler.Issue(operations.WithPrincipal(pinned, foldedPrincipal), request)
	require.NoError(t, err)
	require.EqualValues(t, codes.PermissionDenied, denied.GetError().GetCode())
	require.Nil(t, denied.GetResponse())
	unpinned, err := publishedHandler.Issue(call, request)
	if err == nil {
		require.EqualValues(t, codes.Unavailable, unpinned.GetError().GetCode())
		require.Nil(t, unpinned.GetResponse())
	} else {
		require.Equal(t, codes.Unavailable, status.Code(err))
	}
	publishedOp, err := publishedHandler.Issue(pinned, request)
	require.NoError(t, err)
	publishedResponse := requireUserTokenDirectIssue(t, pinned, ops, publishedOp, iamv1.CredentialKind_CREDENTIAL_KIND_SECRET)
	presentation.requirePortableHolder(t, r, publishedResponse, user)
	credential := publishedResponse.GetToken().GetId()
	publishedKey, err := publishedHandler.Issue(pinned, &iamv1.IssueUserTokenRequest{
		UserId: user, TtlSeconds: 3600, CredentialKind: iamv1.CredentialKind_CREDENTIAL_KIND_KEYPAIR,
	})
	require.NoError(t, err)
	keyResponse := requireUserTokenDirectIssue(t, pinned, ops, publishedKey, iamv1.CredentialKind_CREDENTIAL_KIND_KEYPAIR)
	presentation.requirePortableHolder(t, r, keyResponse, user)
	legacy := tokenStorageTx(t, r.ctx, r.runtime)
	require.NoError(t, kanamepg.NewUserOAuthClientRepo(r.runtime).TouchLastUsed(r.ctx, legacy, domain.UserOAuthClientID(credential), time.Now().UTC()))
	require.NoError(t, legacy.Commit(r.ctx))
	_, err = r.runtime.Exec(r.ctx, `UPDATE kaname.user_oauth_clients SET expires_at=NULL WHERE id=$1`, credential)
	tokenStorageState(t, err, "42501")
	removal := tokenStorageTx(t, r.ctx, r.runtime)
	command, err := removal.Exec(r.ctx, `DELETE FROM kaname.user_oauth_clients WHERE id=$1`, credential)
	require.NoError(t, err)
	require.EqualValues(t, 1, command.RowsAffected())
	require.NoError(t, removal.Rollback(r.ctx))

	_, err = r.admin.Exec(r.ctx, "REVOKE EXECUTE ON FUNCTION "+execute+" FROM "+pgx.Identifier{name}.Sanitize())
	require.NoError(t, err)
	_, err = kanamepg.NewEnrolledUserTokenIssueWriter(pinned, newSeat, active.Revision, active.Digest)
	require.ErrorIs(t, err, kaname.ErrSemanticIdentityUnavailable)
	// Even a writer selected before revocation must roll back and never fall
	// through to the ordinary repo or expose a response credential.
	failed, err := publishedHandler.Issue(pinned, request)
	if err == nil {
		require.NotNil(t, failed)
		require.EqualValues(t, codes.Unavailable, failed.GetError().GetCode())
		require.Nil(t, failed.GetResponse())
	} else {
		require.Equal(t, codes.Unavailable, status.Code(err))
	}
	var count, events int
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT (SELECT count(*) FROM kaname.user_oauth_clients WHERE user_id=$1),
 (SELECT count(*) FROM kaname.audit_outbox WHERE event_type='iam.user_token.issued' AND event_payload->>'user_id'=$1)`, user).Scan(&count, &events))
	require.Equal(t, 4, count)
	require.Equal(t, 4, events)
	tokenStorageState(t, direct(), "42501")
	_, err = seat.Exec(r.ctx, uninstall)
	tokenStorageState(t, err, "42501")
	_, err = r.admin.Exec(r.ctx, uninstall)
	require.NoError(t, err)
	require.NoError(t, direct())
	_, err = kanamepg.NewEnrolledUserTokenIssueWriter(pinned, newSeat, active.Revision, active.Digest)
	require.ErrorIs(t, err, kaname.ErrSemanticIdentityUnavailable)
}

// Compare the direct response with the actual stored Operation, without
// formatting private fields into a failure message.
func requireUserTokenDirectIssue(t *testing.T, ctx context.Context, ops operations.Repo, op *operationpb.Operation, kind iamv1.CredentialKind) *iamv1.IssueUserTokenResponse {
	t.Helper()
	saved := awaitOperation(t, ctx, ops, op.GetId())
	requirePublicIssueReads(t, ctx, ops, saved)
	require.True(t, op.GetDone() && op.GetError() == nil && saved.Done && saved.Error == nil)
	require.Equal(t, op.GetId(), saved.ID)
	var issued, receipt iamv1.IssueUserTokenResponse
	require.NoError(t, op.GetResponse().UnmarshalTo(&issued))
	require.NoError(t, saved.Response.UnmarshalTo(&receipt))
	require.Equal(t, kind, issued.GetToken().GetCredentialKind())
	if kind == iamv1.CredentialKind_CREDENTIAL_KIND_SECRET {
		require.True(t, issued.GetSecret() != "" && issued.GetPrivateKeyPem() == "")
	} else {
		require.True(t, issued.GetPrivateKeyPem() != "" && issued.GetSecret() == "")
	}
	public := proto.Clone(&issued).(*iamv1.IssueUserTokenResponse)
	public.Secret, public.PrivateKeyPem = "", ""
	require.True(t, proto.Equal(public, &receipt), "saved issuance must contain only the public fields")
	return &issued
}

// Exercise the owner-filtered production read twice. Comparing only the
// database bytes would miss accidental changes during HTTP/gRPC projection.
func requirePublicIssueReads(t *testing.T, ctx context.Context, ops operations.Repo, saved *operations.Operation) {
	t.Helper()
	reader := shared.PublicOperationHandler(ops)
	for i := 0; i < 2; i++ {
		got, err := reader.Get(ctx, &operationpb.GetOperationRequest{OperationId: saved.ID})
		require.NoError(t, err)
		require.True(t, got.GetDone() && got.GetError() == nil && got.GetId() == saved.ID)
		require.True(t, proto.Equal(got.GetResponse(), saved.Response), "Get changed the public receipt")
	}
	history := shared.HistoryOperationToProto(saved)
	require.True(t, history.GetMetadata() == nil && history.GetPrincipalId() == "" && history.GetResponse().GetTypeUrl() == "type.googleapis.com/google.protobuf.Empty")
}
