// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	operationpb "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/credsecret"
	"github.com/PRO-Robotech/kaname/internal/presentedcred"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/testsupport/installruntime"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
)

func TestUserTokenIssueNativePublicGRPCCutover(t *testing.T) {
	if testing.Short() || os.Getenv("KANAME_USER_TOKEN_PUBLIC_ACCEPTANCE") != "1" {
		t.Skip("requires the leased native user-token stand and KANAME_RID artifacts")
	}
	f := newInstallationNativeWorldConfigured(t, 7200, "", false, false, nativeWorldOptions{
		boundedPostgres: true,
		operatorOnly:    true,
	})
	ctx, pool := f.given.ctx, f.given.pool
	stop, cancel := context.WithTimeout(ctx, 20*time.Second)
	err := f.session.Stop(stop)
	cancel()
	require.NoError(t, err)

	owner := kanamepg.New(pool, nil)
	_, bundle := fullStartupTestBundle(t, ctx, pool)
	publication, err := owner.BootstrapCatalogPublication(ctx, bundle, nil)
	require.NoError(t, err)
	primary := provisionNativeRuntime(t, f, filepath.Join(f.session.Root, "token-runtime-grants.log"))
	executor := primary.Copy()
	executor.User, executor.Password = fullStartupRestrictedLogin(t, ctx, pool)
	f.secrets = append(f.secrets, executor.Password)
	_, err = pool.Exec(ctx, `SELECT kaname.authority_role_actor_login_configure_v1($1::regrole,$2::regrole)`, primary.User, executor.User)
	require.NoError(t, err)

	// A получает тот же FULL профиль и тот же LOGIN, что и B, до активации владельцем.
	a := startNativeAccessLabelReplica(t, f, "token-before", installruntime.DefaultNativePorts(), primary, executor)
	ridAwaitRoleProjectionsAt(t, ctx, a.process, "token-before")
	f.renewOperator(t, ctx)
	uid := f.operator.UserID()
	caller := metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+f.operator.Bearer())
	request := &iamv1.IssueUserTokenRequest{UserId: uid, CredentialKind: iamv1.CredentialKind_CREDENTIAL_KIND_SECRET, TtlSeconds: 3600}
	pki := filepath.Join(f.session.Root, "pki")
	clientA := iamv1.NewUserTokenServiceClient(nativePublicGRPC(t, pki, a.ports.PublicGRPC))
	issue := func(client iamv1.UserTokenServiceClient) *operationpb.Operation {
		t.Helper()
		call, cancel := context.WithTimeout(caller, 30*time.Second)
		defer cancel()
		op, err := client.Issue(call, request)
		require.NoError(t, err)
		require.NotEmpty(t, op.GetId())
		require.True(t, op.GetDone())
		return op
	}
	type issuedCounts struct{ credentials, events int }
	counts := func() issuedCounts {
		t.Helper()
		var n issuedCounts
		require.NoError(t, pool.QueryRow(ctx, `SELECT
 (SELECT count(*) FROM kaname.user_oauth_clients WHERE user_id=$1),
 (SELECT count(*) FROM kaname.audit_outbox WHERE event_type='iam.user_token.issued' AND event_payload->>'user_id'=$1)`, uid).Scan(&n.credentials, &n.events))
		return n
	}
	refused := func(client iamv1.UserTokenServiceClient) codes.Code {
		t.Helper()
		call, cancel := context.WithTimeout(caller, 30*time.Second)
		defer cancel()
		op, err := client.Issue(call, request)
		require.Nil(t, op)
		code := status.Code(err)
		require.Equal(t, codes.Unavailable, code)
		return code
	}
	before := counts()
	refused(clientA)
	require.Equal(t, before, counts())

	id := bundle.Identity()
	_, err = pool.Exec(ctx, `SELECT kaname.authority_user_token_issue_install_v1($1::regrole,$2::regrole,$3,$4,$5,$6,$7)`,
		primary.User, executor.User, id.ModelID, id.CatalogID, id.ProjectorVersion, publication.Revision, publication.Digest)
	require.NoError(t, err)
	denied := refused(clientA)
	require.Equal(t, before, counts())
	a.assertContinuing(t)

	b := startNativeAccessLabelReplica(t, f, "token-after", installruntime.SecondNativePorts(), primary, executor)
	require.NotEqual(t, a.pid, b.pid)
	ridAwaitRoleProjectionsAt(t, ctx, b.process, "token-after")
	connB := nativePublicGRPC(t, pki, b.ports.PublicGRPC)
	clientB := iamv1.NewUserTokenServiceClient(connB)
	operationClient := operationpb.NewOperationServiceClient(connB)
	issued := issue(clientB)
	call, cancelCall := context.WithTimeout(caller, 30*time.Second)
	defer cancelCall()
	credential, secret := requireNativeIssuedSecret(t, f, call, operationClient, issued)
	afterSecond := counts()
	require.Equal(t, issuedCounts{before.credentials + 1, before.events + 1}, afterSecond)

	identity := iamv1.NewAuthorizeServiceClient(connB)
	presentation := metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+secret)
	present, cancelPresentation := context.WithTimeout(presentation, 5*time.Second)
	me, err := identity.WhoAmI(present, &iamv1.WhoAmIRequest{})
	cancelPresentation()
	require.Equal(t, codes.OK, status.Code(err), "issued credential must reach WhoAmI")
	require.Equal(t, uid, me.GetUserId())
	require.Equal(t, "user:"+uid, me.GetSubject())

	revoked, err := clientB.Revoke(call, &iamv1.RevokeUserTokenRequest{UserId: uid, TokenId: credential})
	require.NoError(t, err)
	require.NotEmpty(t, revoked.GetId())
	revokeOperation := &operationpb.GetOperationRequest{OperationId: revoked.GetId()}
	var completed *operationpb.Operation
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		var readErr error
		completed, readErr = operationClient.Get(call, revokeOperation)
		require.NoError(c, readErr)
		require.True(c, completed.GetDone())
	}, 15*time.Second, 30*time.Millisecond)
	require.Equal(t, revoked.GetId(), completed.GetId())
	require.Nil(t, completed.GetError())
	var response iamv1.RevokeUserTokenResponse
	require.NotNil(t, completed.GetResponse())
	require.NoError(t, completed.GetResponse().UnmarshalTo(&response))
	require.Equal(t, credential, response.GetTokenId())
	require.NotNil(t, response.GetRevokedAt())

	var remaining, revocations int
	require.NoError(t, pool.QueryRow(ctx, `SELECT
 (SELECT count(*) FROM kaname.user_oauth_clients WHERE user_id=$1 AND id=$2),
 (SELECT count(*) FROM kaname.audit_outbox WHERE event_type='iam.user_token.revoked'
 AND event_payload->>'actor'=$1 AND event_payload->>'user_id'=$1 AND event_payload->>'token_id'=$2)`,
		uid, credential).Scan(&remaining, &revocations))
	require.Zero(t, remaining)
	require.Equal(t, 1, revocations)
	afterRevoke := counts()
	require.Equal(t, issuedCounts{before.credentials, afterSecond.events}, afterRevoke)

	presentAgain, cancelAgain := context.WithTimeout(presentation, 5*time.Second)
	me, err = identity.WhoAmI(presentAgain, &iamv1.WhoAmIRequest{})
	cancelAgain()
	refusal := status.Convert(err)
	require.Equal(t, codes.Unauthenticated, refusal.Code())
	require.True(t, refusal.Message() == presentedcred.RefusalMessage, "revoked credential must receive the canonical authentication refusal")
	require.Zero(t, len(refusal.Proto().GetDetails()))
	require.True(t, me == nil, "revoked credential must not receive an identity")

	a.assertContinuing(t)
	b.assertContinuing(t)
	result, err := json.Marshal(struct {
		SchemaVersion       int                                   `json:"schema_version"`
		PublicationRevision int64                                 `json:"publication_revision"`
		CredentialsAdded    int                                   `json:"credentials_added"`
		EventsAdded         int                                   `json:"audit_events_added"`
		CredentialsRevoked  int                                   `json:"credentials_revoked"`
		RevokeEventsAdded   int                                   `json:"revoke_audit_events_added"`
		OldReplicaError     int32                                 `json:"old_replica_error"`
		Replicas            []nativeAccessLabelReplicaObservation `json:"replicas"`
	}{
		SchemaVersion: 2, PublicationRevision: publication.Revision,
		CredentialsAdded:   afterSecond.credentials - before.credentials,
		EventsAdded:        afterSecond.events - before.events,
		CredentialsRevoked: afterSecond.credentials - afterRevoke.credentials,
		RevokeEventsAdded:  revocations,
		OldReplicaError:    int32(denied),
		Replicas:           []nativeAccessLabelReplicaObservation{a.observation(t), b.observation(t)},
	})
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(f.session.Root, "user-token-public-cutover-observations.json"), append(result, '\n'), 0600))
}

// Сверяем разовый секрет с верификатором и публичный ответ Get с сохранённым.
func requireNativeIssuedSecret(t *testing.T, f *installationNativeWorld, ctx context.Context,
	client operationpb.OperationServiceClient, op *operationpb.Operation,
) (credential, secret string) {
	t.Helper()
	require.True(t, op.GetError() == nil, "SECRET issue operation failed with code %d", op.GetError().GetCode())
	require.NotNil(t, op.GetResponse())
	var response iamv1.IssueUserTokenResponse
	require.True(t, op.GetResponse().UnmarshalTo(&response) == nil, "cannot decode inline issue response")
	secret = response.GetSecret()
	f.secrets = append(f.secrets, secret)
	parsed, err := credsecret.Parse(secret)
	require.True(t, err == nil, "inline response must carry a valid credential")
	credential = response.GetToken().GetId()
	require.NotEmpty(t, credential)
	require.Equal(t, credential, parsed.CredentialID)
	var verifier []byte
	var saved anypb.Any
	require.NoError(t, f.given.pool.QueryRow(ctx, `SELECT c.secret_hash,o.response_type,o.response_data
 FROM kaname.user_oauth_clients c JOIN kaname.audit_outbox a ON a.event_type='iam.user_token.issued'
 AND a.event_payload->>'actor'=c.user_id AND a.event_payload->>'user_id'=c.user_id
 AND a.event_payload->>'token_id'=c.id AND a.event_payload->>'resource_id'=c.id AND a.xmin=c.xmin
 JOIN kaname.operations o ON o.id=$3 AND o.done AND o.error_code IS NULL AND o.principal_type='user' AND o.principal_id=c.user_id
 WHERE c.user_id=$1 AND c.created_by_user_id=c.user_id AND c.id=$2 AND c.credential_kind='SECRET'`,
		f.operator.UserID(), credential, op.GetId()).Scan(&verifier, &saved.TypeUrl, &saved.Value))
	require.True(t, credsecret.Verify(credential, parsed.SecretPart, verifier))
	require.False(t, bytes.Contains(saved.GetValue(), []byte(secret)), "stored response bytes must omit the plaintext secret")
	var stored iamv1.IssueUserTokenResponse
	require.True(t, saved.UnmarshalTo(&stored) == nil, "cannot decode stored issue response")
	response.Secret = ""
	require.True(t, proto.Equal(&response, &stored), "stored operation must carry only the public response fields")

	persisted, err := client.Get(ctx, &operationpb.GetOperationRequest{OperationId: op.GetId()})
	require.Equal(t, codes.OK, status.Code(err), "issued operation must be readable by its owner")
	require.Equal(t, op.GetId(), persisted.GetId())
	require.True(t, persisted.GetDone())
	require.True(t, persisted.GetError() == nil, "stored issue operation failed with code %d", persisted.GetError().GetCode())
	require.True(t, proto.Equal(op.GetMetadata(), persisted.GetMetadata()), "readback must preserve issue operation metadata")
	require.NotNil(t, persisted.GetResponse())
	require.False(t, bytes.Contains(persisted.GetResponse().GetValue(), []byte(secret)), "operation readback bytes must omit the plaintext secret")
	var readback iamv1.IssueUserTokenResponse
	require.True(t, persisted.GetResponse().UnmarshalTo(&readback) == nil, "cannot decode issue readback response")
	require.True(t, proto.Equal(&stored, &readback), "operation readback must carry the stored fields")
	return credential, secret
}
