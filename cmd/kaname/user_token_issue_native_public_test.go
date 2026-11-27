// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	operationpb "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/credsecret"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/testsupport/installruntime"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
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
	f := newInstallationNativeWorldConfigured(t, 7200, "", false, false, nativeWorldOptions{boundedPostgres: true})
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
	clientB := iamv1.NewUserTokenServiceClient(nativePublicGRPC(t, pki, b.ports.PublicGRPC))
	requireNativeIssuedSecret(t, f, issue(clientB))
	afterSecond := counts()
	require.Equal(t, issuedCounts{before.credentials + 1, before.events + 1}, afterSecond)
	a.assertContinuing(t)
	b.assertContinuing(t)
	result, err := json.Marshal(struct {
		SchemaVersion       int                                   `json:"schema_version"`
		PublicationRevision int64                                 `json:"publication_revision"`
		CredentialsAdded    int                                   `json:"credentials_added"`
		EventsAdded         int                                   `json:"audit_events_added"`
		OldReplicaError     int32                                 `json:"old_replica_error"`
		Replicas            []nativeAccessLabelReplicaObservation `json:"replicas"`
	}{
		SchemaVersion: 1, PublicationRevision: publication.Revision,
		CredentialsAdded: afterSecond.credentials - before.credentials, EventsAdded: afterSecond.events - before.events,
		OldReplicaError: int32(denied),
		Replicas:        []nativeAccessLabelReplicaObservation{a.observation(t), b.observation(t)},
	})
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(f.session.Root, "user-token-public-cutover-observations.json"), append(result, '\n'), 0600))
}

// Сверяем возвращённый секрет с реальным верификатором и читаем отдельно
// сохранённый ответ операции. В журнал испытаний попадают только несекретные ID.
func requireNativeIssuedSecret(t *testing.T, f *installationNativeWorld, op *operationpb.Operation) string {
	t.Helper()
	require.Nil(t, op.GetError())
	var response iamv1.IssueUserTokenResponse
	require.NoError(t, op.GetResponse().UnmarshalTo(&response))
	f.secrets = append(f.secrets, response.GetSecret())
	parsed, err := credsecret.Parse(response.GetSecret())
	require.NoError(t, err)
	credential := response.GetToken().GetId()
	require.NotEmpty(t, credential)
	require.Equal(t, credential, parsed.CredentialID)
	var verifier []byte
	var saved anypb.Any
	require.NoError(t, f.given.pool.QueryRow(f.given.ctx, `SELECT c.secret_hash,o.response_type,o.response_data
 FROM kaname.user_oauth_clients c JOIN kaname.audit_outbox a ON a.event_type='iam.user_token.issued'
 AND a.event_payload->>'actor'=c.user_id AND a.event_payload->>'user_id'=c.user_id
 AND a.event_payload->>'token_id'=c.id AND a.event_payload->>'resource_id'=c.id AND a.xmin=c.xmin
 JOIN kaname.operations o ON o.id=$3 AND o.done AND o.error_code IS NULL AND o.principal_type='user' AND o.principal_id=c.user_id
 WHERE c.user_id=$1 AND c.created_by_user_id=c.user_id AND c.id=$2 AND c.credential_kind='SECRET'`,
		f.operator.UserID(), credential, op.GetId()).Scan(&verifier, &saved.TypeUrl, &saved.Value))
	require.True(t, credsecret.Verify(credential, parsed.SecretPart, verifier))
	var stored iamv1.IssueUserTokenResponse
	require.NoError(t, saved.UnmarshalTo(&stored))
	response.Secret = ""
	require.True(t, proto.Equal(&response, &stored), "stored operation must carry only the public response fields")
	return credential
}
