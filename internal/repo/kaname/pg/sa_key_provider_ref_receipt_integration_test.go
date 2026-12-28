// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	operationpb "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/operations"
	sakeys "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/sa_keys"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/workloadfed"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

func TestRawSAKeyIssueProviderRefCommitReceipt(t *testing.T) {
	r, owner := writerProtocolRigBeforePreparation(t)
	actor := bindingPublicOwner(t, r)
	sa := seedSA(t, r.ctx, owner, domain.AccountID(r.a), "sa-provider-ref-receipt")
	store := kanamepg.NewWorkloadFederationRepo(r.admin)
	issuer, policy, err := store.CreateIssuerWithPolicy(r.ctx, workloadfed.ExternalIssuer{
		ID: "wip_raw_receipt_01", AccountID: r.a, Name: "receipt-k8s",
		Issuer: "https://receipt-k8s.example.test", Profile: workloadfed.ProfileKubernetes,
		AssertionAudience: "https://kaname.example.test/r4/receipt-k8s",
	}, workloadfed.IssuerPolicy{
		TrustMode: workloadfed.TrustModePinned, SourceConfig: map[string]any{"source": "pinned"},
		AllowedAlgorithms: []string{"ES256"}, MaxJWTLifetimeSeconds: 3600, MaxAccessTokenTTLSeconds: 300,
	}, actor)
	require.NoError(t, err)
	snapshot, err := store.PublishKeysetSnapshot(r.ctx, kanamepg.PublishKeysetInput{
		ProviderID: issuer.ID, PolicyVersion: policy.Version, FreshnessWindow: time.Hour, Actor: actor,
		Keys: []workloadfed.IssuerKey{{
			ID: "wik_raw_receipt_k1", KID: "k1", Algorithm: "ES256", PublicKeyPEM: saKeyIssuePublicPEM(t),
		}},
	})
	require.NoError(t, err)
	require.EqualValues(t, 1, snapshot.Generation)

	ref := &iamv1.FederatedReference{
		ProviderId: issuer.ID, PolicyVersion: policy.Version, PolicyDigest: policy.Digest,
		Subject: "system:serviceaccount:testing:receipt-worker",
		Constraints: &iamv1.FederatedReference_Kubernetes{
			Kubernetes: &iamv1.KubernetesConstraints{Namespace: "testing", ServiceAccountName: "receipt-worker"},
		},
	}
	testProviderRefIssueCommitReceipt(t, r.ctx, r, r.runtime, nil, actor, string(sa.ID), ref)
}

type credentialReceiptCommitTrace struct {
	armed   atomic.Bool
	before  chan string
	proceed chan struct{}
	after   chan error
	attempt string
	next    atomic.Pointer[operationExecutionReplyLoss]
	loss    *operationExecutionReplyLoss
}

type credentialReceiptCommitKey struct{}

func (f *credentialReceiptCommitTrace) TraceQueryStart(ctx context.Context, _ *pgx.Conn, query pgx.TraceQueryStartData) context.Context {
	if strings.Contains(query.SQL, "SELECT kaname.record_operation_issuance_v1(") ||
		strings.Contains(query.SQL, "SET done=true,modified_at=clock_timestamp(),response_type=$3,response_data=$4,") {
		f.attempt, _ = query.Args[0].(string)
	}
	if f.attempt == "" || !strings.EqualFold(query.SQL, "commit") || !f.armed.CompareAndSwap(false, true) {
		return ctx
	}
	f.before <- f.attempt
	select {
	case <-f.proceed:
		f.next.Store(f.loss)
	case <-f.loss.ctx.Done():
	}
	return context.WithValue(ctx, credentialReceiptCommitKey{}, true)
}

func (f *credentialReceiptCommitTrace) TraceQueryEnd(ctx context.Context, _ *pgx.Conn, query pgx.TraceQueryEndData) {
	if ctx.Value(credentialReceiptCommitKey{}) != nil {
		f.after <- query.Err
	}
}

type credentialReceiptCommitControl struct {
	trace            *credentialReceiptCommitTrace
	proceed, release func()
}

func newCredentialReceiptPool(t *testing.T, ctx context.Context, baseline *pgxpool.Pool) (*pgxpool.Pool, credentialReceiptCommitControl) {
	t.Helper()
	loss := &operationExecutionReplyLoss{reached: make(chan struct{}), release: make(chan struct{}), ctx: ctx}
	trace := &credentialReceiptCommitTrace{before: make(chan string, 1), proceed: make(chan struct{}), after: make(chan error, 1), loss: loss}
	proceed := sync.OnceFunc(func() { close(trace.proceed) })
	release := sync.OnceFunc(func() { close(loss.release) })
	writerConfig := baseline.Config()
	// Preserve the product query mode. The transaction contains arrays
	// and JSONB, and a literal COMMIT has no parameters to prepare.
	writerConfig.ConnConfig.Tracer = trace
	dial := writerConfig.ConnConfig.DialFunc
	writerConfig.ConnConfig.DialFunc = func(ctx context.Context, network, address string) (net.Conn, error) {
		conn, err := dial(ctx, network, address)
		if err != nil {
			return nil, err
		}
		return operationExecutionFaultConn{Conn: conn, next: &trace.next}, nil
	}
	return openSecretSweepReplica(t, writerConfig), credentialReceiptCommitControl{trace, proceed, release}
}

func (c credentialReceiptCommitControl) beforeCommit(t *testing.T, id string) {
	t.Helper()
	select {
	case attempted := <-c.trace.before:
		require.Equal(t, id, attempted)
	case <-c.trace.loss.ctx.Done():
		t.Fatal("credential writer did not reach its COMMIT")
	}
}

func (c credentialReceiptCommitControl) withholdReply(t *testing.T) {
	t.Helper()
	c.proceed()
	select {
	case <-c.trace.loss.reached:
	case <-c.trace.loss.ctx.Done():
		t.Fatal("COMMIT did not reach the reply-loss fixture")
	}
}

func (c credentialReceiptCommitControl) loseReply(t *testing.T) {
	t.Helper()
	c.release()
	select {
	case err := <-c.trace.after:
		require.Error(t, err, "the writing connection must lose its COMMIT reply")
	case <-c.trace.loss.ctx.Done():
		t.Fatal("writer did not observe the lost COMMIT reply")
	}
}

func awaitProviderRefReceipt(t *testing.T, ctx context.Context, reader *kanamepg.OperationRepo, id string) *operations.Operation {
	t.Helper()
	var saved *operations.Operation
	require.Eventually(t, func() bool {
		var err error
		saved, err = reader.Get(ctx, id)
		return err == nil && saved != nil && saved.Done
	}, 5*time.Second, 10*time.Millisecond, "the independent replica must see a terminal operation while the COMMIT reply is withheld")
	require.Nil(t, saved.Error)
	require.NotNil(t, saved.Response)
	return saved
}

func testProviderRefIssueCommitReceipt(
	t *testing.T, parent context.Context, r protocolRig, baseline *pgxpool.Pool,
	newWriter func(*pgxpool.Pool) *kanamepg.SAKeyIssueWriter, actor, target string, ref *iamv1.FederatedReference,
) {
	t.Helper()
	ctx, cancel := context.WithTimeout(declarerCtx(parent, actor), 20*time.Second)
	defer cancel()
	var version int
	require.NoError(t, r.runtime.QueryRow(ctx, "SELECT current_setting('server_version_num')::int").Scan(&version))
	require.Equal(t, 16, version/10000)

	writerPool, issueCommit := newCredentialReceiptPool(t, ctx, baseline)
	defer issueCommit.proceed()
	defer issueCommit.release()

	var confirmations atomic.Int32
	runtimeConfig := r.runtime.Config()
	runtimeConfig.ConnConfig.Tracer = secretSweepTraceFunc(func(_ context.Context, query pgx.TraceQueryStartData) {
		if strings.Contains(query.SQL, "o.response_type=$3 AND p.singleton") {
			confirmations.Add(1)
		}
	})
	runtime := openSecretSweepReplica(t, runtimeConfig)
	ops := operationRecoveryRepo(t, runtime)
	observer := openSecretSweepReplica(t, r.runtime.Config())
	reader := operationRecoveryRepo(t, observer)

	uc := sakeys.NewIssueSAKeyUseCase(kanamepg.NewSAOAuthClientRepo(runtime), kanamepg.NewPoolTxBeginner(runtime), ops).
		WithOwnIssuance().
		WithWorkloadFederation(kanamepg.NewWorkloadFederationRepo(writerPool))
	issue := sakeys.NewHandler(uc, nil, nil)
	issueEvent, issueAuditKey := "iam.workload_federation.binding_issued", "credential_id"
	if newWriter != nil {
		issue.RequireIssueWriter(newWriter(writerPool))
		issueEvent, issueAuditKey = "iam.sa_key.issued", "key_id"
	}

	req := &iamv1.IssueSAKeyRequest{
		ServiceAccountId: target, Name: "provider-ref-receipt", Description: "Synthetic provider reference receipt",
		TtlSeconds: 300, CredentialKind: iamv1.CredentialKind_CREDENTIAL_KIND_FEDERATED,
		Audience: []string{"https://api.example.test"}, FederatedReference: ref,
		Labels: map[string]string{"environment": "testing", "purpose": "receipt"},
	}
	admitted, err := issue.Issue(ctx, req)
	require.NoError(t, err)
	require.False(t, admitted.GetDone())
	require.NotEmpty(t, admitted.GetId())
	var metadata iamv1.IssueSAKeyMetadata
	require.NoError(t, admitted.GetMetadata().UnmarshalTo(&metadata))
	require.Equal(t, target, metadata.GetServiceAccountId())
	require.Equal(t, r.a, metadata.GetAccountId())
	key := metadata.GetKeyId()
	require.NotEmpty(t, key)

	inspect := func(want [5]int) {
		t.Helper()
		var state [5]int
		require.NoError(t, r.admin.QueryRow(ctx, `
SELECT
  (SELECT count(*) FROM kaname.service_account_oauth_clients WHERE sva_id=$1),
  (SELECT count(*) FROM kaname.federated_subject_bindings WHERE sva_id=$1),
  (SELECT count(*) FROM kaname.audit_outbox WHERE event_type=$2 AND COALESCE(event_payload->>'sva_id', event_payload->>'service_account_id')=$1),
  (SELECT count(*) FROM kaname.audit_outbox WHERE event_type='iam.workload_federation.binding_revoked' AND event_payload->>'credential_id'=$3),
  (SELECT count(*) FROM kaname.federation_invalidation_events WHERE kind='FEDERATION_BINDING_REVOKED' AND object_id=$3)`,
			target, issueEvent, key).Scan(&state[0], &state[1], &state[2], &state[3], &state[4]))
		require.Equal(t, want, state, "credential, binding, issue audit, revoke audit, and invalidation")
	}
	issueCommit.beforeCommit(t, admitted.GetId())
	pending := readOperationExecution(t, ctx, r.admin, admitted.GetId())
	require.False(t, pending.done)
	require.NotNil(t, pending.token)
	require.Nil(t, pending.effect)
	inspect([5]int{})
	issueCommit.withholdReply(t)
	saved := awaitProviderRefReceipt(t, ctx, reader, admitted.GetId())
	require.Equal(t, actor, saved.Principal.ID)
	require.Equal(t, actor, saved.CreatedBy)
	require.True(t, proto.Equal(admitted.GetMetadata(), saved.Metadata))
	var receipt iamv1.IssueSAKeyResponse
	require.NoError(t, saved.Response.UnmarshalTo(&receipt))
	require.Equal(t, [4]string{key, key, key, target}, [4]string{receipt.GetKeyId(), receipt.GetClientId(), receipt.GetKey().GetId(), receipt.GetKey().GetSvaId()})
	require.Equal(t, req.GetCredentialKind(), receipt.GetKey().GetCredentialKind())
	require.Equal(t, req.GetName(), receipt.GetKey().GetName())
	require.Equal(t, req.GetDescription(), receipt.GetKey().GetDescription())
	require.Equal(t, actor, receipt.GetKey().GetCreatedByUserId())
	require.Equal(t, req.GetAudience(), receipt.GetAudiences())
	require.Equal(t, req.GetLabels(), receipt.GetKey().GetLabels())
	require.True(t, proto.Equal(ref, receipt.GetKey().GetFederatedReference()))
	require.True(t, receipt.GetSecret() == "" && receipt.GetClientSecret() == "" && receipt.GetPrivateKeyPem() == "" &&
		receipt.GetPublicKeyPem() == "" && receipt.GetAlgorithm() == "", "provider reference receipt must contain no key material")
	inspect([5]int{1, 1, 1, 0, 0})
	var trustFormat, issuedBy, issuedKey string
	var createdAt, expiresAt time.Time
	require.NoError(t, r.admin.QueryRow(ctx, `
SELECT c.trust_format,c.created_at,c.expires_at,a.event_payload->>'actor',a.event_payload->>$3
FROM kaname.service_account_oauth_clients c JOIN kaname.audit_outbox a
  ON a.event_type=$2 AND COALESCE(a.event_payload->>'sva_id', a.event_payload->>'service_account_id')=c.sva_id
WHERE c.id=$1`, key, issueEvent, issueAuditKey).Scan(&trustFormat, &createdAt, &expiresAt, &issuedBy, &issuedKey))
	require.Equal(t, "PROVIDER_REF", trustFormat)
	require.Equal(t, actor, issuedBy)
	require.Equal(t, key, issuedKey)
	require.True(t, proto.Equal(shared.TimestampProto(createdAt), receipt.GetKey().GetCreatedAt()))
	require.True(t, proto.Equal(shared.TimestampProto(expiresAt), receipt.GetKey().GetExpiresAt()))
	committed := readOperationExecution(t, ctx, r.admin, admitted.GetId())
	require.True(t, committed.done)
	require.Equal(t, pending.token, committed.token)
	require.NotNil(t, committed.started)
	require.NotNil(t, committed.due)
	require.NotNil(t, committed.effect)
	require.Equal(t, "applied", *committed.effect)
	require.NotNil(t, committed.responseType)
	require.Equal(t, saved.Response.TypeUrl, *committed.responseType)
	require.Equal(t, saved.Response.Value, committed.response)
	require.Nil(t, committed.errorCode)
	checkPublicIssue := func() {
		t.Helper()
		got, err := shared.PublicOperationHandler(reader).Get(ctx, &operationpb.GetOperationRequest{OperationId: saved.ID})
		require.NoError(t, err)
		require.True(t, got.GetDone())
		require.Nil(t, got.GetError())
		var body iamv1.IssueSAKeyResponse
		require.NoError(t, got.GetResponse().UnmarshalTo(&body))
		require.True(t, proto.Equal(&receipt, &body), "public operation read changed the typed receipt")
	}
	checkPublicIssue()
	issueCommit.loseReply(t)
	settled := awaitOperation(t, ctx, reader, saved.ID)
	require.Nil(t, settled.Error)
	require.True(t, proto.Equal(saved.Response, settled.Response))
	require.Positive(t, confirmations.Load(), "the writer must confirm the exact committed result")
	_, stop, err := shared.StartOperation(ctx, reader, saved.ID)
	if stop != nil {
		stop()
	}
	require.Equal(t, codes.Unavailable, status.Code(err))
	inspect([5]int{1, 1, 1, 0, 0})

	list := sakeys.NewHandler(nil, nil, sakeys.NewListSAKeysUseCase(kanamepg.NewSAOAuthClientRepo(observer)).
		WithWorkloadFederation(kanamepg.NewWorkloadFederationRepo(observer)))
	listed, err := list.List(ctx, &iamv1.ListSAKeysRequest{ServiceAccountId: target})
	require.NoError(t, err)
	require.Len(t, listed.GetKeys(), 1)
	require.Equal(t, key, listed.GetKeys()[0].GetId())
	require.Equal(t, req.GetLabels(), listed.GetKeys()[0].GetLabels())
	require.True(t, proto.Equal(ref, listed.GetKeys()[0].GetFederatedReference()))
	checkPublicIssue()

	revokePool, revokeCommit := newCredentialReceiptPool(t, ctx, r.runtime)
	defer revokeCommit.proceed()
	defer revokeCommit.release()
	revoke := sakeys.NewHandler(nil, sakeys.NewRevokeSAKeyUseCase(
		kanamepg.NewSAOAuthClientRepo(runtime), kanamepg.NewPoolTxBeginner(runtime), ops,
	).WithWorkloadFederation(kanamepg.NewWorkloadFederationRepo(revokePool)), nil)
	revokeReq := &iamv1.RevokeSAKeyRequest{ServiceAccountId: target, KeyId: key}
	revoking, err := revoke.Revoke(ctx, revokeReq)
	require.NoError(t, err)
	revokeCommit.beforeCommit(t, revoking.GetId())
	inspect([5]int{1, 1, 1, 0, 0})
	revokeCommit.withholdReply(t)
	revoked := awaitProviderRefReceipt(t, ctx, reader, revoking.GetId())
	var revocation iamv1.RevokeSAKeyResponse
	require.NoError(t, revoked.Response.UnmarshalTo(&revocation))
	require.Equal(t, key, revocation.GetKeyId())
	requireResourceOperationEffect(t, r, revoked.ID, true)
	inspect([5]int{0, 0, 1, 1, 1})
	fence := func() [3]time.Time {
		t.Helper()
		var stamps [3]time.Time
		require.NoError(t, r.admin.QueryRow(ctx, `
SELECT min_iat,retain_until,updated_at FROM kaname.federation_subject_fences
WHERE provider_id=$1 AND subject=$2 AND previous_sva_id=$3`, ref.GetProviderId(), ref.GetSubject(), target).
			Scan(&stamps[0], &stamps[1], &stamps[2]))
		return stamps
	}
	firstFence := fence()
	require.True(t, firstFence[1].After(firstFence[0]))
	require.True(t, proto.Equal(shared.TimestampProto(firstFence[2]), revocation.GetRevokedAt()))

	revokeCommit.loseReply(t)
	settledRevoke := awaitOperation(t, ctx, reader, revoked.ID)
	require.Nil(t, settledRevoke.Error)
	require.True(t, proto.Equal(revoked.Response, settledRevoke.Response))

	retry, err := revoke.Revoke(ctx, revokeReq)
	require.Equal(t, codes.NotFound, status.Code(err))
	require.Nil(t, retry)
	inspect([5]int{0, 0, 1, 1, 1})
	require.Equal(t, firstFence, fence())
	require.Equal(t, committed, readOperationExecution(t, ctx, r.admin, saved.ID))
	checkPublicIssue()
	repeatedRevokeReceipt, err := shared.PublicOperationHandler(reader).Get(ctx, &operationpb.GetOperationRequest{OperationId: revoked.ID})
	require.NoError(t, err)
	require.True(t, repeatedRevokeReceipt.GetDone())
	require.Nil(t, repeatedRevokeReceipt.GetError())
	require.True(t, proto.Equal(revoked.Response, repeatedRevokeReceipt.GetResponse()))
}
