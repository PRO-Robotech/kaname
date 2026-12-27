// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"

	operationpb "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/workloadfed"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

func TestOperationTarget_ConcurrentFederationCommandsAdmitOneOperation(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: PostgreSQL")
	}
	ctx, pool := catalogPool(t)
	logins := twoOperationLogins(t, pool)
	writer, cancel := context.WithTimeout(logins.presented(t, logins.first), 20*time.Second)
	defer cancel()
	ops, err := pg.NewOperationRepo(pool, operations.NewRepo(pool, "kaname"))
	require.NoError(t, err)
	store := pg.NewWorkloadFederationRepo(pool)
	accountID, actor := string(logins.a), logins.first.ctx.UserID
	native := operationFor(t, writer, &iamv1.CreateIdentityProviderMetadata{AccountId: accountID, Purpose: iamv1.IdentityProvider_WORKLOAD})
	legacy := operationFor(t, writer, &iamv1.UpdateAccountMetadata{AccountId: accountID})
	command := workloadfed.ExternalIssuerCommandRequest{
		Kind: workloadfed.CommandCreateIssuer, AccountID: accountID, ActorUserID: actor,
		HasIdempotencyKey: true, RequestKey: [32]byte{1}, RequireOwnerOrSuperAdmin: true,
		Issuer: workloadfed.ExternalIssuer{AccountID: accountID, Name: "concurrent-probe", Issuer: "https://concurrent.example.test", Purpose: workloadfed.PurposeWorkload, Profile: workloadfed.ProfileKubernetes},
		Policy: workloadfed.IssuerPolicy{TrustMode: workloadfed.TrustModeManagedPush, AllowedAlgorithms: []string{"RS256"}, SourceConfig: map[string]any{"source_ref": "concurrent-probe"}},
	}
	command.RequestDigest, err = workloadfed.ComputeCommandDigest(command)
	require.NoError(t, err)
	nativeRequest, legacyRequest := command, command
	nativeRequest.OperationID, legacyRequest.OperationID = native.ID, legacy.ID
	legacyRequest.FromLegacyAccountAPI = true
	require.NoError(t, shared.PrepareFederationOperation(writer, ops, store, &nativeRequest, native))
	require.NoError(t, shared.PrepareFederationOperation(writer, ops, store, &legacyRequest, legacy))
	require.NotNil(t, nativeRequest.AdmitOperation)
	require.NotNil(t, legacyRequest.AdmitOperation)
	admitted := make(chan struct{})
	proceed := make(chan struct{})
	release := sync.OnceFunc(func() { close(proceed) })
	defer release()
	admit := nativeRequest.AdmitOperation
	nativeRequest.AdmitOperation = func(txCtx context.Context) error {
		if err := admit(txCtx); err != nil {
			return err
		}
		close(admitted)
		select {
		case <-proceed:
			return nil
		case <-txCtx.Done():
			return txCtx.Err()
		}
	}
	var responses atomic.Int32
	build := func(out workloadfed.ExternalIssuerCommandOutcome) (string, []byte, error) {
		responses.Add(1)
		packed, err := anypb.New(&iamv1.IdentityProvider{Id: out.ProviderID, AccountId: out.AccountID})
		return packed.GetTypeUrl(), packed.GetValue(), err
	}
	type result struct {
		outcome    workloadfed.ExternalIssuerCommandOutcome
		existingID string
		err        error
	}
	execute := func(req workloadfed.ExternalIssuerCommandRequest, done chan<- result) {
		out, existing, err := store.ExecuteExternalIssuerCommandAtomic(writer, req, build)
		done <- result{out, existing, err}
	}
	first, second := make(chan result, 1), make(chan result, 1)
	go execute(nativeRequest, first)
	select {
	case <-admitted:
	case failed := <-first:
		t.Fatalf("first admission failed before the concurrent request: %v", failed.err)
	case <-writer.Done():
		t.Fatal(writer.Err())
	}
	go execute(legacyRequest, second)
	require.Eventually(t, func() bool {
		var waiting bool
		err := pool.QueryRow(ctx, `SELECT EXISTS (SELECT FROM pg_stat_activity WHERE datname=current_database()
 AND wait_event_type='Lock' AND wait_event='advisory' AND query LIKE '%pg_advisory_xact_lock%')`).Scan(&waiting)
		return err == nil && waiting
	}, 5*time.Second, 20*time.Millisecond, "both commands must overlap under the same key lock")
	release()
	created, replayed := <-first, <-second
	require.NoError(t, created.err)
	require.NotEmpty(t, created.outcome.ProviderID)
	require.Empty(t, created.existingID)
	require.NoError(t, replayed.err)
	require.Equal(t, native.ID, replayed.existingID)
	require.EqualValues(t, 1, responses.Load())
	var operationCount, admissionCount, issuerCount, eventCount int
	require.NoError(t, pool.QueryRow(ctx, `SELECT
 (SELECT count(*) FROM kaname.operations WHERE id IN ($1,$2)),
 (SELECT count(*) FROM kaname.operation_admissions WHERE operation_id IN ($1,$2)),
 (SELECT count(*) FROM kaname.external_issuers WHERE account_id=$3 AND name='concurrent-probe'),
 (SELECT count(*) FROM kaname.audit_outbox WHERE tenant_account_id=$3 AND event_type='iam.workload_federation.issuer_created')`,
		native.ID, legacy.ID, accountID).Scan(&operationCount, &admissionCount, &issuerCount, &eventCount))
	require.Equal(t, []int{1, 1, 1, 1}, []int{operationCount, admissionCount, issuerCount, eventCount})

	refused := operationFor(t, writer, &iamv1.DisableIdentityProviderMetadata{AccountId: accountID, ProviderId: created.outcome.ProviderID, Purpose: iamv1.IdentityProvider_WORKLOAD})
	rejected := workloadfed.ExternalIssuerCommandRequest{
		Kind: workloadfed.CommandDisableIssuer, AccountID: accountID, ActorUserID: actor, OperationID: refused.ID,
		ProviderID: created.outcome.ProviderID, ExpectedETag: "v0", HasIdempotencyKey: true, RequestKey: [32]byte{2}, RequireOwnerOrSuperAdmin: true,
	}
	rejected.RequestDigest, err = workloadfed.ComputeCommandDigest(rejected)
	require.NoError(t, err)
	require.NoError(t, shared.PrepareFederationOperation(writer, ops, store, &rejected, refused))
	_, _, err = store.ExecuteExternalIssuerCommandAtomic(writer, rejected, build)
	require.ErrorIs(t, err, workloadfed.ErrETagMismatch)
	require.NoError(t, ops.MarkError(writer, refused.ID, status.New(codes.Aborted, err.Error()).Proto()))
	terminal, err := ops.Get(writer, refused.ID)
	require.NoError(t, err)
	require.True(t, terminal.Done)
	require.Equal(t, int32(codes.Aborted), terminal.Error.GetCode())
}

type federationAccountReply struct {
	iamv1.UnimplementedAccountServiceServer
	nativeID, accountID string
}

func (s federationAccountReply) Update(_ context.Context, req *iamv1.UpdateAccountRequest) (*operationpb.Operation, error) {
	id := s.nativeID
	if req.GetExternalIssuerChange().GetIdempotencyKey() == "account" {
		id = s.accountID
	}
	return &operationpb.Operation{Id: id, Done: true}, nil
}

type federationProviderReply struct {
	iamv1.UnimplementedIdentityProviderServiceServer
	nativeID, accountID string
}

func (s federationProviderReply) Create(_ context.Context, req *iamv1.CreateIdentityProviderRequest) (*operationpb.Operation, error) {
	id := s.nativeID
	if req.GetIdempotencyKey() == "account" {
		id = s.accountID
	}
	return &operationpb.Operation{Id: id, Done: true}, nil
}

func TestOperationTarget_FederationMutationAndReadShareCurrentProjection(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: PostgreSQL")
	}
	ctx, pool := catalogPool(t)
	logins := twoOperationLogins(t, pool)
	logins.first = operationAssuredLogin(t, logins.rig, logins.first)
	writer := logins.presented(t, logins.first)
	repo, err := pg.NewOperationRepo(pool, operations.NewRepo(pool, "kaname"))
	require.NoError(t, err)
	accountID := string(logins.a)
	const providerID, audience, digest = "wip_probe", "https://kaname.example/r4/wip_probe", "sha256:test-policy"
	const revision int64 = 1
	change := &iamv1.ExternalIssuerChangeResult{
		ProviderId: providerID, AssertionAudience: audience, PolicyVersion: 1, PolicyDigest: digest,
		State: "ACTIVE", Etag: "v1", ObjectRevision: revision,
	}
	snapshot := &iamv1.IdentityProvider{
		Id: providerID, AccountId: accountID, Purpose: iamv1.IdentityProvider_WORKLOAD,
		State: iamv1.IdentityProvider_ACTIVE, Etag: "v1", ObjectRevision: revision,
		Config: &iamv1.IdentityProvider_Workload{Workload: &iamv1.WorkloadIdentityProviderView{
			AssertionAudience: audience, Policies: []*iamv1.WorkloadIdentityProviderPolicy{{Version: 1, Digest: digest}},
		}},
	}
	complete := func(m, result proto.Message) string {
		t.Helper()
		op := operationFor(t, writer, m)
		require.NoError(t, repo.Create(writer, op))
		packed, err := anypb.New(result)
		require.NoError(t, err)
		require.NoError(t, repo.MarkDone(ctx, op.ID, packed))
		return op.ID
	}
	nativeID := complete(&iamv1.CreateIdentityProviderMetadata{AccountId: accountID, Purpose: iamv1.IdentityProvider_WORKLOAD}, snapshot)
	legacyID := complete(&iamv1.UpdateAccountMetadata{AccountId: accountID}, &iamv1.Account{Id: accountID, ExternalIssuerChangeResult: change})
	_, err = pool.Exec(ctx, `INSERT INTO kaname.external_issuer_command_idempotency
 (account_id,actor_user_id,request_key,command_kind,request_digest,operation_id)
 VALUES ($1,$2,$3,'create',$3,$4)`, accountID, logins.first.ctx.UserID, make([]byte, 32), legacyID)
	require.NoError(t, err)

	var accountReadable atomic.Bool
	accountReadable.Store(true)
	var visibleBindings atomic.Int64
	visibleBindings.Store(2)
	read := func(_ context.Context, ref domain.ResourceRef) (proto.Message, error) {
		if ref != (domain.ResourceRef{Type: "iam.account", ID: accountID}) || !accountReadable.Load() {
			return nil, status.Error(codes.PermissionDenied, "account unavailable")
		}
		return &iamv1.Account{Id: accountID}, nil
	}
	federation := func(_ context.Context, account, provider string, accountView bool) (proto.Message, error) {
		if account != accountID || provider != providerID {
			return nil, status.Error(codes.PermissionDenied, "provider unavailable")
		}
		if accountView {
			return &iamv1.Account{Id: accountID, ExternalIssuers: &iamv1.ExternalIssuerPage{Items: []*iamv1.ExternalIssuer{{
				Id: providerID, AccountId: accountID, Etag: "v1", ObjectRevision: revision,
				AssertionAudience: audience, ActiveBindingsCount: visibleBindings.Load(),
			}}}}, nil
		}
		view := proto.CloneOf(snapshot)
		view.Name = "provider"
		view.Readiness = iamv1.IdentityProvider_READY
		view.GetWorkload().ActiveBindingsCount = visibleBindings.Load()
		view.GetWorkload().Policies[0].KeysetGeneration = 3
		return view, nil
	}
	conn, _ := operationWireReader(t, logins, repo.PublicFederationResultReads(read, federation), func(server *grpc.Server) {
		iamv1.RegisterIdentityProviderServiceServer(server, federationProviderReply{nativeID: nativeID, accountID: legacyID})
		iamv1.RegisterAccountServiceServer(server, federationAccountReply{nativeID: nativeID, accountID: legacyID})
	})
	opClient := operationpb.NewOperationServiceClient(conn)
	idpClient := iamv1.NewIdentityProviderServiceClient(conn)
	acctClient := iamv1.NewAccountServiceClient(conn)
	author := metadata.NewOutgoingContext(t.Context(), metadata.Pairs("authorization", "Bearer "+logins.first.at.Token))
	checkProvider := func(op *operationpb.Operation, id string, count int64) {
		t.Helper()
		require.Equal(t, id, op.GetId())
		require.True(t, op.GetDone())
		var result iamv1.IdentityProvider
		require.NoError(t, op.GetResponse().UnmarshalTo(&result))
		require.Equal(t, providerID, result.GetId())
		require.Equal(t, "provider", result.GetName())
		require.Equal(t, iamv1.IdentityProvider_READY, result.GetReadiness())
		require.Equal(t, count, result.GetWorkload().GetActiveBindingsCount())
		require.Equal(t, int64(3), result.GetWorkload().GetPolicies()[0].GetKeysetGeneration())
	}
	checkAccount := func(op *operationpb.Operation, id string, count int64) {
		t.Helper()
		require.Equal(t, id, op.GetId())
		require.True(t, op.GetDone())
		var result iamv1.Account
		require.NoError(t, op.GetResponse().UnmarshalTo(&result))
		require.True(t, proto.Equal(change, result.GetExternalIssuerChangeResult()))
		require.Len(t, result.GetExternalIssuers().GetItems(), 1)
		require.Equal(t, count, result.GetExternalIssuers().GetItems()[0].GetActiveBindingsCount())
	}
	for _, count := range []int64{2, 0} {
		visibleBindings.Store(count)
		for i, key := range []string{"native", "account"} {
			id := []string{nativeID, legacyID}[i]
			created, err := idpClient.Create(author, &iamv1.CreateIdentityProviderRequest{IdempotencyKey: key})
			require.NoError(t, err)
			checkProvider(created, id, count)
			updated, err := acctClient.Update(author, &iamv1.UpdateAccountRequest{
				ExternalIssuerChange: &iamv1.ExternalIssuerChange{IdempotencyKey: key},
			})
			require.NoError(t, err)
			checkAccount(updated, id, count)
			stored, err := opClient.Get(author, &operationpb.GetOperationRequest{OperationId: id})
			require.NoError(t, err)
			if key == "native" {
				checkProvider(stored, id, count)
			} else {
				checkAccount(stored, id, count)
			}
		}
	}
	accountReadable.Store(false)
	denied, err := opClient.Get(author, &operationpb.GetOperationRequest{OperationId: nativeID})
	require.NoError(t, err)
	require.Equal(t, "type.googleapis.com/google.protobuf.Empty", denied.GetResponse().GetTypeUrl())
	foreign := metadata.NewOutgoingContext(t.Context(), metadata.Pairs("authorization", "Bearer "+logins.second.at.Token))
	_, err = opClient.Get(foreign, &operationpb.GetOperationRequest{OperationId: nativeID})
	require.Equal(t, codes.NotFound, status.Code(err))
}
