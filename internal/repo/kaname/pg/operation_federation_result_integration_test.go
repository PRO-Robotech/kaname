// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"

	operationpb "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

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
