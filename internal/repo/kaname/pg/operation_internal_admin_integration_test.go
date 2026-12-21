// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	operationpb "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/grpcsrv"
	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/corelib/principalwire"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

type operationAdminStream struct {
	grpc.ServerTransportStream
	method string
}

func (s operationAdminStream) Method() string { return s.method }

// A service account forwarded for internal bootstrap has no human session.
// It must persist the internal command without creating a public receipt,
// even for a separately authenticated credential of the very same machine.
func checkPrivateMachineAdmission(t *testing.T, l operationLogins, repo *pg.OperationRepo) {
	t.Helper()
	direct := l.presented(t, sharedOperationLogin(t, l, "soc00000000000000011"))
	machine, ok := authzguard.VerifiedPublicPrincipal(direct)
	require.True(t, ok)
	public := shared.PublicOperationHandler(repo.PublicReads())
	forwarded := func(kind, id, method string) context.Context {
		md := metadata.Pairs(principalwire.MetaPrincipalType, kind, principalwire.MetaPrincipalID, id)
		c := metadata.NewIncomingContext(t.Context(), md)
		c = grpc.NewContextWithServerTransportStream(c, operationAdminStream{method: method})
		var out context.Context
		handle := grpc.UnaryHandler(func(ctx context.Context, _ any) (any, error) { out = ctx; return nil, nil })
		chain := grpcsrv.PrincipalExtractUnary(grpcsrv.NewTrustDomain(""), grpcsrv.NewTrustedForwarders())
		for i := len(chain) - 1; i >= 0; i-- {
			ic, next := chain[i], handle
			handle = func(ctx context.Context, r any) (any, error) {
				return ic(ctx, r, &grpc.UnaryServerInfo{FullMethod: method}, next)
			}
		}
		_, err := handle(c, nil)
		require.NoError(t, err)
		got, verified := authzguard.VerifiedPublicPrincipal(out)
		require.True(t, verified)
		require.Equal(t, id, got.ID)
		return out
	}
	for _, tc := range []struct {
		method string
		data   proto.Message
	}{
		{iamv1.InternalInteractiveClientService_Create_FullMethodName, &iamv1.CreateInteractiveClientMetadata{}},
		{iamv1.InternalInteractiveClientService_Update_FullMethodName, &iamv1.UpdateInteractiveClientMetadata{}},
		{iamv1.InternalInteractiveClientService_Delete_FullMethodName, &iamv1.DeleteInteractiveClientMetadata{}},
		{iamv1.InternalClusterService_GrantAdmin_FullMethodName, &iamv1.GrantClusterAdminMetadata{}},
		{iamv1.InternalClusterService_RevokeAdmin_FullMethodName, &iamv1.RevokeClusterAdminMetadata{}},
	} {
		c := forwarded(machine.Type, machine.ID, tc.method)
		op := operationFor(t, c, tc.data)
		require.NoError(t, repo.Create(c, op), tc.method)
		saved, err := repo.Get(t.Context(), op.ID)
		require.NoError(t, err)
		require.Equal(t, machine.ID, saved.Principal.ID)
		_, err = public.Get(direct, &operationpb.GetOperationRequest{OperationId: op.ID})
		require.Equal(t, codes.NotFound, status.Code(err))
		_, err = public.Cancel(direct, &operationpb.CancelOperationRequest{OperationId: op.ID})
		require.Equal(t, codes.NotFound, status.Code(err))
	}
	grant := iamv1.InternalClusterService_GrantAdmin_FullMethodName
	for _, c := range []context.Context{
		forwarded(machine.Type, machine.ID, iamv1.ClusterService_GrantAdmin_FullMethodName),
		forwarded(machine.Type, machine.ID, iamv1.InternalInteractiveClientService_Create_FullMethodName),
		forwarded("user", l.first.ctx.UserID, grant),
	} {
		op := operationFor(t, c, &iamv1.GrantClusterAdminMetadata{})
		require.Equal(t, codes.PermissionDenied, status.Code(repo.Create(c, op)))
		_, err := repo.Get(t.Context(), op.ID)
		require.ErrorIs(t, err, operations.ErrNotFound)
	}
}
