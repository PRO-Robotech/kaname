// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package user

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"

	"github.com/PRO-Robotech/corelib/grpcsrv"
	"github.com/PRO-Robotech/corelib/principalwire"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/edgecredential"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	kanamerepo "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

func (r *scopeUserRdr) Get(_ context.Context, id domain.UserID) (domain.User, error) {
	for _, row := range r.parent.users {
		if row.ID == id {
			return row, nil
		}
	}
	return domain.User{}, iamerr.ErrNotFound
}

type accountProfileSnapshot struct {
	profileSnapshot
	scope domain.OperationScope
}

func (s accountProfileSnapshot) OperationSession(_ context.Context, person domain.UserID, session domain.HumanSessionID, issuance string) (domain.HumanSessionID, domain.OperationScope, bool, error) {
	return session, s.scope, person == listSelf && session == "hss-0000000000000000a" && issuance == "", nil
}

type accountProfileRepo struct {
	*scopeUserRepo
	scope domain.OperationScope
}

func (r accountProfileRepo) OpenResourceSnapshot(context.Context) (kanamerepo.ResourceSnapshot, error) {
	return accountProfileSnapshot{profileSnapshot{&scopeUserReader{parent: r.scopeUserRepo}, newUserUnionFGAStub()}, r.scope}, nil
}

func TestUserSelfProjectionFollowsIssuedScope(t *testing.T) {
	f := profileFixture()
	f.users[len(f.users)-1].InvitedBy = listUser2
	read := func(scope domain.OperationScope) *iamv1.User {
		t.Helper()
		h := NewHandler(NewGetUserUseCase(accountProfileRepo{f, scope}), nil, nil, nil, nil, nil, nil)
		ctx := metadata.NewIncomingContext(context.Background(), metadata.Pairs(
			principalwire.MetaPrincipalType, "user", principalwire.MetaPrincipalID, listSelf,
			edgecredential.MetaSessionID, "hss-0000000000000000a"))
		info := &grpc.UnaryServerInfo{FullMethod: iamv1.UserService_Get_FullMethodName}
		var handler grpc.UnaryHandler = func(ctx context.Context, req any) (any, error) {
			return h.Get(ctx, req.(*iamv1.GetUserRequest))
		}
		chain := append(grpcsrv.PrincipalExtractUnary(grpcsrv.NewTrustDomain(""), grpcsrv.NewTrustedForwarders()), edgecredential.Unary())
		for i := len(chain) - 1; i >= 0; i-- {
			next, intercept := handler, chain[i]
			handler = func(ctx context.Context, req any) (any, error) { return intercept(ctx, req, info, next) }
		}
		got, err := handler(ctx, &iamv1.GetUserRequest{UserId: listSelf})
		require.NoError(t, err)
		return got.(*iamv1.User)
	}
	full := read(domain.OperationScope{Global: true})
	require.Equal(t, listUser2, full.GetInvitedBy())
	require.NotEmpty(t, full.GetExternalId())
	require.NotEmpty(t, full.GetLabels())
	require.NotEmpty(t, full.GetAccessLabels())
	scoped := read(domain.OperationScope{AccountID: listAcctA})
	require.Equal(t, listSelf, scoped.GetId())
	require.Equal(t, full.GetEmail(), scoped.GetEmail())
	require.Equal(t, full.GetDisplayName(), scoped.GetDisplayName())
	require.Equal(t, full.GetInviteStatus(), scoped.GetInviteStatus())
	require.True(t, full.GetCreatedAt().AsTime().Equal(scoped.GetCreatedAt().AsTime()))
	require.Empty(t, scoped.GetInvitedBy())
	require.Empty(t, scoped.GetExternalId())
	require.Empty(t, scoped.GetLabels())
	require.Empty(t, scoped.GetAccessLabels())
}
