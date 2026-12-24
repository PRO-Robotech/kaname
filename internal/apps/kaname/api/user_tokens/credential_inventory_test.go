// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package user_tokens

import (
	"context"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/pagetoken"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/scopedpage"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

type userTokenInventoryFunc func(context.Context, domain.UserID, string, int32) ([]domain.UserOAuthClient, string, error)

func (f userTokenInventoryFunc) ListUserTokens(ctx context.Context, id domain.UserID, token string, size int32) ([]domain.UserOAuthClient, string, error) {
	return f(ctx, id, token, size)
}

func TestUserTokenListUsesCredentialInventory(t *testing.T) {
	ctx := t.Context()
	const target, tokenID = "usr00000000000000001", "uoc00000000000000001"
	page := scopedpage.View{Prefix: scopedpage.UserTokenPrefix}
	token := page.Token(ctx, pagetoken.Cursor{CreatedAt: time.Unix(1, 0), ID: "uoc00000000000000000"})
	next := page.Token(ctx, pagetoken.Cursor{CreatedAt: time.Unix(2, 0), ID: tokenID})
	req := &iamv1.ListUserTokensRequest{UserId: target, PageToken: token, PageSize: 1}
	h := NewHandler(&IssueUserTokenUseCase{}, nil, nil)
	resp, err := h.List(ctx, req)
	require.Equal(t, codes.Unavailable, status.Code(err))
	require.Nil(t, resp)

	calls := 0
	h = h.WithCredentialInventory(userTokenInventoryFunc(func(gotCtx context.Context, id domain.UserID, gotToken string, size int32) ([]domain.UserOAuthClient, string, error) {
		calls++
		require.Equal(t, ctx, gotCtx)
		require.Equal(t, domain.UserID(target), id)
		require.Equal(t, token, gotToken)
		require.EqualValues(t, 1, size)
		return []domain.UserOAuthClient{{ID: tokenID, UserID: id, Name: "cli"}}, next, nil
	})).RequireIssueWriter()
	_, err = h.List(ctx, &iamv1.ListUserTokensRequest{UserId: target, PageToken: "not-a-cursor"})
	require.Equal(t, codes.InvalidArgument, status.Code(err))
	require.Zero(t, calls)
	resp, err = h.List(ctx, req)
	require.NoError(t, err)
	require.Equal(t, 1, calls)
	require.Len(t, resp.GetTokens(), 1)
	require.Equal(t, tokenID, resp.GetTokens()[0].GetId())
	require.Equal(t, "cli", resp.GetTokens()[0].GetName())
	require.Equal(t, next, resp.GetNextPageToken())

	invalid := shared.InvalidArg("page_token", "Illegal argument page_token")
	h.WithCredentialInventory(userTokenInventoryFunc(func(context.Context, domain.UserID, string, int32) ([]domain.UserOAuthClient, string, error) {
		return nil, "", invalid
	}))
	resp, err = h.List(ctx, req)
	require.True(t, proto.Equal(status.Convert(invalid).Proto(), status.Convert(err).Proto()))
	require.Nil(t, resp)
}
