// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package sa_keys

import (
	"context"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/pagetoken"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/scopedpage"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type saKeyInventoryFunc func(context.Context, domain.ServiceAccountID, string, int32) ([]domain.ServiceAccountOAuthClient, string, error)

func (f saKeyInventoryFunc) ListSAKeys(ctx context.Context, id domain.ServiceAccountID, token string, size int32) ([]domain.ServiceAccountOAuthClient, string, error) {
	return f(ctx, id, token, size)
}

func TestSAKeyListUsesCredentialInventory(t *testing.T) {
	ctx := t.Context()
	const target, keyID = "sva00000000000000001", "sak00000000000000001"
	page := scopedpage.View{Prefix: scopedpage.SAKeyPrefix}
	token := page.Token(ctx, pagetoken.Cursor{CreatedAt: time.Unix(1, 0), ID: "sak00000000000000000"})
	next := page.Token(ctx, pagetoken.Cursor{CreatedAt: time.Unix(2, 0), ID: keyID})
	req := &iamv1.ListSAKeysRequest{ServiceAccountId: target, PageToken: token, PageSize: 1}
	h := NewHandler(nil, nil, nil)
	resp, err := h.List(ctx, req)
	require.Equal(t, codes.Unavailable, status.Code(err))
	require.Nil(t, resp)

	calls := 0
	h.WithCredentialInventory(saKeyInventoryFunc(func(gotCtx context.Context, id domain.ServiceAccountID, gotToken string, size int32) ([]domain.ServiceAccountOAuthClient, string, error) {
		calls++
		require.Equal(t, ctx, gotCtx)
		require.Equal(t, domain.ServiceAccountID(target), id)
		require.Equal(t, token, gotToken)
		require.EqualValues(t, 1, size)
		return []domain.ServiceAccountOAuthClient{{ID: keyID, SvaID: id, Name: "deploy"}}, next, nil
	}))
	_, err = h.List(ctx, &iamv1.ListSAKeysRequest{ServiceAccountId: target, PageToken: "not-a-cursor"})
	require.Equal(t, codes.InvalidArgument, status.Code(err))
	require.Zero(t, calls)
	resp, err = h.List(ctx, req)
	require.NoError(t, err)
	require.Equal(t, 1, calls)
	require.Len(t, resp.GetKeys(), 1)
	require.Equal(t, keyID, resp.GetKeys()[0].GetId())
	require.Equal(t, "deploy", resp.GetKeys()[0].GetName())
	require.Equal(t, next, resp.GetNextPageToken())

	h.WithCredentialInventory(saKeyInventoryFunc(func(context.Context, domain.ServiceAccountID, string, int32) ([]domain.ServiceAccountOAuthClient, string, error) {
		return nil, "", iamerr.Wrapf(iamerr.ErrUnavailable, "private source detail")
	}))
	resp, err = h.List(ctx, req)
	require.Equal(t, codes.Unavailable, status.Code(err))
	require.Equal(t, shared.UnavailableMessage, status.Convert(err).Message())
	require.Nil(t, resp)
}
