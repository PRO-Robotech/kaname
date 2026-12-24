// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build integration

package pg_test

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/identityquota"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

func TestIdentityQuotaRequiresPersonWideLogin(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	pool := hsPool(t)
	l := operationLoginsWithScope(t, pool, true)
	h := identityquota.NewHandler(pg.NewIdentityQuotaRepo(pool)).WithReadSessions(pg.NewHumanSessionRepo(pool))
	req := &iamv1.ListIdentityQuotasRequest{}
	total, err := h.List(l.presented(t, l.first), req)
	require.NoError(t, err)
	require.NotEmpty(t, total.GetQuotas())
	s := hsSession(domain.UserID(l.first.ctx.UserID), ceremonyPad("qa511"), time.Now().UTC().Add(-time.Minute))
	s.OperationScope = domain.OperationScope{AccountID: l.a}
	hsIssue(t, pg.NewHumanSessionRepo(pool), s)
	ownerLogin := siblingOf(l.first.ctx, "qa512")
	ownerLogin.SessionID = string(s.ID)
	a := l.rig.exchangeIn(t, ownerLogin, 0x7461)
	for _, scene := range []codeScene{a, l.second} {
		scoped, err := h.List(l.presented(t, scene), req)
		require.Equal(t, codes.PermissionDenied, status.Code(err))
		require.Nil(t, scoped)
	}
	for _, scene := range []codeScene{l.first, a, l.second} {
		forwarded := membershipForwardedSession(context.Background(), scene)
		callForwardedProjectRead(t, forwarded, iamv1.IdentityQuotaService_List_FullMethodName, req,
			func(ctx context.Context, v any) (any, error) {
				response, err := h.List(ctx, v.(*iamv1.ListIdentityQuotasRequest))
				if scene.ctx.SessionID == l.first.ctx.SessionID {
					require.NoError(t, err)
					require.True(t, proto.Equal(total, response))
				} else {
					require.Equal(t, codes.PermissionDenied, status.Code(err))
					require.Nil(t, response)
				}
				return nil, nil
			})
	}
}
