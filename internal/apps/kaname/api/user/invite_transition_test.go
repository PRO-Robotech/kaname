// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package user

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/grpc-ecosystem/grpc-gateway/v2/runtime"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"

	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"

	membershipapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/membership"
)

func TestInviteTransitionDisablesOnlyNewLegacyOperations(t *testing.T) {
	ctx := cmCtx()
	ops, repo := newFakeUsrOps(), &invPrincRepo{}
	req := &iamv1.InviteUserRequest{AccountId: cmAccount, Email: cmEmail}
	legacy := NewInviteUserUseCase(repo, ops, invPrincAllowAll{}).WithInviteMailRateLimit(cmMailLimit, nil)
	accepted, err := (&Handler{invite: legacy}).Invite(ctx, req)
	require.NoError(t, err)
	old := awaitUsrOp(t, ops, accepted.GetId())
	require.Nil(t, old.Error)
	require.True(t, old.Metadata.MessageIs(&iamv1.InviteUserMetadata{}))
	require.True(t, old.Response.MessageIs(&iamv1.User{}))

	retired := NewInviteUserUseCase(repo, ops, invPrincAllowAll{}).
		WithInviteMailRateLimit(cmMailLimit, nil).WithLegacyRPCDisabled(true)
	legacyHandler := &Handler{invite: retired}
	refused, err := legacyHandler.Invite(ctx, req)
	require.Nil(t, refused)
	require.Equal(t, codes.FailedPrecondition, status.Code(err))
	require.Contains(t, status.Convert(err).Message(), "MembershipService.Create")

	mux := runtime.NewServeMux()
	require.NoError(t, iamv1.RegisterUserServiceHandlerServer(ctx, mux, legacyHandler))
	body, err := protojson.Marshal(req)
	require.NoError(t, err)
	request := httptest.NewRequestWithContext(ctx, http.MethodPost, "/iam/v1/users:invite", bytes.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	reply := httptest.NewRecorder()
	mux.ServeHTTP(reply, request)
	require.Equal(t, http.StatusBadRequest, reply.Code)
	require.Contains(t, reply.Body.String(), "MembershipService.Create")

	denied := NewInviteUserUseCase(repo, ops, resendDenyAll{}).WithLegacyRPCDisabled(true)
	refused, err = (&Handler{invite: denied}).Invite(ctx, req)
	require.Nil(t, refused)
	require.Equal(t, codes.PermissionDenied, status.Code(err))
	stored, err := ops.Get(ctx, old.ID)
	require.NoError(t, err)
	require.Equal(t, old, stored)
	require.Len(t, ops.ops, 1)
	require.Len(t, repo.mailIntents, 1)

	member := membershipapp.NewHandler(nil, nil, nil, retired)
	created, err := member.Create(ctx, &iamv1.CreateMembershipRequest{AccountId: cmAccount, Email: "cutover-member@kacho.local"})
	require.NoError(t, err)
	done := awaitUsrOp(t, ops, created.GetId())
	require.Nil(t, done.Error)
	require.True(t, done.Metadata.MessageIs(&iamv1.CreateMembershipMetadata{}))
	require.True(t, done.Response.MessageIs(&iamv1.Membership{}))
}
