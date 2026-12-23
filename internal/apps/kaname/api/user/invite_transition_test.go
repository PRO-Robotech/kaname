// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package user

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/grpc-ecosystem/grpc-gateway/v2/runtime"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"

	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"

	membershipapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/membership"
)

func TestRetiredInviteIsAbsentFromThePublicContract(t *testing.T) {
	service := iamv1.File_kaname_cloud_iam_v1_user_service_proto.Services().ByName("UserService")
	require.NotNil(t, service)
	require.Nil(t, service.Methods().ByName("Invite"))
	require.NotNil(t, service.Methods().ByName("ResendInvite"))

	for _, name := range []protoreflect.FullName{
		"kaname.cloud.iam.v1.InviteUserRequest",
		"kaname.cloud.iam.v1.InviteUserMetadata",
	} {
		_, err := protoregistry.GlobalFiles.FindDescriptorByName(name)
		require.ErrorIs(t, err, protoregistry.NotFound, "%s", name)
	}

	ctx := cmCtx()
	mux := runtime.NewServeMux()
	require.NoError(t, iamv1.RegisterUserServiceHandlerServer(ctx, mux, &Handler{}))
	request := httptest.NewRequestWithContext(ctx, http.MethodPost, "/iam/v1/users:invite", strings.NewReader(`{}`))
	request.Header.Set("Content-Type", "application/json")
	reply := httptest.NewRecorder()
	mux.ServeHTTP(reply, request)
	require.Equal(t, http.StatusNotFound, reply.Code)
}

func TestCreateMembershipRequiresInvitePermission(t *testing.T) {
	ctx := cmCtx()
	ops, repo := newFakeUsrOps(), &invPrincRepo{}
	req := &iamv1.CreateMembershipRequest{AccountId: cmAccount, Email: cmEmail}
	denied := membershipapp.NewHandler(nil, nil, nil, NewInviteUserUseCase(repo, ops, resendDenyAll{}))
	refused, err := denied.Create(ctx, req)
	require.Nil(t, refused)
	require.Equal(t, codes.PermissionDenied, status.Code(err))
	require.Empty(t, ops.ops)
	require.Empty(t, repo.mailIntents)

	allowed := NewInviteUserUseCase(repo, ops, invPrincAllowAll{}).WithInviteMailRateLimit(cmMailLimit, nil)
	member := membershipapp.NewHandler(nil, nil, nil, allowed)
	created, err := member.Create(ctx, req)
	require.NoError(t, err)
	done := awaitUsrOp(t, ops, created.GetId())
	require.Nil(t, done.Error)
	require.True(t, done.Metadata.MessageIs(&iamv1.CreateMembershipMetadata{}))
	require.True(t, done.Response.MessageIs(&iamv1.Membership{}))
	require.Len(t, ops.ops, 1)
	require.Len(t, repo.mailIntents, 1)
}
