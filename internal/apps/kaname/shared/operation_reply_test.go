// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package shared

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
	rpcstatus "google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/emptypb"

	operationpb "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/operations"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

func TestOperationReply_OnlyConfirmedIssueHasDirectMaterial(t *testing.T) {
	for _, tc := range []struct {
		method                      string
		request, wrong, meta, reply proto.Message
	}{
		{iamv1.SAKeyService_Issue_FullMethodName,
			&iamv1.IssueSAKeyRequest{ServiceAccountId: "sa"}, &iamv1.IssueSAKeyRequest{ServiceAccountId: "other"},
			&iamv1.IssueSAKeyMetadata{KeyId: "kid", ServiceAccountId: "sa"},
			&iamv1.IssueSAKeyResponse{Key: &iamv1.ServiceAccountOAuthClient{Id: "kid", SvaId: "sa"}, ClientId: "kid", KeyId: "kid", PrivateKeyPem: "unit-private"}},
		{iamv1.UserTokenService_Issue_FullMethodName,
			&iamv1.IssueUserTokenRequest{UserId: "owner"}, &iamv1.IssueUserTokenRequest{UserId: "other"},
			&iamv1.IssueUserTokenMetadata{KeyId: "tid", UserId: "owner"},
			&iamv1.IssueUserTokenResponse{Token: &iamv1.UserOAuthClient{Id: "tid", UserId: "owner"}, ClientId: "tid", KeyId: "tid", Secret: "unit-secret"}},
	} {
		t.Run(tc.method, func(t *testing.T) {
			stored := sampleOp()
			stored.Done = true
			stored.Response = &anypb.Any{TypeUrl: "type.googleapis.com/google.protobuf.Empty"}
			ctx := operations.WithPrincipal(t.Context(), stored.Principal)
			repo := newOwnedOpsRepo(stored)
			link := OperationReplyUnary(repo)
			direct := *stored
			direct.Description = "private"
			var err error
			direct.Metadata, err = anypb.New(tc.meta)
			require.NoError(t, err)
			direct.Response, err = anypb.New(tc.reply)
			require.NoError(t, err)
			direct.Response.Value = append(direct.Response.Value, 0xa0, 0x06, 0x01)
			next := func(context.Context, any) (any, error) { return OperationToProto(&direct), nil }
			info := &grpc.UnaryServerInfo{FullMethod: tc.method}
			out, err := link(ctx, tc.request, info, next)
			require.NoError(t, err)
			reply := out.(*operationpb.Operation)
			clean, err := anypb.New(tc.reply)
			require.NoError(t, err)
			require.True(t, proto.Equal(&operationpb.Operation{Id: stored.ID, Done: true, Result: &operationpb.Operation_Response{Response: clean}}, reply))
			out, err = link(ctx, tc.wrong, info, next)
			require.Error(t, err)
			require.Nil(t, out)
			out, err = link(ctx, tc.request, &grpc.UnaryServerInfo{FullMethod: iamv1.ProjectService_Create_FullMethodName}, next)
			require.NoError(t, err)
			require.True(t, proto.Equal(out.(*operationpb.Operation), AuthorReceipt(stored)))
			stored.Done = false
			stored.Response = nil
			out, err = link(ctx, tc.request, info, next)
			require.NoError(t, err)
			require.True(t, proto.Equal(out.(*operationpb.Operation), AuthorReceipt(stored)))
			stored.Done = true
			stored.Error = &rpcstatus.Status{Code: int32(codes.Aborted), Message: iamerr.SerializationConflictTerminalText}
			out, err = link(ctx, tc.request, info, next)
			require.NoError(t, err)
			require.Equal(t, iamerr.SerializationConflictTerminalText, out.(*operationpb.Operation).GetError().GetMessage())
			require.Nil(t, out.(*operationpb.Operation).GetResponse())
			stored.Error.Message = "private"
			out, err = link(ctx, tc.request, info, next)
			require.NoError(t, err)
			require.True(t, proto.Equal(out.(*operationpb.Operation), AuthorReceipt(stored)))
			stored.Principal.ID = "other"
			out, err = link(ctx, tc.request, info, next)
			require.Equal(t, codes.NotFound, status.Code(err))
			require.Nil(t, out)
		})
	}
}

func TestOperationReply_PendingAndNonOperations(t *testing.T) {
	row := sampleOp()
	row.Description = "private"
	var err error
	row.Metadata, err = anypb.New(&iamv1.CreateProjectMetadata{ProjectId: "private"})
	require.NoError(t, err)
	ctx := operations.WithPrincipal(t.Context(), row.Principal)
	link := OperationReplyUnary(newOwnedOpsRepo(row))
	info := &grpc.UnaryServerInfo{FullMethod: iamv1.ProjectService_Create_FullMethodName}
	out, err := link(ctx, nil, info, func(context.Context, any) (any, error) { return OperationToProto(row), nil })
	require.NoError(t, err)
	require.True(t, proto.Equal(out.(*operationpb.Operation), &operationpb.Operation{Id: row.ID}))
	other := &emptypb.Empty{}
	out, err = link(ctx, nil, info, func(context.Context, any) (any, error) { return other, nil })
	require.NoError(t, err)
	require.Same(t, other, out)
	out, err = link(ctx, nil, info, func(context.Context, any) (any, error) {
		return OperationToProto(row), status.Error(codes.PermissionDenied, "denied")
	})
	require.Equal(t, codes.PermissionDenied, status.Code(err))
	require.Nil(t, out)
}
