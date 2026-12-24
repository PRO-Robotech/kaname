// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package shared

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	rpcstatus "google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/emptypb"

	operationpb "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/callerorigin"
	"github.com/PRO-Robotech/kaname/internal/domain"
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
	t.Run("self_delete_read_refused", func(t *testing.T) {
		row := sampleOp()
		repo := newOwnedOpsRepo(row)
		ctx := operations.WithPrincipal(t.Context(), row.Principal)
		link := OperationReplyUnary(repo)
		info := &grpc.UnaryServerInfo{FullMethod: iamv1.UserService_Delete_FullMethodName}
		request := &iamv1.DeleteUserRequest{UserId: row.Principal.ID}
		var calls atomic.Int32
		out, err := link(ctx, request, info, func(ctx context.Context, _ any) (any, error) {
			RunResourceDeletion(ctx, repo, row.ID, func(context.Context) (*anypb.Any, error) {
				calls.Add(1)
				return anypb.New(&emptypb.Empty{})
			})
			// A mismatched reply cannot expose an ID or discard the admitted work.
			return &operationpb.Operation{Id: "iopother"}, nil
		})
		require.Nil(t, out)
		require.Equal(t, codes.NotFound, status.Code(err))
		wait, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		require.NoError(t, operations.Wait(wait))
		require.EqualValues(t, 1, calls.Load())
	})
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

func TestOperationReply_ConfirmedSelfMembershipSuspensionReturnsMinimalReceipt(t *testing.T) {
	const account, membership = "member-account", "mbr-00000000000000001"
	principal := operations.Principal{Type: "user", ID: "usr_alice"}
	operationID := ids.NewID(domain.PrefixOperationIAM)
	request := &iamv1.SuspendMembershipRequest{AccountId: account, MembershipId: membership,
		Reason: iamv1.SuspendMembershipRequest_REASON_ABUSE, IdempotencyKey: "self-suspend"}
	confirm := func(ctx context.Context) {
		ConfirmSelfMembershipSuspension(context.WithoutCancel(ctx), domain.UserID(principal.ID), account, membership, operationID)
	}
	for _, tc := range []struct {
		name       string
		method     string
		unverified bool
		readError  bool
		confirm    func(context.Context)
		change     func(*operationpb.Operation)
		want       codes.Code
	}{
		{name: "confirmed", confirm: confirm},
		{name: "no confirmation", want: codes.NotFound},
		{name: "unverified", unverified: true, confirm: confirm, want: codes.NotFound},
		{name: "owner read failed", readError: true, confirm: confirm, want: codes.Internal},
		{name: "other RPC", method: iamv1.MembershipService_Resume_FullMethodName, confirm: confirm, want: codes.NotFound},
		{name: "different operator", confirm: func(ctx context.Context) {
			ConfirmSelfMembershipSuspension(ctx, "usr_other", account, membership, operationID)
		}, want: codes.NotFound},
		{name: "different account", confirm: func(ctx context.Context) {
			ConfirmSelfMembershipSuspension(ctx, domain.UserID(principal.ID), "other-account", membership, operationID)
		}, want: codes.NotFound},
		{name: "different membership", confirm: func(ctx context.Context) {
			ConfirmSelfMembershipSuspension(ctx, domain.UserID(principal.ID), account, "mbr-00000000000000002", operationID)
		}, want: codes.NotFound},
		{name: "different operation", confirm: confirm, change: func(out *operationpb.Operation) {
			out.Id = ids.NewID(domain.PrefixOperationIAM)
		}, want: codes.NotFound},
		{name: "pending", confirm: confirm, change: func(out *operationpb.Operation) {
			out.Done = false
		}, want: codes.NotFound},
		{name: "failed", confirm: confirm, change: func(out *operationpb.Operation) {
			out.Result = &operationpb.Operation_Error{Error: status.New(codes.Aborted, "interrupted").Proto()}
		}, want: codes.NotFound},
		{name: "unexpected response", confirm: confirm, change: func(out *operationpb.Operation) {
			out.GetResponse().Value = []byte{8, 1}
		}, want: codes.NotFound},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := operations.WithPrincipal(t.Context(), principal)
			if !tc.unverified {
				ctx = callerorigin.With(ctx, callerorigin.PresentedCredential)
			}
			method := tc.method
			if method == "" {
				method = iamv1.MembershipService_Suspend_FullMethodName
			}
			var repo operations.Repo = newOwnedOpsRepo(sampleOp())
			if tc.readError {
				repo = &replyOwnerReadFailure{ownedOpsRepo: newOwnedOpsRepo(sampleOp())}
			}
			link := OperationReplyUnary(repo)
			got, err := link(ctx, request, &grpc.UnaryServerInfo{FullMethod: method}, func(inner context.Context, _ any) (any, error) {
				if tc.confirm != nil {
					tc.confirm(inner)
				}
				out := AuthorReceipt(&operations.Operation{ID: operationID, Done: true})
				out.Metadata = &anypb.Any{TypeUrl: "private"}
				if tc.change != nil {
					tc.change(out)
				}
				return out, nil
			})
			require.Equal(t, tc.want, status.Code(err), "%v", err)
			if tc.want != codes.OK {
				require.Nil(t, got)
				return
			}
			require.True(t, proto.Equal(AuthorReceipt(&operations.Operation{ID: operationID, Done: true}), got.(*operationpb.Operation)))
		})
	}
}

type replyOwnerReadFailure struct{ *ownedOpsRepo }

func (*replyOwnerReadFailure) GetOwned(context.Context, string, operations.Owner) (*operations.Operation, error) {
	return nil, status.Error(codes.Unavailable, "database unavailable")
}
