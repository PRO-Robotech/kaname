// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package shared

import (
	"context"
	"sync/atomic"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"

	operationpb "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/callerorigin"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

// OperationReplyUnary applies the same view to a mutation as to a subsequent
// Get. It wraps the handler only on the public server (including REST).
// Workers keep their original result. Lists, Get and Cancel have their own
// scoped projections and must not be reinterpreted as mutation replies.
func OperationReplyUnary(repo operations.Repo) grpc.UnaryServerInterceptor {
	reader := PublicOperationHandler(repo)
	return func(ctx context.Context, req any, info *grpc.UnaryServerInfo, next grpc.UnaryHandler) (any, error) {
		var selfSuspend *selfMembershipSuspension
		if suspend, ok := req.(*iamv1.SuspendMembershipRequest); ok && info.FullMethod == iamv1.MembershipService_Suspend_FullMethodName {
			if p, verified := callerorigin.BoundPrincipal(ctx); verified && p.Type == "user" {
				selfSuspend = &selfMembershipSuspension{operator: domain.UserID(p.ID),
					account: domain.AccountID(suspend.GetAccountId()), membership: domain.MembershipID(suspend.GetMembershipId())}
				ctx = context.WithValue(ctx, selfMembershipSuspensionKey{}, selfSuspend)
			}
		}
		if del, ok := req.(*iamv1.DeleteUserRequest); ok && info.FullMethod == iamv1.UserService_Delete_FullMethodName {
			p := operations.PrincipalFromContext(ctx)
			if p.Type == "user" && p.ID != "" && p.ID == del.GetUserId() {
				// Committing a self-deletion invalidates the session needed for
				// the ordinary owner read below. Enqueue only after that read.
				// Once admitted, the work must run even if the reply fails.
				pending := &selfDeletion{}
				defer pending.dispatch()
				ctx = context.WithValue(ctx, selfDeletionKey{}, pending)
			}
		}
		reply, err := next(ctx, req)
		if err != nil {
			return nil, err
		}
		direct, ok := reply.(*operationpb.Operation)
		if !ok || info.FullMethod == operationpb.OperationService_Get_FullMethodName || info.FullMethod == operationpb.OperationService_Cancel_FullMethodName {
			return reply, nil
		}
		if direct.GetId() == "" {
			return nil, status.Error(codes.Internal, "missing operation receipt")
		}
		current, err := reader.Get(ctx, &operationpb.GetOperationRequest{OperationId: direct.Id})
		if err != nil {
			if status.Code(err) == codes.NotFound {
				if receipt := selfSuspend.receipt(direct); receipt != nil {
					return receipt, nil
				}
			}
			return nil, err
		}
		// Do not turn a pending acknowledgement into an inline completion
		// merely because the detached worker finished before the read.
		if !direct.GetDone() {
			return &operationpb.Operation{Id: direct.Id}, nil
		}
		if !current.GetDone() || current.GetError() != nil || direct.GetError() != nil {
			return current, nil
		}
		switch info.FullMethod {
		case iamv1.SAKeyService_Issue_FullMethodName, iamv1.UserTokenService_Issue_FullMethodName:
			return directCredentialReply(req, info.FullMethod, direct)
		default:
			return current, nil
		}
	}
}

type selfMembershipSuspensionKey struct{}

type selfMembershipSuspension struct {
	operator   domain.UserID
	account    domain.AccountID
	membership domain.MembershipID
	operation  atomic.Pointer[string]
}

// ConfirmSelfMembershipSuspension records a committed suspension of the
// operator's own membership reached through that same account's login. The
// signed writer supplies the canonical coordinates of the applied command.
// Confirmation only applies to the matching public Suspend invocation.
func ConfirmSelfMembershipSuspension(ctx context.Context, operator domain.UserID, account domain.AccountID,
	membership domain.MembershipID, operationID string,
) {
	check, ok := ctx.Value(selfMembershipSuspensionKey{}).(*selfMembershipSuspension)
	if !ok || check.operator != operator || check.account != account || check.membership != membership ||
		!ids.IsValid(operationID, domain.PrefixOperationIAM) {
		return
	}
	check.operation.CompareAndSwap(nil, &operationID)
}

func (s *selfMembershipSuspension) receipt(direct *operationpb.Operation) *operationpb.Operation {
	if s == nil || !direct.GetDone() || direct.GetError() != nil {
		return nil
	}
	id := s.operation.Load()
	if id == nil || *id != direct.GetId() || direct.GetResponse().GetTypeUrl() != "type.googleapis.com/google.protobuf.Empty" ||
		len(direct.GetResponse().GetValue()) != 0 {
		return nil
	}
	// This command retired the login used by the ordinary owner read.
	// Return the confirmed outcome of this invocation with no stored fields.
	return AuthorReceipt(&operations.Operation{ID: *id, Done: true})
}

// Only RunCredentialIssue can put a one-time field on a completed Issue
// reply, and only after MarkDone accepted the separate public payload.
// Bind it to the request and its exact response type. Never copy the
// operation's outer metadata, free text, unknown fields or principal.
func directCredentialReply(req any, method string, op *operationpb.Operation) (*operationpb.Operation, error) {
	invalid := status.Error(codes.Internal, "credential issuance not confirmed")
	kind, ok := knownOperationKind(op.GetMetadata(), op.GetResponse())
	if !ok || op.GetResponse() == nil {
		return nil, invalid
	}
	if _, ok := readCredentialReceipt(op.Metadata, op.GetResponse(), kind.response); !ok {
		return nil, invalid
	}
	discard := proto.UnmarshalOptions{DiscardUnknown: true}
	var body proto.Message
	switch in := req.(type) {
	case *iamv1.IssueSAKeyRequest:
		var issued iamv1.IssueSAKeyResponse
		if method != iamv1.SAKeyService_Issue_FullMethodName || kind.response != "IssueSAKeyResponse" || discard.Unmarshal(op.GetResponse().Value, &issued) != nil || issued.GetKey().GetSvaId() != in.GetServiceAccountId() {
			return nil, invalid
		}
		body = &issued
	case *iamv1.IssueUserTokenRequest:
		var issued iamv1.IssueUserTokenResponse
		if method != iamv1.UserTokenService_Issue_FullMethodName || kind.response != "IssueUserTokenResponse" || discard.Unmarshal(op.GetResponse().Value, &issued) != nil || issued.GetToken().GetUserId() != in.GetUserId() {
			return nil, invalid
		}
		body = &issued
	default:
		return nil, invalid
	}
	packed, err := anypb.New(body)
	if err != nil {
		return nil, invalid
	}
	return &operationpb.Operation{Id: op.Id, Done: true, Result: &operationpb.Operation_Response{Response: packed}}, nil
}
