// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package shared

import (
	"context"
	"crypto/sha256"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"

	operationpb "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/workloadfed"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

// OperationReplyUnary applies the same view to a mutation as to a subsequent
// Get. It wraps the handler only on the public server (including REST).
// Workers keep their original result. Lists, Get and Cancel have their own
// scoped projections and must not be reinterpreted as mutation replies.
func OperationReplyUnary(repo operations.Repo) grpc.UnaryServerInterceptor {
	reader := PublicOperationHandler(repo)
	return func(ctx context.Context, req any, info *grpc.UnaryServerInfo, next grpc.UnaryHandler) (any, error) {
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
		current, err := reader.Get(withFederationMutationView(ctx, info.FullMethod, req), &operationpb.GetOperationRequest{OperationId: direct.Id})
		if err != nil {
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

type federationMutationViewKey struct{}

// PrepareFederationOperation keeps ordinary repositories on their existing
// path. The PostgreSQL pair admits a new operation after the key lookup.
func PrepareFederationOperation(ctx context.Context, repo operations.Repo, store any, req *workloadfed.ExternalIssuerCommandRequest, op operations.Operation) error {
	if txStore, ok := store.(interface{ SupportsFederationOperationAdmission() bool }); ok && txStore.SupportsFederationOperationAdmission() {
		if admission, ok := repo.(interface {
			AdmitFederationOperation(context.Context, operations.Operation) error
		}); ok {
			req.AdmitOperation = func(txCtx context.Context) error { return admission.AdmitFederationOperation(txCtx, op) }
			return nil
		}
	}
	return repo.Create(ctx, op)
}

type FederationOperationView struct {
	Account bool
	KeyID   string
}

// FederationMutationView identifies the surface of an admitted mutation.
// A direct Operation.Get has no preference and uses the original surface.
func FederationMutationView(ctx context.Context) (FederationOperationView, bool) {
	view, ok := ctx.Value(federationMutationViewKey{}).(FederationOperationView)
	return view, ok
}

func withFederationMutationView(ctx context.Context, method string, req any) context.Context {
	switch method {
	case iamv1.AccountService_Update_FullMethodName:
		if account, ok := req.(*iamv1.UpdateAccountRequest); ok && account.GetExternalIssuerChange() != nil {
			view := FederationOperationView{Account: true, KeyID: account.GetExternalIssuerChange().GetRevokeKey().GetKeyId()}
			return context.WithValue(ctx, federationMutationViewKey{}, view)
		}
	case iamv1.IdentityProviderService_Create_FullMethodName,
		iamv1.IdentityProviderService_PreparePolicy_FullMethodName,
		iamv1.IdentityProviderService_RevokeKey_FullMethodName,
		iamv1.IdentityProviderService_UpdateConfig_FullMethodName,
		iamv1.IdentityProviderService_Enable_FullMethodName,
		iamv1.IdentityProviderService_Disable_FullMethodName,
		iamv1.IdentityProviderService_Retire_FullMethodName:
		return context.WithValue(ctx, federationMutationViewKey{}, FederationOperationView{})
	}
	return ctx
}

func IdentityProviderOperationMetadata(kind workloadfed.ExternalIssuerCommandKind, accountID, providerID string, purpose iamv1.IdentityProvider_Purpose) proto.Message {
	switch kind {
	case workloadfed.CommandCreateIssuer:
		return &iamv1.CreateIdentityProviderMetadata{AccountId: accountID, ProviderId: providerID, Purpose: purpose}
	case workloadfed.CommandPreparePolicy:
		return &iamv1.PrepareIdentityProviderPolicyMetadata{AccountId: accountID, ProviderId: providerID, Purpose: purpose}
	case workloadfed.CommandRevokeKey:
		return &iamv1.RevokeIdentityProviderKeyMetadata{AccountId: accountID, ProviderId: providerID, Purpose: purpose}
	case workloadfed.CommandUpdateConfig:
		return &iamv1.UpdateIdentityProviderConfigMetadata{AccountId: accountID, ProviderId: providerID, Purpose: purpose}
	case workloadfed.CommandEnableIssuer:
		return &iamv1.EnableIdentityProviderMetadata{AccountId: accountID, ProviderId: providerID, Purpose: purpose}
	case workloadfed.CommandDisableIssuer:
		return &iamv1.DisableIdentityProviderMetadata{AccountId: accountID, ProviderId: providerID, Purpose: purpose}
	case workloadfed.CommandRetireIssuer:
		return &iamv1.RetireIdentityProviderMetadata{AccountId: accountID, ProviderId: providerID, Purpose: purpose}
	}
	return nil
}

// PreviousFederationRequestDigest recognizes rows written before both APIs
// started hashing the same domain command. It is only used to read old rows.
func PreviousFederationRequestDigest(req proto.Message, kind workloadfed.ExternalIssuerCommandKind, accountID string, accountAPI bool) ([32]byte, error) {
	request := proto.Clone(req).ProtoReflect()
	request.Clear(request.Descriptor().Fields().ByName("idempotency_key"))
	raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(request.Interface())
	if err != nil {
		return [32]byte{}, err
	}
	prefix := "kaname.r4.identity_provider.v1:" + string(kind) + "\x00"
	if accountAPI {
		prefix = "kaname.r4.external_issuer_change.v1:"
	}
	return sha256.Sum256(append([]byte(prefix+accountID+"\x00"), raw...)), nil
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
