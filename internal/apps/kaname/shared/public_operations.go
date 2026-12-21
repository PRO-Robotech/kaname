// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package shared

import (
	"context"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/corelib/operations/operationspb"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	rpcstatus "google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
)

// PublicOperationHandler keeps Corelib's owner predicate inside Get and
// Cancel. Only the public transport sees the projected records. Workers and
// transaction confirmation still use the original repository.
func PublicOperationHandler(repo operations.Repo) *operationspb.Handler {
	owned, ok := operations.AsOwned(repo)
	if !ok {
		// Corelib refuses Get and Cancel without the scoped port.
		return operationspb.NewHandler(repo)
	}
	return operationspb.NewHandler(&publicOperationReads{Repo: repo, OwnedOperationRepo: owned})
}

type publicOperationReads struct {
	operations.Repo
	operations.OwnedOperationRepo
}

func (r *publicOperationReads) GetOwned(ctx context.Context, id string, owner operations.Owner) (*operations.Operation, error) {
	op, err := r.OwnedOperationRepo.GetOwned(ctx, id, owner)
	if err != nil {
		return nil, err
	}
	if op == nil || op.ID != id {
		return nil, operations.ErrNotFound
	}
	if op.Done && op.Error.GetCode() == int32(codes.FailedPrecondition) && op.Response == nil {
		receipt := authorReceipt(op)
		if proof, ok := r.OwnedOperationRepo.(interface {
			ConfirmedDeletionRefusal(context.Context, string, operations.Owner) *rpcstatus.Status
		}); ok {
			if safe := proof.ConfirmedDeletionRefusal(ctx, id, owner); safe.GetCode() == int32(codes.FailedPrecondition) {
				receipt.Error = safe
			}
		}
		return receipt, nil
	}
	return projectOwnedRead(op), nil
}

func (r *publicOperationReads) CancelOwned(ctx context.Context, id string, owner operations.Owner) (*operations.Operation, error) {
	op, err := r.OwnedOperationRepo.CancelOwned(ctx, id, owner)
	if err != nil {
		return nil, err
	}
	if op == nil || op.ID != id {
		return nil, operations.ErrNotFound
	}
	// Cancel reports an outcome. It is not a second result-read API.
	return authorReceipt(op), nil
}

// Check the declared pair before interpreting a stored Any. A future type,
// a partially restored row or an inconsistent result has no public details.
func projectOwnedRead(op *operations.Operation) *operations.Operation {
	// A confirmed rollback is a closed outcome, not the free-form cause.
	// Do not infer it from Aborted alone or expose it in history and Cancel.
	if op != nil && op.Done && op.Response == nil && op.Error.GetCode() == int32(codes.Aborted) &&
		op.Error.GetMessage() == iamerr.SerializationConflictTerminalText && len(op.Error.GetDetails()) == 0 {
		receipt := authorReceipt(op)
		receipt.Error.Message = iamerr.SerializationConflictTerminalText
		return receipt
	}
	kind, ok := knownOperationKind(op.Metadata, op.Response)
	if !ok || (!op.Done && (op.Response != nil || op.Error != nil)) || (op.Done && (op.Response == nil) == (op.Error == nil)) {
		return authorReceipt(op)
	}
	if op.Response == nil {
		return op
	}
	switch kind.response {
	case "IssueSAKeyResponse", "IssueUserTokenResponse", "CreateInteractiveClientResponse":
		public, ok := readCredentialReceipt(op.Metadata, op.Response, kind.response)
		if !ok {
			return authorReceipt(op)
		}
		snapshot := *op
		snapshot.Response = public
		return &snapshot
	default:
		return op
	}
}

// In particular, an old row may predate the no-secret-at-rest invariant.
// Rebuild its public payload using only known fields. The original Any is
// never modified, even when shared between concurrent callers.
func readCredentialReceipt(metadata, raw *anypb.Any, kind string) (*anypb.Any, bool) {
	discard := proto.UnmarshalOptions{DiscardUnknown: true}
	var issued proto.Message
	switch kind {
	case "IssueSAKeyResponse":
		var m iamv1.IssueSAKeyMetadata
		var b iamv1.IssueSAKeyResponse
		if discard.Unmarshal(metadata.Value, &m) != nil || discard.Unmarshal(raw.Value, &b) != nil ||
			m.KeyId == "" || m.ServiceAccountId == "" || m.KeyId != b.KeyId || m.KeyId != b.ClientId || m.KeyId != b.GetKey().GetId() || m.ServiceAccountId != b.GetKey().GetSvaId() {
			return nil, false
		}
		issued = &b
	case "IssueUserTokenResponse":
		var m iamv1.IssueUserTokenMetadata
		var b iamv1.IssueUserTokenResponse
		if discard.Unmarshal(metadata.Value, &m) != nil || discard.Unmarshal(raw.Value, &b) != nil ||
			m.KeyId == "" || m.UserId == "" || m.KeyId != b.KeyId || m.KeyId != b.ClientId || m.KeyId != b.GetToken().GetId() || m.UserId != b.GetToken().GetUserId() {
			return nil, false
		}
		issued = &b
	case "CreateInteractiveClientResponse":
		var m iamv1.CreateInteractiveClientMetadata
		var b iamv1.CreateInteractiveClientResponse
		if discard.Unmarshal(metadata.Value, &m) != nil || discard.Unmarshal(raw.Value, &b) != nil ||
			m.InteractiveClientId == "" || m.InteractiveClientId != b.GetInteractiveClient().GetId() {
			return nil, false
		}
		clean, err := anypb.New(&iamv1.CreateInteractiveClientResponse{InteractiveClient: b.InteractiveClient})
		return clean, err == nil
	default:
		return nil, false
	}
	clean, err := publicCredentialReceipt(issued)
	return clean, err == nil
}
