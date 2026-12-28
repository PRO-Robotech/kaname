// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package shared

import (
	"context"

	"github.com/PRO-Robotech/corelib/operations"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
)

// RunSync treats ErrAlreadyDone as success for idempotent work. A competing
// terminal write (including Cancel) does not authorize delivery of a new key.
type issuanceReceipt struct {
	operations.Repo
	op      *operations.Operation
	written bool
}

func (r *issuanceReceipt) MarkDone(ctx context.Context, id string, receipt *anypb.Any) error {
	err := r.complete(ctx, id, receipt)
	r.written = err == nil
	return err
}

func (r *issuanceReceipt) complete(ctx context.Context, id string, receipt *anypb.Any) error {
	if _, protected := r.Repo.(OperationExecutor); !protected {
		return r.Repo.MarkDone(ctx, id, receipt)
	}
	if r.op == nil || r.op.ID != id {
		return status.Error(codes.Unavailable, UnavailableMessage)
	}

	// Bound issuance commits its receipt with the effect. Prove that same
	// result and admission under one read budget before delivering it.
	check, release := context.WithTimeout(ctx, operationConfirmationTimeout)
	defer release()
	if err := ConfirmOperationResult(check, r.op.Metadata, receipt); err != nil {
		return err
	}
	return confirmOperationTerminal(check, func(read context.Context) error {
		return checkCredentialAdmission(read, r.Repo, r.op, receipt)
	})
}

// CheckCredentialAdmission binds the authenticated author and the original
// command to the admission before a credential can be generated.
func CheckCredentialAdmission(ctx context.Context, repo operations.Repo, op *operations.Operation) error {
	return checkCredentialAdmission(ctx, repo, op, nil)
}

func checkCredentialAdmission(ctx context.Context, repo operations.Repo, op *operations.Operation, receipt *anypb.Any) error {
	if _, fenced := repo.(OperationExecutor); !fenced {
		return nil
	}
	caller, ok := operations.PrincipalFromContextOK(ctx)
	if !ok || caller.IsAnonymous() || op == nil {
		return status.Error(codes.Unavailable, UnavailableMessage)
	}
	stored, err := repo.Get(ctx, op.ID)
	if err != nil || stored == nil || stored.Done != (receipt != nil) || stored.Principal.Type != caller.Type ||
		stored.Principal.ID != caller.ID || stored.CreatedBy != op.CreatedBy || !proto.Equal(stored.Metadata, op.Metadata) {
		return status.Error(codes.Unavailable, UnavailableMessage)
	}
	if receipt != nil && (stored.Error != nil || !sameCredentialReceipt(stored.Response, receipt)) {
		return status.Error(codes.Unavailable, UnavailableMessage)
	}
	return nil
}

func sameCredentialReceipt(stored, expected *anypb.Any) bool {
	if stored.GetTypeUrl() != expected.GetTypeUrl() {
		return false
	}
	if proto.Equal(stored, expected) {
		return true
	}
	// Map fields in a newly marshaled public receipt can have a different
	// wire ordering than the copy written inside the effect transaction.
	left, lerr := stored.UnmarshalNew()
	right, rerr := expected.UnmarshalNew()
	return lerr == nil && rerr == nil && proto.Equal(left, right)
}

// RunCredentialIssue keeps the one-time response local to the authenticated
// request. Only an independently constructed public receipt reaches MarkDone.
func RunCredentialIssue(ctx context.Context, repo operations.Repo, op *operations.Operation, issue func(context.Context) (proto.Message, error)) error {
	if err := CheckCredentialAdmission(ctx, repo, op); err != nil {
		return err
	}
	ctx, stop, err := StartOperation(ctx, repo, op.ID)
	if err != nil {
		return err
	}
	defer stop()
	ctx = WithIssueAdmission(ctx, op.Metadata)
	r := &issuanceReceipt{Repo: repo, op: op}
	var direct *anypb.Any
	err = operations.RunSync(ctx, r, op, func(ctx context.Context) (*anypb.Any, error) {
		issued, err := issue(ctx)
		if err != nil {
			return nil, err
		}
		receipt, err := publicCredentialReceipt(issued)
		if err != nil {
			return nil, err
		}
		direct, err = anypb.New(issued)
		if err != nil {
			return nil, status.Error(codes.Internal, "cannot encode issuance reply")
		}
		return receipt, nil
	})
	if err != nil {
		return err
	}
	if op.Error != nil {
		return nil
	}
	if !r.written || !op.Done || direct == nil {
		return status.Error(codes.Internal, "credential issuance was not confirmed")
	}
	if err := OperationRequestErr(ctx); err != nil {
		return status.FromContextError(err).Err()
	}
	op.Response = direct
	return nil
}

// Allowlist the public fields. A new field on an Issue response must not
// automatically become durable. The nested clients are public API views.
func publicCredentialReceipt(issued proto.Message) (*anypb.Any, error) {
	switch m := issued.(type) {
	case *iamv1.IssueSAKeyResponse:
		if m != nil {
			return anypb.New(&iamv1.IssueSAKeyResponse{
				Key: m.Key, ClientId: m.ClientId, KeyId: m.KeyId, PublicKeyPem: m.PublicKeyPem, Algorithm: m.Algorithm, Audiences: m.Audiences,
			})
		}
	case *iamv1.IssueUserTokenResponse:
		if m != nil {
			return anypb.New(&iamv1.IssueUserTokenResponse{
				Token: m.Token, ClientId: m.ClientId, KeyId: m.KeyId, PublicKeyPem: m.PublicKeyPem, Algorithm: m.Algorithm,
			})
		}
	}
	return nil, status.Error(codes.Internal, "unexpected issuance response")
}
