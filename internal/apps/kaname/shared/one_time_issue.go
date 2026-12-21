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
	written bool
}

func (r *issuanceReceipt) MarkDone(ctx context.Context, id string, receipt *anypb.Any) error {
	err := r.Repo.MarkDone(ctx, id, receipt)
	r.written = err == nil
	return err
}

// RunCredentialIssue keeps the one-time response local to the authenticated
// request. Only an independently constructed public receipt reaches MarkDone.
func RunCredentialIssue(ctx context.Context, repo operations.Repo, op *operations.Operation, issue func(context.Context) (proto.Message, error)) error {
	r := &issuanceReceipt{Repo: repo}
	var direct *anypb.Any
	err := operations.RunSync(ctx, r, op, func(ctx context.Context) (*anypb.Any, error) {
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
