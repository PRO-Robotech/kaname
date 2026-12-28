// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package shared

import (
	"context"

	"github.com/PRO-Robotech/kaname/internal/transaction"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
)

type issueAdmissionKey struct{}
type issueWitnessKey[T any] struct{}

// WithIssueAdmission attaches the original command after worker dispatch.
// Neither the provider's credential nor the direct reply is part of it.
func WithIssueAdmission(ctx context.Context, metadata *anypb.Any) context.Context {
	if metadata == nil {
		return ctx
	}
	return context.WithValue(ctx, issueAdmissionKey{}, metadata)
}

// IssueWitness is local to one RPC. The owner of the database transaction
// has the persisted row, while only the API knows its public projection.
// Keep the row available to this RPC across an ambiguous COMMIT only.
type IssueWitness[T any] struct {
	project           func(T) proto.Message
	metadata, receipt *anypb.Any
	row               T
}

func NewIssueWitness[T any](ctx context.Context, project func(T) proto.Message) (context.Context, *IssueWitness[T]) {
	meta, _ := ctx.Value(issueAdmissionKey{}).(*anypb.Any)
	w := &IssueWitness[T]{project: project, metadata: meta}
	return context.WithValue(ctx, issueWitnessKey[T]{}, w), w
}

func RecordIssue[T any](ctx context.Context, tx transaction.Tx, row T) error {
	if _, active := OperationExecutionFromContext(ctx); !active {
		return nil
	}
	w, ok := ctx.Value(issueWitnessKey[T]{}).(*IssueWitness[T])
	if !ok || w.metadata == nil {
		return status.Error(codes.Unavailable, UnavailableMessage)
	}
	projected := w.project(row)
	if !matchesIssueAdmission(w.metadata, projected) {
		return status.Error(codes.Unavailable, UnavailableMessage)
	}
	receipt, err := publicCredentialReceipt(projected)
	if err != nil {
		return err
	}
	if err := RecordOperationResult(ctx, tx, w.metadata, receipt); err != nil {
		return err
	}
	w.row, w.receipt = row, receipt
	return nil
}

// Resolve must run after the writer returned its connection. A failed
// read, uncommitted row, foreign attempt or cancellation never grants
// permission to expose material from this request.
func (w *IssueWitness[T]) Resolve(ctx context.Context, row T, err error) (T, error) {
	if err != nil && w.receipt != nil && ConfirmOperationResult(ctx, w.metadata, w.receipt) == nil {
		return w.row, nil
	}
	return row, err
}

func matchesIssueAdmission(metadata *anypb.Any, reply proto.Message) bool {
	switch r := reply.(type) {
	case *iamv1.IssueSAKeyResponse:
		var m iamv1.IssueSAKeyMetadata
		return r != nil && metadata.UnmarshalTo(&m) == nil && m.KeyId != "" && m.ServiceAccountId != "" &&
			m.KeyId == r.KeyId && m.KeyId == r.ClientId && m.KeyId == r.Key.GetId() && m.ServiceAccountId == r.Key.GetSvaId()
	case *iamv1.IssueUserTokenResponse:
		var m iamv1.IssueUserTokenMetadata
		return r != nil && metadata.UnmarshalTo(&m) == nil && m.KeyId != "" && m.UserId != "" &&
			m.KeyId == r.KeyId && m.KeyId == r.ClientId && m.KeyId == r.Token.GetId() && m.UserId == r.Token.GetUserId()
	}
	return false
}
