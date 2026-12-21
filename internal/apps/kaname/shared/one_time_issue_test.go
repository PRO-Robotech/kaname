// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package shared

import (
	"context"
	"errors"
	"testing"

	"github.com/PRO-Robotech/corelib/operations"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	rpcstatus "google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/emptypb"
)

type issueRecorder struct {
	operations.Repo
	saved   *anypb.Any
	refusal *rpcstatus.Status
	err     error
}

func (r *issueRecorder) MarkDone(_ context.Context, _ string, receipt *anypb.Any) error {
	r.saved = receipt
	return r.err
}
func (r *issueRecorder) MarkError(_ context.Context, _ string, st *rpcstatus.Status) error {
	r.refusal = st
	return r.err
}

func TestIssueReceipt_FirstWriteContainsPublicFieldsOnly(t *testing.T) {
	for _, tc := range []struct {
		name           string
		reply, receipt proto.Message
	}{
		{"service account key", &iamv1.IssueSAKeyResponse{KeyId: "kid", PrivateKeyPem: "unit-private", PublicKeyPem: "public", Audiences: []string{"aud"}}, &iamv1.IssueSAKeyResponse{KeyId: "kid", PublicKeyPem: "public", Audiences: []string{"aud"}}},
		{"service account secret", &iamv1.IssueSAKeyResponse{KeyId: "kid", Secret: "unit-secret"}, &iamv1.IssueSAKeyResponse{KeyId: "kid"}},
		{"user key", &iamv1.IssueUserTokenResponse{KeyId: "kid", PrivateKeyPem: "unit-private", PublicKeyPem: "public"}, &iamv1.IssueUserTokenResponse{KeyId: "kid", PublicKeyPem: "public"}},
		{"user secret", &iamv1.IssueUserTokenResponse{KeyId: "kid", Secret: "unit-secret"}, &iamv1.IssueUserTokenResponse{KeyId: "kid"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, err := range []error{nil, operations.ErrAlreadyDone, errors.New("write refused")} {
				r := &issueRecorder{err: err}
				op := &operations.Operation{}
				got := RunCredentialIssue(context.Background(), r, op, func(context.Context) (proto.Message, error) { return tc.reply, nil })
				if r.saved == nil || r.refusal != nil {
					t.Fatal("missing terminal write")
				}
				body, e := r.saved.UnmarshalNew()
				if e != nil || !proto.Equal(body, tc.receipt) {
					t.Fatal("unexpected persisted fields")
				}
				if err != nil {
					if status.Code(got) != codes.Internal || op.Response != nil && !proto.Equal(op.Response, r.saved) {
						t.Fatal("unconfirmed write allowed delivery")
					}
					continue
				}
				if got != nil || !op.Done || op.Error != nil || op.Response == nil {
					t.Fatal("missing direct reply")
				}
				reply, e := op.Response.UnmarshalNew()
				if e != nil || !proto.Equal(reply, tc.reply) {
					t.Fatal("wrong direct fields")
				}
			}
		})
	}
}

func TestIssueReceipt_UnsupportedOrFailedIssuanceHasNoPayload(t *testing.T) {
	for _, work := range []func(context.Context) (proto.Message, error){
		func(context.Context) (proto.Message, error) { return &emptypb.Empty{}, nil },
		func(context.Context) (proto.Message, error) { return (*iamv1.IssueSAKeyResponse)(nil), nil },
		func(context.Context) (proto.Message, error) {
			return &iamv1.IssueUserTokenResponse{Secret: "unit-secret"}, errors.New("unit internal failure")
		},
		func(context.Context) (proto.Message, error) { panic("unit panic") },
	} {
		r := &issueRecorder{}
		op := &operations.Operation{}
		err := RunCredentialIssue(context.Background(), r, op, work)
		if err != nil || !op.Done || op.Response != nil || op.Error.GetCode() != int32(codes.Internal) || r.saved != nil || r.refusal == nil {
			t.Fatal("unexpected result on failed issuance")
		}
	}
}
