// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package shared

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/transaction"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/stretchr/testify/require"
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

type delayedIssueRepository struct {
	OperationExecution
	row           operations.Operation
	staged        *anypb.Any
	records       int
	confirmations int
}

func (r *delayedIssueRepository) NewOperationExecution(string) OperationExecution {
	return r
}

func (r *delayedIssueRepository) ClaimForExecution(_ context.Context, id string) (bool, error) {
	return id == r.row.ID, nil
}

func (*delayedIssueRepository) RenewExecution(context.Context) (bool, error) {
	return false, nil
}

func (r *delayedIssueRepository) Get(ctx context.Context, id string) (*operations.Operation, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if id != r.row.ID {
		return nil, operations.ErrNotFound
	}
	row := r.row
	return &row, nil
}

func (r *delayedIssueRepository) RecordResult(ctx context.Context, _ transaction.Tx, meta, reply *anypb.Any) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !proto.Equal(meta, r.row.Metadata) {
		return errors.New("unexpected admission")
	}
	r.records++
	r.staged = reply
	return nil
}

func (r *delayedIssueRepository) ConfirmResult(ctx context.Context, meta, reply *anypb.Any) error {
	r.confirmations++
	if err := ctx.Err(); err != nil {
		return err
	}
	if !r.row.Done || !proto.Equal(meta, r.row.Metadata) || !proto.Equal(reply, r.row.Response) {
		return errors.New("receipt not confirmed")
	}
	return nil
}

func (*delayedIssueRepository) MarkDone(context.Context, string, *anypb.Any) error {
	return errors.New("unexpected terminal write after issuance")
}

func (*delayedIssueRepository) MarkError(ctx context.Context, _ string, _ *rpcstatus.Status) error {
	return ctx.Err()
}

func TestRunCredentialIssueResolvesCommitAfterHeartbeatStops(t *testing.T) {
	for _, tc := range []struct {
		name          string
		committed     bool
		cancelRequest bool
		wantReply     bool
		confirmations int
	}{
		{name: "confirmed receipt", committed: true, wantReply: true, confirmations: 2},
		{name: "missing receipt", confirmations: 1},
		{name: "request canceled", committed: true, cancelRequest: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				issued := &iamv1.IssueSAKeyResponse{
					Key: &iamv1.ServiceAccountOAuthClient{Id: "key-id", SvaId: "account-id"}, KeyId: "key-id", ClientId: "key-id",
				}
				op := sampleOp()
				var err error
				op.Metadata, err = anypb.New(&iamv1.IssueSAKeyMetadata{KeyId: issued.KeyId, ServiceAccountId: issued.Key.SvaId})
				require.NoError(t, err)
				repo := &delayedIssueRepository{row: *op}
				parent, cancel := context.WithCancel(operations.WithPrincipal(t.Context(), op.Principal))
				defer cancel()

				err = RunCredentialIssue(parent, repo, op, func(ctx context.Context) (proto.Message, error) {
					ctx, witness := NewIssueWitness(ctx, func(row *iamv1.IssueSAKeyResponse) proto.Message { return row })
					require.NoError(t, RecordIssue(ctx, nil, issued))
					if tc.committed {
						repo.row.Done, repo.row.Response = true, repo.staged
					}
					<-ctx.Done()
					require.NoError(t, parent.Err())
					if tc.cancelRequest {
						cancel()
					}
					return witness.Resolve(ctx, nil, errors.New("COMMIT reply lost"))
				})

				require.Equal(t, 1, repo.records)
				require.Equal(t, tc.confirmations, repo.confirmations)
				if !tc.wantReply {
					require.Error(t, err)
					require.Nil(t, op.Response)
					return
				}
				require.NoError(t, err)
				require.True(t, op.Done)
				out, err := op.Response.UnmarshalNew()
				require.NoError(t, err)
				require.True(t, proto.Equal(issued, out))
			})
		})
	}
}
