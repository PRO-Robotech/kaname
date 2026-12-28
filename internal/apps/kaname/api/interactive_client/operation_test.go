// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package interactiveclient

import (
	"context"
	"testing"
	"testing/synctest"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/stretchr/testify/require"
	rpcstatus "google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

type delayedClientReceipt struct {
	shared.OperationExecution
	op            operations.Operation
	receipt       *anypb.Any
	confirmations int
}

func (r *delayedClientReceipt) NewOperationExecution(string) shared.OperationExecution {
	return r
}

func (r *delayedClientReceipt) ClaimForExecution(_ context.Context, id string) (bool, error) {
	return id == r.op.ID, nil
}

func (*delayedClientReceipt) RenewExecution(context.Context) (bool, error) {
	return false, nil
}

func (r *delayedClientReceipt) ConfirmResult(ctx context.Context, meta, receipt *anypb.Any) error {
	r.confirmations++
	if err := ctx.Err(); err != nil {
		return err
	}
	if !proto.Equal(r.op.Metadata, meta) || !proto.Equal(r.receipt, receipt) {
		return iamerr.ErrUnavailable
	}
	return nil
}

func (*delayedClientReceipt) MarkError(ctx context.Context, _ string, _ *rpcstatus.Status) error {
	return ctx.Err()
}

type delayedClientCommit struct {
	clientRepo
	execution  *delayedClientReceipt
	committed  bool
	commitErr  error
	afterDelay func()
}

func (r *delayedClientCommit) CommitClientOperation(ctx context.Context, _ operations.Operation, apply func(ClientMutations) (*anypb.Any, error)) error {
	reply, err := apply(nil)
	if err != nil {
		return err
	}
	if r.committed {
		r.execution.receipt = reply
	}
	<-ctx.Done()
	r.afterDelay()
	return r.commitErr
}

func TestCommitClientKeepsConfirmedResultAfterHeartbeatStops(t *testing.T) {
	for _, tc := range []struct {
		name          string
		committed     bool
		commitErr     error
		cancelRequest bool
		wantReply     bool
		confirmations int
	}{
		{name: "acknowledged", committed: true, wantReply: true},
		{name: "confirmed after lost reply", committed: true, commitErr: iamerr.ErrUnavailable, wantReply: true, confirmations: 1},
		{name: "unconfirmed", commitErr: iamerr.ErrUnavailable, confirmations: 1},
		{name: "request canceled", committed: true, cancelRequest: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				meta, err := anypb.New(wrapperspb.String("admission"))
				require.NoError(t, err)
				stored, err := anypb.New(wrapperspb.String("committed receipt"))
				require.NoError(t, err)
				shown, err := anypb.New(wrapperspb.String("direct response"))
				require.NoError(t, err)
				op := operations.Operation{ID: "client-operation", Metadata: meta}
				execution := &delayedClientReceipt{op: op}
				parent, cancel := context.WithCancel(t.Context())
				defer cancel()
				current, stop, err := shared.StartOperation(parent, execution, op.ID)
				require.NoError(t, err)
				defer stop()

				repo := &delayedClientCommit{
					execution: execution, committed: tc.committed, commitErr: tc.commitErr,
					afterDelay: func() {
						require.NoError(t, parent.Err())
						if tc.cancelRequest {
							cancel()
						}
					},
				}
				effects := 0
				out, err := commitClient(current, repo, execution, &op, func(ClientMutations) (domain.InteractiveClient, error) {
					effects++
					return domain.InteractiveClient{}, nil
				}, func(domain.InteractiveClient) (*anypb.Any, *anypb.Any, error) {
					return stored, shown, nil
				})

				require.Equal(t, 1, effects)
				require.Equal(t, tc.confirmations, execution.confirmations)
				if !tc.wantReply {
					require.Equal(t, codes.Unavailable, status.Code(err))
					require.Nil(t, out)
					return
				}
				require.NoError(t, err)
				require.True(t, out.GetDone())
				require.Equal(t, op.ID, out.GetId())
				require.True(t, proto.Equal(shown, out.GetResponse()))
			})
		})
	}
}
