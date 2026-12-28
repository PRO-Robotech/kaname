// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"io"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/stretchr/testify/require"
	rpcstatus "google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/types/known/anypb"
)

type preparedRollbackOperationRepo struct {
	operations.Repo
	failure *rpcstatus.Status
}

func (r *preparedRollbackOperationRepo) MarkError(_ context.Context, _ string, failure *rpcstatus.Status) error {
	r.failure = failure
	return nil
}

func TestPreparedOperationPanicRespectsRollbackConfirmation(t *testing.T) {
	for _, mode := range []string{"confirmed-rollback", "lost-rollback-reply"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			repo := &preparedRollbackOperationRepo{}
			opened, rollbacks := 0, 0
			shared.RunOperation(ctx, repo, "prepared-panic-rollback", func(worker context.Context) (*anypb.Any, error) {
				return nil, executePreparedAttempts(worker, func(context.Context) (*preparedControlTx, error) {
					opened++
					return &preparedControlTx{rollback: func(context.Context) error {
						rollbacks++
						if mode == "lost-rollback-reply" {
							return io.ErrUnexpectedEOF
						}
						return nil
					}}, nil
				}, func(context.Context, *preparedControlTx) error {
					panic("fixture prepared transaction body")
				})
			})
			require.NoError(t, operations.Wait(ctx))
			require.Equal(t, 1, opened)
			require.Equal(t, 1, rollbacks)
			if mode == "lost-rollback-reply" {
				require.Nil(t, repo.failure)
			} else {
				require.NotNil(t, repo.failure)
				require.EqualValues(t, codes.Internal, repo.failure.Code)
			}
		})
	}
}
