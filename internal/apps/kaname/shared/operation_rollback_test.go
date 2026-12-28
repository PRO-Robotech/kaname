// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package shared

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/operations"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
	rpcstatus "google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/anypb"
)

type operationRollbackFunc func(context.Context) error

func (f operationRollbackFunc) Rollback(ctx context.Context) error { return f(ctx) }

func TestOperationRollbackConfirmationAndDeadline(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	cause := iamerr.ErrAborted
	lost := errors.New("fixture lost the ROLLBACK reply")
	for _, tc := range []struct {
		name string
		err  error
	}{
		{"confirmed", nil},
		{"already-closed", pgx.ErrTxClosed},
		{"unconfirmed", lost},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := RollbackOperationAttempt(ctx, operationRollbackFunc(func(cleanup context.Context) error {
				require.NoError(t, cleanup.Err())
				deadline, ok := cleanup.Deadline()
				require.True(t, ok)
				require.Positive(t, time.Until(deadline))
				require.LessOrEqual(t, time.Until(deadline), 5*time.Second)
				return tc.err
			}), cause)
			if tc.err != lost {
				require.Same(t, cause, err)
				require.False(t, OperationCleanupFailed(err))
				return
			}
			require.ErrorIs(t, err, cause)
			require.ErrorIs(t, err, lost)
			mapped := MapRepoErrAt(ctx, err)
			require.True(t, OperationCleanupFailed(mapped))
			require.NotErrorIs(t, mapped, cause)
			require.Equal(t, codes.Unavailable, status.Code(mapped))
			require.Equal(t, UnavailableMessage, status.Convert(mapped).Message())
		})
	}
}

type rollbackTerminalTestRepo struct {
	operations.Repo
	claimed int
	marked  *rpcstatus.Status
}

func (r *rollbackTerminalTestRepo) ClaimForExecution(context.Context, string) (bool, error) {
	r.claimed++
	return true, nil
}

func (r *rollbackTerminalTestRepo) MarkError(_ context.Context, _ string, st *rpcstatus.Status) error {
	r.marked = st
	return nil
}

func TestOperationRollbackGuardPreservesConfirmedTerminal(t *testing.T) {
	for _, lost := range []bool{false, true} {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		repo := &rollbackTerminalTestRepo{}
		RunOperation(ctx, repo, "rollback-terminal-control", func(worker context.Context) (*anypb.Any, error) {
			err := RollbackOperationAttempt(worker, operationRollbackFunc(func(context.Context) error {
				if lost {
					return errors.New("fixture lost the ROLLBACK reply")
				}
				return nil
			}), iamerr.ErrAborted)
			return nil, MapRepoErr(err)
		})
		require.NoError(t, operations.Wait(ctx))
		require.Equal(t, 1, repo.claimed)
		if lost {
			require.Nil(t, repo.marked)
		} else {
			require.EqualValues(t, codes.Aborted, repo.marked.GetCode())
		}
	}
}

type operationWriteTestTransaction struct {
	kaname.Writer
	commitErr, rollbackErr error
	rollbackContext        context.Context
	commits, rollbacks     int
}

func (w *operationWriteTestTransaction) Commit(context.Context) error {
	w.commits++
	return w.commitErr
}

func (w *operationWriteTestTransaction) Rollback(ctx context.Context) error {
	w.rollbacks++
	w.rollbackContext = ctx
	return w.rollbackErr
}

type operationWriteTestRepository struct {
	kaname.Repository
	writer kaname.Writer
}

func (r operationWriteTestRepository) Writer(context.Context) (kaname.Writer, error) {
	return r.writer, nil
}

func TestOperationWriteTxPreservesRollbackAcrossPanicAndCommit(t *testing.T) {
	replyLost := errors.New("fixture lost the ROLLBACK reply")
	commitLost := status.Error(codes.Unavailable, "fixture lost the COMMIT reply")
	for _, tc := range []struct {
		name                 string
		abort, panic, direct bool
		commit, rollback     error
		wantCode             codes.Code
	}{
		{name: "confirmed-body-failure", abort: true, wantCode: codes.Aborted},
		{name: "body-failure-lost-rollback", abort: true, rollback: replyLost},
		{name: "outside-operation", abort: true, direct: true, rollback: replyLost, wantCode: codes.Aborted},
		{name: "panic-confirmed-rollback", panic: true, wantCode: codes.Internal},
		{name: "panic-lost-rollback", panic: true, rollback: replyLost},
		{name: "confirmed-commit-rollback", commit: pgx.ErrTxCommitRollback, rollback: pgx.ErrTxClosed, wantCode: codes.Internal},
		{name: "commit-result-to-terminal-check", commit: commitLost, rollback: pgx.ErrTxClosed, wantCode: codes.Unavailable},
		{name: "commit-and-rollback-unconfirmed", commit: commitLost, rollback: replyLost},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			ops := &rollbackTerminalTestRepo{}
			writer := &operationWriteTestTransaction{commitErr: tc.commit, rollbackErr: tc.rollback}
			repo := operationWriteTestRepository{writer: writer}
			var original context.Context
			calls := 0
			RunOperation(ctx, ops, "rollback-tx-boundaries", func(worker context.Context) (*anypb.Any, error) {
				original = worker
				action := func(context.Context, kaname.Writer) error {
					calls++
					if tc.panic {
						panic("fixture writer body")
					}
					if tc.abort {
						return iamerr.ErrAborted
					}
					return nil
				}
				if tc.direct {
					return nil, DoWithWriteTxVoid(worker, repo, action)
				}
				return nil, DoWithOperationTxVoid(worker, repo, action)
			})
			require.NoError(t, operations.Wait(ctx))
			require.Equal(t, 1, calls)
			require.Equal(t, 1, writer.rollbacks)
			if tc.direct {
				require.Equal(t, original, writer.rollbackContext)
			} else {
				deadline, ok := writer.rollbackContext.Deadline()
				require.True(t, ok)
				require.LessOrEqual(t, time.Until(deadline), 5*time.Second)
			}
			if tc.commit == nil {
				require.Zero(t, writer.commits)
			} else {
				require.Equal(t, 1, writer.commits)
			}
			if tc.wantCode == codes.OK {
				require.Nil(t, ops.marked)
				return
			}
			require.NotNil(t, ops.marked)
			require.EqualValues(t, tc.wantCode, ops.marked.Code)
			if tc.commit == commitLost {
				require.Equal(t, status.Convert(commitLost).Message(), ops.marked.Message)
			}
		})
	}
}
