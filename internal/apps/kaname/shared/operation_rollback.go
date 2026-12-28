// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package shared

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type operationCleanupFailure struct{ cause error }

func (e operationCleanupFailure) Error() string             { return UnavailableMessage }
func (e operationCleanupFailure) Unwrap() error             { return e.cause }
func (operationCleanupFailure) PreparedCleanupFailed() bool { return true }
func (operationCleanupFailure) GRPCStatus() *status.Status {
	return status.New(codes.Unavailable, UnavailableMessage)
}

// OperationCleanupFailed also recognizes the cleanup marker returned by
// prepared PostgreSQL writers. The original error can still match a retryable
// conflict and must only be used after checking this marker.
func OperationCleanupFailed(err error) bool {
	var failure interface{ PreparedCleanupFailed() bool }
	return errors.As(err, &failure) && failure.PreparedCleanupFailed()
}

// ObserveOperationCleanup preserves a prepared writer's cleanup outcome when
// a panic unwinds past the writer without returning its error to the worker.
func ObserveOperationCleanup(ctx context.Context, err error) {
	if OperationCleanupFailed(err) {
		markOperationCleanupFailed(ctx)
	}
}

// RollbackOperationAttempt gives cleanup its own bounded context. ErrTxClosed
// leaves the original transaction outcome intact, including an uncertain COMMIT.
func RollbackOperationAttempt(ctx context.Context, writer interface{ Rollback(context.Context) error }, cause error) error {
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	confirmed := false
	defer func() {
		// A panic can unwind past the transaction without returning its error
		// to the dispatcher. Retain the cleanup outcome on the current dispatch.
		if !confirmed {
			markOperationCleanupFailed(ctx)
		}
	}()
	if err := writer.Rollback(cleanup); err != nil && err != pgx.ErrTxClosed {
		return operationCleanupFailure{cause: errors.Join(cause, err)}
	}
	confirmed = true
	return cause
}
