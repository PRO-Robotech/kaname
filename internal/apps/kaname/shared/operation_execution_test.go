// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package shared

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

type receiptConfirmation struct {
	OperationExecution
	read func(context.Context, *anypb.Any, *anypb.Any) error
}

func (*receiptConfirmation) RenewExecution(context.Context) (bool, error) {
	return false, nil
}

func (r *receiptConfirmation) ConfirmResult(ctx context.Context, meta, reply *anypb.Any) error {
	return r.read(ctx, meta, reply)
}

type executionHeartbeat struct {
	OperationExecution
	check func(context.Context) (bool, error)
}

func (e *executionHeartbeat) HeartbeatExecution(ctx context.Context) (bool, error) {
	return e.check(ctx)
}

func TestAtomicCompletionKeepsExecutionHeartbeat(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		calls := 0
		execution := &executionHeartbeat{check: func(ctx context.Context) (bool, error) {
			calls++
			if calls == 1 {
				// The backend has observed a seal and owns the bounded
				// retry. This may outlast an ordinary renewal call.
				time.Sleep(4 * time.Second)
				return ctx.Err() == nil, ctx.Err()
			}
			return false, nil
		}}
		current, stop := keepOperationAlive(t.Context(), &atomicCompletion{OperationExecution: execution})
		defer stop()
		time.Sleep(14 * time.Second)
		synctest.Wait()
		require.Equal(t, 1, calls)
		require.NoError(t, current.Err())
		time.Sleep(10 * time.Second)
		synctest.Wait()
		require.Equal(t, 2, calls)
		require.ErrorIs(t, current.Err(), context.Canceled)
	})
}

func TestConfirmOperationResultSurvivesLateHeartbeat(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		meta, err := anypb.New(wrapperspb.String("admission"))
		require.NoError(t, err)
		reply, err := anypb.New(wrapperspb.String("committed result"))
		require.NoError(t, err)
		unconfirmed := errors.New("receipt does not match")
		execution := &receiptConfirmation{read: func(ctx context.Context, m, r *anypb.Any) error {
			if !proto.Equal(meta, m) || !proto.Equal(reply, r) {
				return unconfirmed
			}
			_, canWrite := OperationExecutionFromContext(ctx)
			require.False(t, canWrite)
			time.Sleep(2 * time.Second)
			return ctx.Err()
		}}
		current, stop := keepOperationAlive(t.Context(), execution)
		defer stop()

		// The simulated primary has committed. Renewal will decline on the
		// ten-second tick while the bound read is in flight.
		time.Sleep(9 * time.Second)
		require.NoError(t, current.Err())
		require.NoError(t, ConfirmOperationResult(current, meta, reply))
		require.ErrorIs(t, current.Err(), context.Canceled)
		require.NoError(t, OperationRequestErr(current))
		require.ErrorIs(t, ConfirmOperationResult(current, meta, meta), unconfirmed)
	})
}

func TestConfirmOperationResultFollowsRequestCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		started := make(chan struct{})
		execution := &receiptConfirmation{read: func(ctx context.Context, _, _ *anypb.Any) error {
			close(started)
			<-ctx.Done()
			return nil
		}}
		parent, cancel := context.WithCancel(t.Context())
		defer cancel()
		current, stop := keepOperationAlive(parent, execution)
		defer stop()
		reply := &anypb.Any{TypeUrl: "test/receipt"}

		// Some callers detach from local cancellation before settling COMMIT.
		// That wrapper must not detach the authoritative read from the RPC.
		check := context.WithoutCancel(current)
		result := make(chan error, 1)
		go func() { result <- ConfirmOperationResult(check, nil, reply) }()
		<-started
		cancel()
		require.ErrorIs(t, <-result, context.Canceled)
		require.ErrorIs(t, OperationRequestErr(check), context.Canceled)
		require.ErrorIs(t, ConfirmOperationResult(check, nil, reply), context.Canceled)
	})
}

func TestConfirmOperationResultPreservesDeadlines(t *testing.T) {
	for _, tc := range []struct {
		name     string
		request  time.Duration
		read     time.Duration
		expected time.Duration
	}{
		{name: "fixed budget", request: time.Minute, read: time.Minute, expected: 3 * time.Second},
		{name: "request deadline", request: time.Second, read: time.Minute, expected: time.Second},
		{name: "caller deadline", request: time.Minute, read: time.Second, expected: time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				execution := &receiptConfirmation{read: func(ctx context.Context, _, _ *anypb.Any) error {
					<-ctx.Done()
					return ctx.Err()
				}}
				parent, cancel := context.WithTimeout(t.Context(), tc.request)
				defer cancel()
				current, stop := keepOperationAlive(parent, execution)
				defer stop()
				check, release := context.WithTimeout(context.WithoutCancel(current), tc.read)
				defer release()
				reply := &anypb.Any{TypeUrl: "test/receipt"}
				started := time.Now()
				require.ErrorIs(t, ConfirmOperationResult(check, nil, reply), context.DeadlineExceeded)
				require.Equal(t, tc.expected, time.Since(started))
			})
		})
	}
}
