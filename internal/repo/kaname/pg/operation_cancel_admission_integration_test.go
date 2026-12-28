// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/grpcsrv"
	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/moduleidentity"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type operationCancelWaitContext struct {
	context.Context
	waiting   chan struct{}
	entered   sync.Once
	checkouts atomic.Int32
}

func (c *operationCancelWaitContext) Done() <-chan struct{} {
	// Writers.Acquire evaluates Done after registering the keyed waiter.
	c.entered.Do(func() { close(c.waiting) })
	return c.Context.Done()
}

type operationCancelCheckoutTracer struct{}

func (operationCancelCheckoutTracer) TraceQueryStart(ctx context.Context, _ *pgx.Conn, _ pgx.TraceQueryStartData) context.Context {
	return ctx
}

func (operationCancelCheckoutTracer) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {
}

func (operationCancelCheckoutTracer) TraceAcquireStart(ctx context.Context, _ *pgxpool.Pool, _ pgxpool.TraceAcquireStartData) context.Context {
	if wait, ok := ctx.(*operationCancelWaitContext); ok {
		wait.checkouts.Add(1)
	}
	return ctx
}

func (operationCancelCheckoutTracer) TraceAcquireEnd(context.Context, *pgxpool.Pool, pgxpool.TraceAcquireEndData) {
}

func TestOperationCancelOwnedWaitsBeforeCheckout(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: PostgreSQL")
	}
	r := writerProtocolRig(t)
	setOperationRecoveryGate(t, r.ctx, r.admin, false)
	logins := twoOperationLogins(t, r.admin)
	author := logins.presented(t, logins.first)
	deadline, ok := r.ctx.Deadline()
	require.True(t, ok)
	author, stopAuthor := context.WithDeadline(author, deadline)
	defer stopAuthor()
	owner := operations.OwnerFromPrincipal(operations.PrincipalFromContext(author))

	cfg := r.runtime.Config()
	cfg.MaxConns, cfg.MinConns, cfg.MinIdleConns = 2, 0, 0
	cfg.ConnConfig.Tracer = operationCancelCheckoutTracer{}
	pool, err := pgxpool.NewWithConfig(r.ctx, cfg)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	repo := operationRecoveryRepo(t, pool)
	firstPort, ok := operations.AsOwned(repo.PublicReads())
	require.True(t, ok)
	secondPort, ok := operations.AsOwned(repo.PublicResultReads(nil))
	require.True(t, ok)
	copiedRepo := repo.WithRevocationAuthority(moduleidentity.Roster{}, grpcsrv.TrustDomain{})
	copyPort, ok := operations.AsOwned(copiedRepo.PublicReads())
	require.True(t, ok)

	admit := func(project, name string) string {
		t.Helper()
		_, err := r.admin.Exec(r.ctx, `INSERT INTO kaname.projects (id,account_id,name) VALUES ($1,$2,$3)`, project, string(logins.a), name)
		require.NoError(t, err)
		op := operationFor(t, author, &iamv1.UpdateProjectMetadata{ProjectId: project, AccountId: string(logins.a)})
		require.NoError(t, repo.Create(author, op))
		return op.ID
	}
	contended := admit("prj00000000000000019", "cancel-admission-contended")
	independent := admit("prj00000000000000020", "cancel-admission-independent")
	blocker, err := r.admin.Begin(r.ctx)
	require.NoError(t, err)
	defer func() { _ = blocker.Rollback(context.WithoutCancel(r.ctx)) }()
	blockerPID := backendPID(t, r.ctx, blocker)
	var held string
	require.NoError(t, blocker.QueryRow(r.ctx, `SELECT id FROM ONLY kaname.operations WHERE id=$1 FOR UPDATE`, contended).Scan(&held))
	require.Equal(t, contended, held)
	first := asyncOperationExecution(func() (*operations.Operation, error) {
		return firstPort.CancelOwned(author, contended, owner)
	})
	firstPID := awaitBlockedBy(t, r.ctx, r.admin, blockerPID, "first owner cancellation")
	require.EqualValues(t, 1, pool.Stat().AcquiredConns())

	startWaiter := func(port operations.OwnedOperationRepo) (*operationCancelWaitContext, context.CancelFunc, <-chan operationExecutionOutcome[*operations.Operation]) {
		t.Helper()
		ctx, cancel := context.WithCancel(author)
		t.Cleanup(cancel)
		waiter := &operationCancelWaitContext{Context: ctx, waiting: make(chan struct{})}
		reply := asyncOperationExecution(func() (*operations.Operation, error) {
			return port.CancelOwned(waiter, contended, owner)
		})
		select {
		case <-waiter.waiting:
		case <-r.ctx.Done():
			t.Fatal("same-ID cancellation did not reach admission")
		}
		require.Zero(t, waiter.checkouts.Load())
		return waiter, cancel, reply
	}
	canceled, stopWaiting, canceledReply := startWaiter(secondPort)
	survivor, _, survivorReply := startWaiter(copyPort)
	require.EqualValues(t, 1, pool.Stat().AcquiredConns())

	requireCanceled := func(id string, op *operations.Operation, err error) {
		t.Helper()
		require.NoError(t, err)
		require.NotNil(t, op)
		require.Equal(t, id, op.ID)
		require.True(t, op.Done)
		require.EqualValues(t, codes.Canceled, op.Error.GetCode())
	}
	budget, stopBudget := context.WithTimeout(author, 5*time.Second)
	defer stopBudget()
	op, err := firstPort.CancelOwned(budget, independent, owner)
	requireCanceled(independent, op, err)
	require.True(t, stillBlockedBy(t, r.ctx, r.admin, firstPID, blockerPID))
	stopWaiting()
	settle, stopSettle := context.WithTimeout(r.ctx, 5*time.Second)
	defer stopSettle()
	stopped := awaitOperationExecution(t, settle, canceledReply)
	require.Equal(t, codes.Unavailable, status.Code(stopped.err))
	require.Nil(t, stopped.value)
	require.Zero(t, canceled.checkouts.Load())
	require.Zero(t, survivor.checkouts.Load())
	require.EqualValues(t, 1, pool.Stat().AcquiredConns())
	require.True(t, stillBlockedBy(t, r.ctx, r.admin, firstPID, blockerPID))

	require.NoError(t, blocker.Rollback(r.ctx))
	finished := awaitOperationExecution(t, r.ctx, first)
	requireCanceled(contended, finished.value, finished.err)
	retried := awaitOperationExecution(t, r.ctx, survivorReply)
	requireCanceled(contended, retried.value, retried.err)
	require.Positive(t, survivor.checkouts.Load())
	require.Zero(t, pool.Stat().AcquiredConns())
	for _, id := range []string{contended, independent} {
		var canceled bool
		require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT done AND error_code=1 AND execution_effect IS NULL
			FROM ONLY kaname.operations WHERE id=$1`, id).Scan(&canceled))
		require.True(t, canceled)
	}
}
