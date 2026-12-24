// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/operations"
	saapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/service_account"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestOperationTarget_PublicServiceAccountStateCommitClock(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: PostgreSQL")
	}
	for _, source := range []string{"method", "factor", "live"} {
		t.Run(source, func(t *testing.T) {
			testSAStateCommitClock(t, source)
		})
	}
}

func testSAStateCommitClock(t *testing.T, source string) {
	t.Helper()
	w := prepareSAStateFixtureWithCarrier(t, false, false, false, "")
	ctx := w.r.ctx
	logins := twoOperationLogins(t, w.r.admin)
	scene := logins.first.ctx
	scene.UserID = w.actor
	lmTOTP(t, pg.NewLoginMethodRepo(w.r.admin), domain.UserID(w.actor), "synthetic-state-clock", domain.LoginMethodStateActive)
	login := membershipTOTPLogin(t, w.r, logins, scene, w.sa.AccountID, "sac1", 0x4b21, 6*time.Minute, true)
	var deadline time.Time
	switch source {
	case "method":
		require.NoError(t, w.r.admin.QueryRow(ctx, `UPDATE ONLY kaname.access_bindings
 SET expires_at=clock_timestamp()+interval '18 seconds' WHERE id=$1 RETURNING expires_at`, w.binding).Scan(&deadline))
	case "factor":
		require.NoError(t, w.r.admin.QueryRow(ctx, `UPDATE ONLY kaname.human_sessions
 SET second_factor_verified_at=clock_timestamp()-interval '282 seconds'
 WHERE id=$1 RETURNING second_factor_verified_at+interval '300 seconds'`, login.ctx.SessionID).Scan(&deadline))
	}
	w.activate(t)
	trace := &fullDeleteCommitClockTrace{arrived: make(chan fullDeleteCommitClockWitness, 1), release: make(chan struct{}), result: make(chan error, 1)}
	release := sync.OnceFunc(func() { close(trace.release) })
	defer release()
	cfg := w.r.runtime.Config()
	cfg.MaxConns = 1
	cfg.ConnConfig.Tracer = trace
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	storage := pg.New(pool, nil)
	contract, err := pg.NewFullWriterContract(ctx, storage, w.r.bundle)
	require.NoError(t, err)
	full, err := storage.WithFullWriterContract(contract)
	require.NoError(t, err)
	factory, err := pg.NewServiceAccountStateWriters(ctx, full, w.r.bundle)
	require.NoError(t, err)
	repo, err := pg.NewOperationRepo(w.r.runtime, shared.NewTerminalRefusalRepo(operations.NewRepo(w.r.runtime, "kaname")))
	require.NoError(t, err)
	require.NoError(t, repo.RequireOperationAccountGate(ctx))
	caller := contract.Context(logins.presented(t, login))
	before := saStateSnapshot(t, w)
	disable := saapp.NewDisableServiceAccountUseCase(full, repo).WithServiceAccountStateWriter(factory)
	h := saapp.NewHandler(nil, nil, nil, nil, nil, disable, nil)
	pending, err := h.Disable(caller, &iamv1.DisableServiceAccountRequest{ServiceAccountId: string(w.sa.ID)})
	require.NoError(t, err)
	select {
	case event := <-trace.arrived:
		require.Equal(t, pending.GetId(), event.operation)
	case <-time.After(14 * time.Second):
		t.Fatal("state writer did not reach COMMIT")
	}
	persisted, err := repo.Get(ctx, pending.GetId())
	require.NoError(t, err)
	require.False(t, persisted.Done)
	require.Equal(t, before, saStateSnapshot(t, w))
	if source != "live" {
		var serverAt time.Time
		require.NoError(t, w.r.admin.QueryRow(ctx, "SELECT clock_timestamp()").Scan(&serverAt))
		require.True(t, serverAt.Before(deadline))
		waitCtx, cancel := context.WithTimeout(ctx, 21*time.Second)
		_, err = w.r.admin.Exec(waitCtx, `SELECT pg_sleep(greatest(0,
 extract(epoch FROM ($1::timestamptz+interval '1 millisecond'-clock_timestamp())))::double precision)`, deadline)
		cancel()
		require.NoError(t, err)
	}
	release()
	var commitErr error
	select {
	case commitErr = <-trace.result:
	case <-time.After(10 * time.Second):
		t.Fatal("missing COMMIT result")
	}
	done := awaitDelegatedOperation(t, ctx, repo, pending.GetId())
	var stamped bool
	require.NoError(t, w.r.admin.QueryRow(ctx, `SELECT sa_window IS NOT NULL
 FROM ONLY kaname.operation_admissions WHERE operation_id=$1`, pending.GetId()).Scan(&stamped))
	if source == "live" {
		require.NoError(t, commitErr)
		require.True(t, stamped)
		requirePublicSAStateResult(t, w, done, false)
		require.Equal(t, 1, countPublicSAStateAudits(t, w, "iam.service_account.disabled"))
		return
	}
	var db *pgconn.PgError
	require.ErrorAs(t, commitErr, &db)
	require.Equal(t, "40001", db.Code)
	require.Equal(t, "operation_sa_window", db.ConstraintName)
	require.False(t, stamped)
	require.NotNil(t, done.Error)
	require.Equal(t, codes.PermissionDenied, status.FromProto(done.Error).Code())
	require.Nil(t, done.Response)
	require.Equal(t, before, saStateSnapshot(t, w), "state, cutoff, audit and queues must roll back together")
}
