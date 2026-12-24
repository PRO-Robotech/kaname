// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"strings"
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
)

func TestOperationTarget_PublicServiceAccountRestoreCommitClock(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: PostgreSQL")
	}
	for _, source := range []string{"grant", "apply"} {
		t.Run(source, func(t *testing.T) {
			testSAStateRestoreCommitClock(t, source)
		})
	}
}

func testSAStateRestoreCommitClock(t *testing.T, source string) {
	t.Helper()
	var w saStateWorld
	var applyBinding domain.AccessBindingID
	if source == "grant" {
		// The target's unbounded role remains dormant while the SA is disabled.
		// The issuer has a separate, unbounded ServiceAccount.Update binding.
		w = prepareSAStateFixtureWithCarrier(t, false, false, true, domain.SubjectTypeServiceAccount)
		w.actor = w.clusterAdmin
	} else {
		// The matching Apply definition is separate from the issuer's unbounded
		// Update and cluster Grant. The SA already holds the same definition.
		w, applyBinding, _ = seedServiceAccountHeldApply(t)
	}
	ctx := w.r.ctx
	logins := twoOperationLogins(t, w.r.admin)
	scene := logins.first.ctx
	scene.UserID = w.actor
	lmTOTP(t, pg.NewLoginMethodRepo(w.r.admin), domain.UserID(w.actor), "synthetic-sa-restore-clock", domain.LoginMethodStateActive)
	login := membershipTOTPLogin(t, w.r, logins, scene, w.sa.AccountID, "sarc1", 0x4b31, time.Minute, true)
	caller := logins.presented(t, login)

	var deadline time.Time
	if source == "grant" {
		require.NoError(t, w.r.admin.QueryRow(ctx, `UPDATE ONLY kaname.cluster_admin_grants
			SET granted_until=clock_timestamp()+interval '20 seconds'
			WHERE cluster_id=$1 AND subject_type='user' AND subject_id=$2 AND granted_until IS NULL
			RETURNING granted_until`, domain.ClusterSingletonID, w.actor).Scan(&deadline))
	} else {
		require.NoError(t, w.r.admin.QueryRow(ctx, `UPDATE ONLY kaname.access_bindings
			SET expires_at=clock_timestamp()+interval '20 seconds'
			WHERE id=$1 AND status='ACTIVE' AND revoked_at IS NULL AND expires_at IS NULL
			RETURNING expires_at`, applyBinding).Scan(&deadline))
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
	t.Cleanup(func() { closeOperationPoolAfterDrain(t, operations.Wait, pool.Close) })
	storage := pg.New(pool, nil)
	contract, err := pg.NewFullWriterContract(ctx, storage, w.r.bundle)
	require.NoError(t, err)
	full, err := storage.WithFullWriterContract(contract)
	require.NoError(t, err)
	factory, err := pg.NewServiceAccountStateWriters(ctx, full, w.r.bundle)
	require.NoError(t, err)
	ops, err := pg.NewOperationRepo(w.r.runtime, shared.NewTerminalRefusalRepo(operations.NewRepo(w.r.runtime, "kaname")))
	require.NoError(t, err)
	require.NoError(t, ops.RequireOperationAccountGate(ctx))
	caller = contract.Context(caller)

	// Disable with the ordinary signed writer so the trace traps only Enable.
	disable := saapp.NewDisableServiceAccountUseCase(w.full, ops).WithServiceAccountStateWriter(w.factory)
	enable := saapp.NewEnableServiceAccountUseCase(full, ops).WithServiceAccountStateWriter(factory)
	h := saapp.NewHandler(nil, nil, nil, nil, nil, disable, enable)
	disableRequest := &iamv1.DisableServiceAccountRequest{ServiceAccountId: string(w.sa.ID)}
	initial, err := h.Disable(caller, disableRequest)
	require.NoError(t, err)
	requirePublicSAStateResult(t, w, awaitOperation(t, ctx, ops, initial.GetId()), false)
	before := saWholeSnapshot(t, w)

	pending, err := h.Enable(caller, &iamv1.EnableServiceAccountRequest{ServiceAccountId: string(w.sa.ID)})
	require.NoError(t, err)
	select {
	case event := <-trace.arrived:
		require.Equal(t, pending.GetId(), event.operation)
	case <-time.After(15 * time.Second):
		got, err := ops.Get(ctx, pending.GetId())
		require.NoError(t, err)
		t.Fatalf("Enable did not reach COMMIT, operation = %v", got)
	}
	stored, err := ops.Get(ctx, pending.GetId())
	require.NoError(t, err)
	require.NotNil(t, stored)
	require.False(t, stored.Done)
	require.Nil(t, stored.Response)
	require.Equal(t, before, saWholeSnapshot(t, w))

	var now time.Time
	require.NoError(t, w.r.admin.QueryRow(ctx, "SELECT clock_timestamp()").Scan(&now))
	require.True(t, now.Before(deadline), "restoration authority must still be live when COMMIT is reached")
	wait, cancel := context.WithTimeout(ctx, 22*time.Second)
	_, err = w.r.admin.Exec(wait, `SELECT pg_sleep(greatest(0,
		extract(epoch FROM ($1::timestamptz+interval '1 millisecond'-clock_timestamp())))::double precision)`, deadline)
	cancel()
	require.NoError(t, err)
	require.NoError(t, w.r.admin.QueryRow(ctx, "SELECT clock_timestamp()").Scan(&now))
	require.False(t, now.Before(deadline), "the source must expire before PostgreSQL receives COMMIT")
	release()

	select {
	case commitErr := <-trace.result:
		var db *pgconn.PgError
		require.ErrorAs(t, commitErr, &db)
		require.Equal(t, "40001", db.Code)
		require.Equal(t, "operation_sa_window", db.ConstraintName)
	case <-time.After(10 * time.Second):
		t.Fatal("missing PostgreSQL COMMIT result")
	}
	done := awaitDelegatedOperation(t, ctx, ops, pending.GetId())
	require.EqualValues(t, codes.PermissionDenied, done.Error.GetCode(), "%v", done.Error)
	require.Contains(t, strings.ToLower(done.Error.GetMessage()), "grant")
	require.Nil(t, done.Response)
	var stamped bool
	require.NoError(t, w.r.admin.QueryRow(ctx, `SELECT sa_window IS NOT NULL
		FROM ONLY kaname.operation_admissions WHERE operation_id=$1`, pending.GetId()).Scan(&stamped))
	require.False(t, stamped)
	require.Equal(t, before, saWholeSnapshot(t, w), "denial preserves the SA, cutoff, audit, authority and outboxes")

	// The same caller can still change SA state without restoring any rights.
	control, err := h.Disable(caller, disableRequest)
	require.NoError(t, err)
	requirePublicSAStateResult(t, w, awaitOperation(t, ctx, ops, control.GetId()), false)
}
