// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"io/fs"
	"log/slog"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/corelib/pgtest"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/operationresolver"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5"
	"github.com/pressly/goose/v3"
	"github.com/stretchr/testify/require"
	rpcstatus "google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/grpc/codes"
)

func operationLegacyTerminalUpgrade(t *testing.T, stage migrationStage, previous int64) (protocolRig, *goose.Provider) {
	t.Helper()
	ctx, stop := context.WithTimeout(t.Context(), 2*time.Minute)
	t.Cleanup(stop)
	control, err := pgx.Connect(ctx, pgtest.NewEmptyDB(t))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, control.Close(context.Background())) })
	var version int
	require.NoError(t, control.QueryRow(ctx, `SELECT current_setting('server_version_num')::int`).Scan(&version))
	require.Equal(t, 16, version/10000)
	owner := activeActiveUpgradeCreateLogin(t, ctx, control, "legacy_terminal_owner")
	runtime := activeActiveUpgradeCreateLogin(t, ctx, control, "legacy_terminal_app")
	r, migrations := activeActiveUpgradeDatabase(t, ctx, control, owner, runtime, stage)
	_, err = migrations.UpTo(ctx, previous)
	require.NoError(t, err)
	_, err = r.admin.Exec(ctx, `SELECT kaname.authority_protocol_grant_runtime($1::regrole)`, r.role)
	require.NoError(t, err)
	return r, migrations
}

func legacyTerminalBlockAdmission(t *testing.T, r protocolRig, repo operations.Repo, actor, account, user string) operations.Operation {
	t.Helper()
	op, err := operations.New(domain.PrefixOperationIAM, "Interrupted block request",
		&iamv1.BlockUserMetadata{UserId: user, AccountId: account})
	require.NoError(t, err)
	op.Principal = operations.Principal{Type: "user", ID: actor}
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT date_trunc('microseconds',clock_timestamp())-interval '1 hour'`).Scan(&op.CreatedAt))
	op.ModifiedAt = op.CreatedAt
	require.NoError(t, repo.Create(r.ctx, op))
	return op
}

func TestOperationLegacyTerminalTransition(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: PostgreSQL 16")
	}
	stage, previous := historicalMigrationStage(t, "_operation_execution.sql")
	require.EqualValues(t, 20261228044323, previous)
	require.EqualValues(t, 20261228044326, stage.version)
	r, migrations := operationLegacyTerminalUpgrade(t, stage, previous)
	ctx := r.ctx
	actor, account := kac127SeedUserAndAccount(t, ctx, r.admin, "l06term")
	user := seedMemberUser(t, ctx, r.admin, account, "l06term")
	log := slog.New(slog.DiscardHandler)
	resolve := operationresolver.New(r.repo, nil, nil, operationresolver.WithLogger(log))
	reconcilerConfig := operations.ReconcilerConfig{Schema: "kaname", OrphanGrace: time.Minute, BatchSize: 1}
	readback := operations.NewRepo(r.admin, "kaname")

	legacy := openSecretSweepReplica(t, r.runtime.Config())
	legacyRepo := operations.NewRepo(legacy, "kaname")
	var pid int32
	require.NoError(t, legacy.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&pid))
	before := legacyTerminalBlockAdmission(t, r, legacyRepo, actor, account, user)
	handoff := legacyTerminalBlockAdmission(t, r, legacyRepo, actor, account, user)
	require.NoError(t, r.admin.QueryRow(ctx, `UPDATE ONLY kaname.operations SET modified_at=modified_at-interval '1 minute'
		WHERE id=$1 RETURNING modified_at`, before.ID).Scan(&before.ModifiedAt))
	sweep := operations.NewReconciler(legacy, resolve, reconcilerConfig, operations.WithReconcilerLogger(log))
	n, err := sweep.Sweep(ctx)
	require.NoError(t, err)
	require.Equal(t, 1, n)
	var falseSuccess iamv1.User
	legacyRecoverySuccess(t, ctx, readback, before, &falseSuccess)
	require.Equal(t, user, falseSuccess.Id)
	require.Equal(t, iamv1.User_ACTIVE, falseSuccess.InviteStatus, "the predecessor inferred success without a block")
	legacyRecoveryPending(t, ctx, readback, handoff)

	// Runtime default grants must not leak the new private function.
	runtimeName := pgx.Identifier{r.role}.Sanitize()
	_, err = r.admin.Exec(ctx, `ALTER DEFAULT PRIVILEGES IN SCHEMA kaname GRANT EXECUTE ON FUNCTIONS TO `+runtimeName+` WITH GRANT OPTION`)
	require.NoError(t, err)
	_, err = migrations.UpTo(ctx, stage.version)
	require.NoError(t, err)
	requireReviewPending(t, r, true)
	var currentPID int32
	require.NoError(t, legacy.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&currentPID))
	require.Equal(t, pid, currentPID, "the old writer's backend survives Up")

	n, err = sweep.Sweep(ctx)
	got, readErr := readback.Get(ctx, handoff.ID)
	require.NoError(t, readErr)
	require.False(t, got.Done, "the previous corelib committed an unsupported result for %d operations", n)
	require.ErrorIs(t, err, pgx.ErrTxCommitRollback, "the previous corelib UPDATE must abort its claim transaction")
	require.Zero(t, n)
	legacyRecoveryPending(t, ctx, readback, handoff)

	reconnected := openSecretSweepReplica(t, r.runtime.Config())
	require.NoError(t, reconnected.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&currentPID))
	require.NotEqual(t, pid, currentPID)
	n, err = operations.NewReconciler(reconnected, resolve, reconcilerConfig, operations.WithReconcilerLogger(log)).Sweep(ctx)
	require.ErrorIs(t, err, pgx.ErrTxCommitRollback, "reconnecting must not reopen terminal writes")
	require.Zero(t, n)
	legacyRecoveryPending(t, ctx, readback, handoff)

	reply := secretSweepMessage(t, &falseSuccess)
	failure := &rpcstatus.Status{Code: int32(codes.Internal), Message: "interrupted"}
	rejectTerminal := func() {
		t.Helper()
		bounded, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		err := legacyRepo.MarkDone(bounded, handoff.ID, reply)
		require.ErrorContains(t, bindingVerificationSQLState(t, err, "55000"), "operation terminal write is not active")
		err = legacyRepo.MarkError(bounded, handoff.ID, failure)
		require.ErrorContains(t, bindingVerificationSQLState(t, err, "55000"), "operation terminal write is not active")
		legacyRecoveryPending(t, ctx, readback, handoff)
	}
	rejectTerminal()

	// A signed command can run with current_user set to the schema owner.
	// The caller's unprivileged login must still be subject to the terminal guard.
	_, err = r.admin.Exec(ctx, `CREATE FUNCTION kaname.legacy_terminal_test_apply(p_id text) RETURNS void
		LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $test$
			UPDATE ONLY kaname.operations SET done=true WHERE id=p_id
		$test$;
		REVOKE ALL ON FUNCTION kaname.legacy_terminal_test_apply(text) FROM PUBLIC;
		GRANT EXECUTE ON FUNCTION kaname.legacy_terminal_test_apply(text) TO `+runtimeName)
	require.NoError(t, err)
	_, err = legacy.Exec(ctx, `SELECT kaname.legacy_terminal_test_apply($1)`, handoff.ID)
	require.ErrorContains(t, bindingVerificationSQLState(t, err, "55000"), "operation terminal write is not active")
	_, err = legacy.Exec(ctx, `SELECT kaname.guard_operation_terminal()`)
	bindingVerificationSQLState(t, err, "42501")
	legacyRecoveryPending(t, ctx, readback, handoff)

	// Read access and updates to an already-terminal response remain available.
	tag, err := legacy.Exec(ctx, `UPDATE ONLY kaname.operations SET response_data=response_data WHERE id=$1`, before.ID)
	require.NoError(t, err)
	require.EqualValues(t, 1, tag.RowsAffected())

	const activate = `UPDATE ONLY kaname.delivery_protocol
		SET response_review_pending=false, operation_attachment=repeat('a',64), operation_approved_epoch=operation_epoch
		WHERE singleton`
	activation := mustBeginTx(t, ctx, r.admin)
	tag, err = activation.Exec(ctx, activate)
	require.NoError(t, err)
	require.EqualValues(t, 1, tag.RowsAffected())
	rejectTerminal()
	require.NoError(t, activation.Commit(ctx))

	// The row can look active but have no authority on this restored primary.
	_, err = r.admin.Exec(ctx, `REFRESH MATERIALIZED VIEW kaname_reconcile.operation_execution_origin`)
	require.NoError(t, err)
	rejectTerminal()
	_, err = r.admin.Exec(ctx, `UPDATE ONLY kaname.delivery_protocol SET
		(operation_instance,operation_timeline)=(SELECT instance_id,primary_timeline FROM kaname.operation_execution_instance)
		WHERE singleton`)
	require.NoError(t, err)

	// A busy protocol row still shows its last active MVCC image to readers.
	// Terminal writes must arbitrate with the row lock.
	held := mustBeginTx(t, ctx, r.admin)
	var locked bool
	require.NoError(t, held.QueryRow(ctx, `SELECT singleton FROM ONLY kaname.delivery_protocol FOR UPDATE`).Scan(&locked))
	require.True(t, locked)
	rejectTerminal()
	require.NoError(t, held.Rollback(ctx))

	for _, statement := range []string{
		`LOCK TABLE ONLY kaname.delivery_protocol IN ACCESS EXCLUSIVE MODE`,
		`REFRESH MATERIALIZED VIEW kaname_reconcile.operation_execution_origin`,
	} {
		held = mustBeginTx(t, ctx, r.admin)
		_, err = held.Exec(ctx, statement)
		require.NoError(t, err)
		bounded, cancel := context.WithTimeout(ctx, 2*time.Second)
		err = legacyRepo.MarkDone(bounded, handoff.ID, reply)
		cancel()
		require.NotErrorIs(t, err, context.DeadlineExceeded, "terminal waited for %s", statement)
		bindingVerificationSQLState(t, err, "55P03")
		bounded, cancel = context.WithTimeout(ctx, 2*time.Second)
		_, err = legacy.Exec(bounded, operationExecutionInsert, "held-origin", false, []byte("waiting"))
		cancel()
		bindingVerificationSQLState(t, err, "55P03")
		require.NoError(t, held.Rollback(ctx))
		legacyRecoveryPending(t, ctx, readback, handoff)
	}

	for _, timeout := range []string{"0", "25ms", "1min"} {
		tx := mustBeginTx(t, ctx, legacy)
		var prior, after string
		require.NoError(t, tx.QueryRow(ctx, "SELECT set_config('lock_timeout',$1,true)", timeout).Scan(&prior))
		_, err = tx.Exec(ctx, operationExecutionInsert, "caller-timeout", false, []byte("prior"))
		require.NoError(t, err)
		require.NoError(t, tx.QueryRow(ctx, "SHOW lock_timeout").Scan(&after))
		require.Equal(t, prior, after)
		_, err = tx.Exec(ctx, "UPDATE ONLY kaname.operations SET done=true WHERE id='caller-timeout'")
		require.NoError(t, err)
		require.NoError(t, tx.QueryRow(ctx, "SHOW lock_timeout").Scan(&after))
		require.Equal(t, prior, after)
		require.NoError(t, tx.Rollback(ctx))
	}

	// Delivery can pause independently of an approved operation generation.
	// An independent FOR SHARE locker is compatible with a current terminal.
	_, err = r.admin.Exec(ctx, `UPDATE ONLY kaname.delivery_protocol SET leased=false,pending=true WHERE singleton`)
	require.NoError(t, err)
	held = mustBeginTx(t, ctx, r.admin)
	require.NoError(t, held.QueryRow(ctx, `SELECT singleton FROM ONLY kaname.delivery_protocol FOR SHARE`).Scan(&locked))
	current := legacyTerminalBlockAdmission(t, r, operations.NewRepo(r.runtime, "kaname"), actor, account, user)
	ops := operationRecoveryRepo(t, r.runtime)
	require.NoError(t, ops.Cancel(ctx, current.ID))
	require.NoError(t, held.Rollback(ctx))
	checkOperationRecoveryRow(t, ctx, r.admin, current.ID, true, "", codes.Canceled, "operation cancelled")

	// A seal closes terminal writes, including the schema-owner repair path.
	_, err = r.admin.Exec(ctx, `UPDATE ONLY kaname.delivery_protocol SET
		leased=false,pending=false,response_review_pending=true,operation_approved_epoch=NULL,operation_seal=gen_random_uuid()
		WHERE singleton`)
	require.NoError(t, err)
	rejectTerminal()
	err = readback.MarkError(ctx, handoff.ID, failure)
	require.ErrorContains(t, bindingVerificationSQLState(t, err, "55000"), "operation terminal write is not active")
	_, err = r.admin.Exec(ctx, `UPDATE ONLY kaname.delivery_protocol SET operation_seal=NULL WHERE singleton`)
	require.NoError(t, err)

	// The direct owner login can now settle a reviewed outcome. SET ROLE is
	// kept outside this exception, even when it selects the owner itself.
	held = mustBeginTx(t, ctx, r.admin)
	_, err = held.Exec(ctx, `SET LOCAL ROLE `+pgx.Identifier{r.admin.Config().ConnConfig.User}.Sanitize())
	require.NoError(t, err)
	_, err = held.Exec(ctx, `UPDATE ONLY kaname.operations SET done=true WHERE id=$1`, handoff.ID)
	require.ErrorContains(t, bindingVerificationSQLState(t, err, "55000"), "operation terminal write is not active")
	require.NoError(t, held.Rollback(ctx))
	require.NoError(t, readback.MarkError(ctx, handoff.ID, failure))
	settled, err := readback.Get(ctx, handoff.ID)
	require.NoError(t, err)
	require.True(t, settled.Done)
	require.Equal(t, failure.Code, settled.Error.Code)
	var userState string
	require.NoError(t, r.admin.QueryRow(ctx, `SELECT invite_status FROM ONLY kaname.users WHERE id=$1`, user).Scan(&userState))
	require.Equal(t, "ACTIVE", userState)
}

type operationTerminalMigrationBarrier struct {
	fs.FS
	files fstest.MapFS
}

func (b operationTerminalMigrationBarrier) Open(name string) (fs.File, error) {
	if _, ok := b.files[name]; ok {
		return b.files.Open(name)
	}
	return b.FS.Open(name)
}

func TestOperationLegacyTerminalDuringMigration(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: PostgreSQL 16")
	}
	stage, previous := historicalMigrationStage(t, "_operation_execution.sql")
	const name = "20261228044326_operation_execution.sql"
	body, err := fs.ReadFile(stage.source, name)
	require.NoError(t, err)
	beforeDown, down, found := strings.Cut(string(body), "-- +goose Down")
	require.True(t, found)
	stage.source = operationTerminalMigrationBarrier{FS: stage.source, files: fstest.MapFS{
		name: {Data: []byte(beforeDown + "SELECT pg_catalog.pg_advisory_xact_lock(1282,70000);\n-- +goose Down" + down)},
	}}

	r, migrations := operationLegacyTerminalUpgrade(t, stage, previous)
	ctx := r.ctx
	manifestBefore := operationExecutionManifest(t, r)
	actor, account := kac127SeedUserAndAccount(t, ctx, r.admin, "l06ddl")
	user := seedMemberUser(t, ctx, r.admin, account, "l06ddl")
	legacy := openSecretSweepReplica(t, r.runtime.Config())
	repo := operations.NewRepo(legacy, "kaname")
	readback := operations.NewRepo(r.admin, "kaname")
	first := legacyTerminalBlockAdmission(t, r, repo, actor, account, user)

	// The old library has already claimed the row when its resolver starts.
	// A refused Up leaves this run on the predecessor and its terminal is
	// part of the history that the subsequent migration must preserve.
	gotClaim := make(chan string, 1)
	resume := make(chan struct{})
	defer close(resume)
	log := slog.New(slog.DiscardHandler)
	resolver := legacyRecoveryResolverFunc(func(ctx context.Context, op operations.Operation) (operations.ResolverResult, error) {
		gotClaim <- op.ID
		select {
		case <-resume:
			return operationresolver.New(r.repo, nil, nil, operationresolver.WithLogger(log)).Resolve(ctx, op)
		case <-ctx.Done():
			return operations.ResolverResult{}, ctx.Err()
		}
	})
	reconciler := operations.NewReconciler(legacy, resolver,
		operations.ReconcilerConfig{Schema: "kaname", OrphanGrace: time.Minute, ResolveTimeout: 10 * time.Second, BatchSize: 1},
		operations.WithReconcilerLogger(log))
	swept := asyncOperationExecution(func() (int, error) { return reconciler.Sweep(ctx) })
	select {
	case id := <-gotClaim:
		require.Equal(t, first.ID, id)
	case <-ctx.Done():
		t.Fatal("the predecessor resolver did not reach its database claim")
	}

	bounded, cancel := context.WithTimeout(ctx, 2*time.Second)
	_, err = migrations.UpTo(bounded, stage.version)
	cancel()
	bindingVerificationSQLState(t, err, "55P03")
	version, err := migrations.GetDBVersion(ctx)
	require.NoError(t, err)
	require.Equal(t, previous, version)
	resume <- struct{}{}
	result := awaitOperationExecution(t, ctx, swept)
	require.NoError(t, result.err)
	require.Equal(t, 1, result.value)
	var stopped iamv1.User
	legacyRecoverySuccess(t, ctx, readback, first, &stopped)

	queued := legacyTerminalBlockAdmission(t, r, repo, actor, account, user)
	reply := secretSweepMessage(t, &stopped)
	barrier := mustBeginTx(t, ctx, r.admin)
	_, err = barrier.Exec(ctx, `SELECT pg_catalog.pg_advisory_xact_lock(1282,70000)`)
	require.NoError(t, err)
	up := asyncOperationExecution(func() ([]*goose.MigrationResult, error) { return migrations.UpTo(ctx, stage.version) })
	require.Eventually(t, func() bool {
		var waiting bool
		err := r.admin.QueryRow(ctx, `SELECT EXISTS (
			SELECT FROM pg_catalog.pg_locks WHERE locktype='advisory' AND classid=1282 AND objid=70000
			    AND objsubid=2 AND NOT granted AND database=(SELECT oid FROM pg_database WHERE datname=current_database()))`).Scan(&waiting)
		return err == nil && waiting
	}, 5*time.Second, 10*time.Millisecond, "Up must reach its barrier after installing the transactional DDL")

	var pid int32
	require.NoError(t, legacy.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&pid))
	terminal := asyncOperationExecution(func() (struct{}, error) { return struct{}{}, repo.MarkDone(ctx, queued.ID, reply) })
	require.Eventually(t, func() bool {
		var waiting bool
		err := r.admin.QueryRow(ctx, `SELECT cardinality(pg_catalog.pg_blocking_pids($1))>0`, pid).Scan(&waiting)
		return err == nil && waiting
	}, 5*time.Second, 10*time.Millisecond, "the old terminal UPDATE must wait behind the operations DDL")
	require.NoError(t, barrier.Commit(ctx))
	applied := awaitOperationExecution(t, ctx, up)
	require.NoError(t, applied.err)
	activeActiveUpgradeApplied(t, []int64{stage.version}, applied.value)
	denied := awaitOperationExecution(t, ctx, terminal)
	require.ErrorContains(t, bindingVerificationSQLState(t, denied.err, "55000"), "operation terminal write is not active")
	legacyRecoveryPending(t, ctx, readback, queued)
	legacyRecoverySuccess(t, ctx, readback, first, &stopped)

	// Down still sees the debt and restores the signed manifest only after
	// the owner resolves this exact fixture's outstanding operation.
	_, err = migrations.Down(ctx)
	require.ErrorContains(t, bindingVerificationSQLState(t, err, "55000"), "resolve pending operations before rollback")
	require.NoError(t, readback.MarkError(ctx, queued.ID, &rpcstatus.Status{Code: int32(codes.Canceled), Message: "reviewed cancellation"}))
	_, err = migrations.Down(ctx)
	require.NoError(t, err)
	require.Equal(t, manifestBefore, operationExecutionManifest(t, r))
}
