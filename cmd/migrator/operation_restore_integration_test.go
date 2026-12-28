// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
	"github.com/testcontainers/testcontainers-go"
	rpcstatus "google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/emptypb"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/migrations"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/testsupport/iamtemplate"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

const (
	restoreTestReceipt  = "restore-confirmed"
	restoreTestExpired  = "restore-expired"
	restoreTestPending  = "restore-unclaimed"
	restoreTestOwner    = "restore_owner"
	restoreTestRuntime  = "transfer_runtime"
	restoreTestExecutor = "restore_executor"
)

type operationRestoreTestAuthority struct {
	instance, epoch, timeline, binding string
}

type operationRestoreTestAttempt struct {
	instance, epoch, token, effect string
	started, due                   time.Time
	done                           bool
}

func TestOperationWriterRestorePostgreSQL(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: sealed PostgreSQL backup restore")
	}
	t.Run("logical-backup", testOperationWriterRestoreLogical)
	t.Run("physical-backup", testOperationWriterRestorePhysical)
}

func testOperationWriterRestoreLogical(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Minute)
	defer cancel()
	clearAddressEnv(t)

	postgres := startOperationTransferPostgreSQL(t, ctx)
	startOperationRestoreTarget(t, ctx, postgres, "logical", "5433")
	startOperationRestoreTarget(t, ctx, postgres, "early", "5434")
	sourceDSN := operationTransferTestDSN(t, ctx, postgres, "5432/tcp", "postgres")
	targetDSN := operationTransferTestDSN(t, ctx, postgres, "5433/tcp", restoreTestOwner)
	earlyDSN := operationTransferTestDSN(t, ctx, postgres, "5434/tcp", restoreTestOwner)
	sourceRuntimeDSN := operationTransferTestDSN(t, ctx, postgres, "5432/tcp", restoreTestRuntime)
	targetRuntimeDSN := operationTransferTestDSN(t, ctx, postgres, "5433/tcp", restoreTestRuntime)

	prepareOperationRestoreSource(t, ctx, sourceDSN)
	source := managedUpTestConn(t, sourceDSN)
	original := readOperationRestoreAuthority(t, ctx, source)
	managedUpTestExec(t, source, `CREATE ROLE transfer_runtime LOGIN NOINHERIT PASSWORD 'isolated-operation-transfer-fixture';
		SELECT kaname.authority_protocol_grant_runtime('transfer_runtime'::regrole)`)
	sourceRole := readOperationRestoreRoles(t, ctx, source)

	// Keep the same application attempt object while the runtime pool
	// reconnects. Both endpoints use the ordinary fixture runtime LOGIN.
	config, err := pgxpool.ParseConfig(sourceRuntimeDSN)
	require.NoError(t, err)
	targetConfig, err := pgx.ParseConfig(targetRuntimeDSN)
	require.NoError(t, err)
	var onTarget atomic.Bool
	config.BeforeConnect = func(_ context.Context, conn *pgx.ConnConfig) error {
		if onTarget.Load() {
			conn.Host, conn.Port = targetConfig.Host, targetConfig.Port
		}
		return nil
	}
	pool, err := pgxpool.NewWithConfig(ctx, config)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	worker, err := pg.NewOperationRepo(pool, shared.NewTerminalRefusalRepo(operations.NewRepo(pool, "kaname")))
	require.NoError(t, err)

	meta, err := anypb.New(&iamv1.BlockUserMetadata{UserId: "restore-fixture"})
	require.NoError(t, err)
	reply, err := anypb.New(&emptypb.Empty{})
	require.NoError(t, err)
	for _, id := range []string{transferTestWork, restoreTestExpired, restoreTestReceipt, restoreTestPending} {
		managedUpTestExec(t, source, `INSERT INTO kaname.operations (id,description,metadata_type,metadata_data)
			VALUES ($1,'synthetic operation restore',$2,$3)`, id, meta.TypeUrl, meta.Value)
	}
	attempt := worker.NewOperationExecution(transferTestWork)
	claimed, err := attempt.ClaimForExecution(ctx, transferTestWork)
	require.NoError(t, err)
	require.True(t, claimed)
	// Keep this lease live across two disposable archives and force the
	// other lease past its deadline within the ordinary 270-second bound.
	managedUpTestExec(t, source, `UPDATE ONLY kaname.operations
		SET execution_due_at=execution_started_at+interval '270 seconds' WHERE id=$1`, transferTestWork)
	oldLive := readOperationRestoreAttempt(t, ctx, source, transferTestWork)
	managedUpTestExec(t, source, `UPDATE ONLY kaname.operations
		SET execution_due_at=created_at+interval '270 seconds' WHERE id=$1`, restoreTestPending)

	rollbackCall, stopRollback, err := shared.StartOperation(ctx, worker, restoreTestExpired)
	require.NoError(t, err)
	defer stopRollback()
	rollbackTx, err := pool.Begin(ctx)
	require.NoError(t, err)
	defer rollbackTx.Rollback(ctx)
	require.NoError(t, shared.RecordOperationResult(rollbackCall, rollbackTx, meta, reply))
	require.NoError(t, rollbackTx.Rollback(ctx))
	stopRollback()
	managedUpTestExec(t, source, `UPDATE ONLY kaname.operations SET execution_started_at=statement_timestamp()-interval '2 seconds',
		execution_due_at=statement_timestamp()-interval '1 second' WHERE id=$1`, restoreTestExpired)
	oldExpired := readOperationRestoreAttempt(t, ctx, source, restoreTestExpired)
	require.False(t, oldExpired.done)
	require.Empty(t, oldExpired.effect)

	dumpOperationRestore(t, ctx, postgres, "early.dump")
	// The early archive has the admission but misses this durable response.
	// The fixture observes COMMIT on the source before collecting evidence.
	resultCall, stopResult, err := shared.StartOperation(ctx, worker, restoreTestReceipt)
	require.NoError(t, err)
	defer stopResult()
	resultTx, err := pool.Begin(ctx)
	require.NoError(t, err)
	defer resultTx.Rollback(ctx)
	require.NoError(t, shared.RecordOperationResult(resultCall, resultTx, meta, reply))
	require.NoError(t, resultTx.Commit(ctx))
	require.NoError(t, shared.ConfirmOperationResult(resultCall, meta, reply))
	stopResult()
	confirmed := readOperationRestoreReceipt(t, ctx, source, restoreTestReceipt)

	transfer := func(t *testing.T, step string, flags ...string) string {
		t.Helper()
		return confirmOperationRestoreCLI(t, sourceDSN, append([]string{"operation-writer", "transfer", step,
			"--binding", original.binding, "--seal", transferTestSeal}, flags...)...)
	}
	beforeSeal, err := runOperationRestoreCLI(t, sourceDSN, "operation-writer", "restore", "evidence",
		"--binding", original.binding, "--seal", transferTestSeal)
	require.Error(t, err)
	require.Empty(t, beforeSeal)
	pool.Reset()
	review := transfer(t, "inspect-source")
	require.True(t, strings.HasPrefix(transfer(t, "seal", "--writers-isolated", "--review", review), "sealed "))
	evidence := confirmOperationRestoreCLI(t, sourceDSN, "operation-writer", "restore", "evidence",
		"--binding", original.binding, "--seal", transferTestSeal)
	require.True(t, managedUpDigest(evidence), "the sealed source did not return an evidence digest")
	require.Equal(t, evidence, confirmOperationRestoreCLI(t, sourceDSN, "operation-writer", "restore", "evidence",
		"--binding", original.binding, "--seal", transferTestSeal))
	sealed := readOperationTransferTestSnapshot(t, ctx, source)
	requireOperationTransferAdmissionClosed(t, ctx, source)
	pool.Reset()
	requireOperationRestoreAttemptFenced(t, ctx, pool, attempt)
	require.Equal(t, sealed, readOperationTransferTestSnapshot(t, ctx, source))

	dumpOperationRestore(t, ctx, postgres, "sealed.dump")
	loadOperationRestore(t, ctx, postgres, "early.dump", "5434")
	loadOperationRestore(t, ctx, postgres, "sealed.dump", "5433")
	early := managedUpTestConn(t, earlyDSN)
	target := managedUpTestConn(t, targetDSN)
	targetRole := readOperationRestoreRoles(t, ctx, target)
	require.NotEqual(t, sourceRole.owner, targetRole.owner)
	require.NotEqual(t, sourceRole.runtime, targetRole.runtime)
	require.NotEqual(t, sourceRole.system, targetRole.system)
	require.Equal(t, original, readOperationRestoreAuthority(t, ctx, target))
	requireOperationTransferAdmissionClosed(t, ctx, target)

	targetBinding := strings.Repeat("b", 64)
	const logical = "logical"
	restore := func(t *testing.T, dsn, step, kind, seal, digest string, flags ...string) (string, error) {
		t.Helper()
		return runOperationRestoreCLI(t, dsn, append([]string{"operation-writer", "restore", step,
			"--binding", targetBinding, "--seal", seal, "--evidence", digest, "--kind", kind}, flags...)...)
	}
	reject := func(t *testing.T, dsn, step, seal, digest string, flags ...string) {
		t.Helper()
		out, err := restore(t, dsn, step, logical, seal, digest, flags...)
		require.Error(t, err)
		require.Empty(t, out)
	}
	inspect := func(t *testing.T, dsn string) string {
		t.Helper()
		out, err := restore(t, dsn, "inspect", logical, transferTestSeal, evidence)
		require.NoError(t, err)
		require.NotEmpty(t, out)
		return out
	}
	attach := func(t *testing.T, dsn, review string) (string, error) {
		t.Helper()
		return restore(t, dsn, "attach", logical, transferTestSeal, evidence, "--review", review, "--source-fenced", "--complete-copy")
	}

	t.Run("earlier-copy", func(t *testing.T) {
		snapshot := readOperationTransferTestSnapshot(t, ctx, early)
		before := readOperationRestoreReceipt(t, ctx, early, restoreTestReceipt)
		require.NotEqual(t, confirmed, before, "the earlier archive must omit the later source COMMIT")
		require.False(t, readOperationRestoreAttempt(t, ctx, early, restoreTestReceipt).done)
		reject(t, earlyDSN, "inspect", transferTestSeal, evidence)
		requireOperationTransferAdmissionClosed(t, ctx, early)
		require.Equal(t, before, readOperationRestoreReceipt(t, ctx, early, restoreTestReceipt))
		require.Equal(t, snapshot, readOperationTransferTestSnapshot(t, ctx, early))
	})

	t.Run("source-evidence-and-stale-review", func(t *testing.T) {
		snapshot := readOperationTransferTestSnapshot(t, ctx, target)
		reject(t, targetDSN, "inspect", transferTestOther, evidence)
		reject(t, targetDSN, "inspect", transferTestSeal, strings.Repeat("f", 64))
		reject(t, targetDSN, "inspect", transferTestSeal, "")
		reject(t, targetRuntimeDSN, "inspect", transferTestSeal, evidence)
		fresh := inspect(t, targetDSN)
		reject(t, targetDSN, "attach", transferTestSeal, evidence, "--review", fresh, "--source-fenced")
		reject(t, targetDSN, "attach", transferTestSeal, evidence, "--review", fresh, "--complete-copy")
		require.Equal(t, snapshot, readOperationTransferTestSnapshot(t, ctx, target))

		var generation string
		require.NoError(t, target.QueryRow(ctx, `SELECT generation::text FROM ONLY kaname.delivery_protocol WHERE singleton`).Scan(&generation))
		managedUpTestExec(t, target, `UPDATE ONLY kaname.delivery_protocol SET generation=pg_catalog.gen_random_uuid() WHERE singleton`)
		changed := readOperationTransferTestSnapshot(t, ctx, target)
		out, err := attach(t, targetDSN, fresh)
		require.Error(t, err)
		require.Empty(t, out)
		require.Equal(t, changed, readOperationTransferTestSnapshot(t, ctx, target))
		managedUpTestExec(t, target, `UPDATE ONLY kaname.delivery_protocol SET generation=$1::uuid WHERE singleton`, generation)
		fresh = inspect(t, targetDSN)
		// An intact seal alone cannot bless different operation history.
		managedUpTestExec(t, target, `UPDATE ONLY kaname.operations SET description='different backup history' WHERE id=$1`, transferTestWork)
		changed = readOperationTransferTestSnapshot(t, ctx, target)
		out, err = attach(t, targetDSN, fresh)
		require.Error(t, err)
		require.Empty(t, out)
		require.Equal(t, changed, readOperationTransferTestSnapshot(t, ctx, target))
		managedUpTestExec(t, target, `UPDATE ONLY kaname.operations SET description='synthetic operation restore' WHERE id=$1`, transferTestWork)
		requireOperationTransferAdmissionClosed(t, ctx, target)
	})

	t.Run("logical-attach-and-recover", func(t *testing.T) {
		fresh := inspect(t, targetDSN)
		// Treat the successful attach reply as lost. Status is the first
		// usable receipt and the old review cannot repeat the operation.
		_, err := attach(t, targetDSN, fresh)
		require.NoError(t, err)
		out, err := restore(t, targetDSN, "status", logical, transferTestSeal, evidence)
		require.NoError(t, err)
		require.Equal(t, "attached", out)
		attached := readOperationTransferTestSnapshot(t, ctx, target)
		out, err = attach(t, targetDSN, fresh)
		require.Error(t, err)
		require.Empty(t, out)
		require.Equal(t, attached, readOperationTransferTestSnapshot(t, ctx, target))
		requireOperationTransferAdmissionClosed(t, ctx, target)

		current := readOperationRestoreAuthority(t, ctx, target)
		require.NotEqual(t, original.instance, current.instance)
		require.NotEqual(t, original.epoch, current.epoch)
		require.Equal(t, targetBinding, current.binding)
		require.Equal(t, confirmed, readOperationRestoreReceipt(t, ctx, target, restoreTestReceipt))
		live := requireReboundOperationRestoreAttempt(t, ctx, target, transferTestWork, oldLive, current)
		requireReboundOperationRestoreAttempt(t, ctx, target, restoreTestExpired, oldExpired, current)
		managedUpTestExec(t, target, `SELECT kaname.authority_role_actor_login_configure_v1(
			'transfer_runtime'::regrole,'restore_executor'::regrole)`)
		managedUpTestExec(t, target, `SELECT kaname.install_operation_executor_v1(
			'transfer_runtime'::regrole,'restore_executor'::regrole)`)
		activateOperationRestoreFixture(t, ctx, target, current)

		onTarget.Store(true)
		pool.Reset()
		var runtimeOID uint32
		require.NoError(t, pool.QueryRow(ctx, `SELECT current_user::regrole::oid`).Scan(&runtimeOID))
		require.Equal(t, targetRole.runtime, runtimeOID)
		requireOperationRestoreAttemptFenced(t, ctx, pool, attempt)
		executorDSN := operationTransferTestDSN(t, ctx, postgres, "5433/tcp", restoreTestExecutor)
		executor := managedUpTestConn(t, executorDSN)
		var enrolled bool
		require.NoError(t, executor.QueryRow(ctx, `SELECT kaname.authority_role_actor_login_ready_v1()`).Scan(&enrolled))
		require.True(t, enrolled)
		for _, authority := range []operationRestoreTestAuthority{original, current} {
			var accepted bool
			require.NoError(t, executor.QueryRow(ctx, `SELECT kaname.record_operation_effect_v1(
				$1,$2::text::uuid,$3::text::uuid,$4::text::uuid)`,
				transferTestWork, oldLive.token, authority.instance, authority.epoch).Scan(&accepted))
			require.False(t, accepted)
		}
		require.Equal(t, live, readOperationRestoreAttempt(t, ctx, target, transferTestWork))
		var stillLive bool
		require.NoError(t, target.QueryRow(ctx, `SELECT execution_due_at>clock_timestamp() FROM ONLY kaname.operations WHERE id=$1`, transferTestWork).Scan(&stillLive))
		require.True(t, stillLive, "the original attempt must be tested before its valid lease expires")

		oldProof := shared.ConfirmOperationResult(resultCall, meta, reply)
		require.ErrorIs(t, oldProof, kaname.ErrSourceUnconfirmed)
		poll, err := worker.RecoverOperation(ctx)
		require.NoError(t, err)
		require.Equal(t, pg.OperationRecoveryInterrupted, poll.Outcome)
		expired := readOperationRestoreAttempt(t, ctx, target, restoreTestExpired)
		require.True(t, expired.done)
		require.Empty(t, expired.effect)
		require.Equal(t, current.instance, expired.instance)
		require.Equal(t, current.epoch, expired.epoch)
		poll, err = worker.RecoverOperation(ctx)
		require.NoError(t, err)
		require.Equal(t, pg.OperationRecoveryNone, poll.Outcome)

		resumed := worker.NewOperationExecution(restoreTestPending)
		claimed, err := resumed.ClaimForExecution(ctx, restoreTestPending)
		require.NoError(t, err)
		require.True(t, claimed)
		resumedRow := readOperationRestoreAttempt(t, ctx, target, restoreTestPending)
		require.Equal(t, current.instance, resumedRow.instance)
		require.Equal(t, current.epoch, resumedRow.epoch)
		require.NotEmpty(t, resumedRow.token)
		tx, err := executor.Begin(ctx)
		require.NoError(t, err)
		defer tx.Rollback(ctx)
		var allowed bool
		require.NoError(t, tx.QueryRow(ctx, `SELECT kaname.record_operation_effect_v1(
			$1,$2::text::uuid,$3::text::uuid,$4::text::uuid)`,
			restoreTestPending, resumedRow.token, current.instance, current.epoch).Scan(&allowed))
		require.True(t, allowed)
		require.NoError(t, tx.Rollback(ctx))
		require.NoError(t, resumed.MarkError(ctx, restoreTestPending, &rpcstatus.Status{Code: int32(codes.Unavailable)}))

		const next = "restore-new-admission"
		_, err = pool.Exec(ctx, `INSERT INTO kaname.operations (id,description,metadata_type,metadata_data)
			VALUES ($1,'synthetic admission after restore',$2,$3)`, next, meta.TypeUrl, meta.Value)
		require.NoError(t, err)
		newAttempt := worker.NewOperationExecution(next)
		claimed, err = newAttempt.ClaimForExecution(ctx, next)
		require.NoError(t, err)
		require.True(t, claimed)
		require.NoError(t, newAttempt.MarkError(ctx, next, &rpcstatus.Status{Code: int32(codes.Unavailable)}))
		admitted := readOperationRestoreAttempt(t, ctx, target, next)
		require.True(t, admitted.done)
		require.Equal(t, current.instance, admitted.instance)
		require.Equal(t, current.epoch, admitted.epoch)
		require.Equal(t, confirmed, readOperationRestoreReceipt(t, ctx, target, restoreTestReceipt))
		require.Equal(t, sealed, readOperationTransferTestSnapshot(t, ctx, source))
	})
}

func runOperationRestoreCLI(t *testing.T, dsn string, args ...string) (string, error) {
	t.Helper()
	out, _, err := runCommandFS(t, migrations.FS, append(args, "--dsn", dsn), nil)
	return strings.TrimSpace(out), err
}

func confirmOperationRestoreCLI(t *testing.T, dsn string, args ...string) string {
	t.Helper()
	out, err := runOperationRestoreCLI(t, dsn, args...)
	require.NoError(t, err)
	return out
}

func prepareOperationRestoreSource(t *testing.T, ctx context.Context, dsn string) {
	t.Helper()
	const initialBinding = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	prepare := iamtemplate.WithOperationProtocol(func(_ context.Context, dsn string) error {
		confirmOperationRestoreCLI(t, dsn, "up")
		review := confirmOperationRestoreCLI(t, dsn, "operation-writer", "inspect", "--binding", initialBinding)
		out := confirmOperationRestoreCLI(t, dsn, "operation-writer", "attach", "--binding", initialBinding, "--review", review)
		require.Equal(t, "attached", out)
		return nil
	})
	require.NoError(t, prepare(ctx, dsn))
}

func testOperationWriterRestorePhysical(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	defer cancel()
	clearAddressEnv(t)

	postgres := startOperationTransferPostgreSQL(t, ctx)
	sourceDSN := operationTransferTestDSN(t, ctx, postgres, "5432/tcp", "postgres")
	targetDSN := operationTransferTestDSN(t, ctx, postgres, "5434/tcp", "postgres")
	prepareOperationRestoreSource(t, ctx, sourceDSN)
	source := managedUpTestConn(t, sourceDSN)
	original := readOperationRestoreAuthority(t, ctx, source)
	managedUpTestExec(t, source, `INSERT INTO kaname.operations (id,description)
		VALUES ($1,'synthetic physical backup')`, transferTestWork)

	transfer := func(step string, args ...string) string {
		t.Helper()
		return confirmOperationRestoreCLI(t, sourceDSN, append([]string{"operation-writer", "transfer", step,
			"--binding", original.binding, "--seal", transferTestSeal}, args...)...)
	}
	review := transfer("inspect-source")
	out := transfer("seal", "--writers-isolated", "--review", review)
	boundary, sealed := strings.CutPrefix(out, "sealed ")
	require.True(t, sealed)
	evidence := confirmOperationRestoreCLI(t, sourceDSN, "operation-writer", "restore", "evidence",
		"--binding", original.binding, "--seal", transferTestSeal)
	require.True(t, managedUpDigest(evidence))
	sourceSnapshot := readOperationTransferTestSnapshot(t, ctx, source)
	var systemID string
	require.NoError(t, source.QueryRow(ctx, `SELECT system_identifier::text FROM pg_control_system()`).Scan(&systemID))

	// This is an independent scenario with its own source. The selected
	// physical destination replays the real archive before fencing/promotion.
	operationTransferTestExec(t, ctx, postgres, "prepare the sealed physical backup", `
		cd /tmp/operation-transfer
		pg_basebackup --host=/tmp/operation-transfer --port=5432 --username=postgres \
			--pgdata=physical --wal-method=stream --checkpoint=fast
		cat >> physical/postgresql.auto.conf <<'CONF'
archive_mode = off
restore_command = 'cp /tmp/operation-transfer/archive/%f "%p"'
recovery_target_timeline = 'current'
wal_retrieve_retry_interval = '250ms'
CONF
		touch physical/standby.signal
		pg_ctl --pgdata=physical --log=physical.log --options="-p 5434" --timeout=30 --wait start
	`)
	managedUpTestExec(t, source, `SELECT pg_switch_wal()`)
	target := managedUpTestConn(t, targetDSN)
	require.Eventually(t, func() bool {
		var replayed bool
		err := target.QueryRow(ctx, `SELECT pg_is_in_recovery() AND system_identifier::text=$1
			AND coalesce(pg_last_wal_replay_lsn()>=$2::text::pg_lsn,false)
			AND EXISTS (SELECT FROM ONLY kaname_reconcile.operation_transfer_receipt
				WHERE seal=$3 AND flush_lsn=$2::text::pg_lsn AND target_timeline IS NULL)
			FROM pg_control_system()`, systemID, boundary, transferTestSeal).Scan(&replayed)
		return err == nil && replayed
	}, 20*time.Second, 100*time.Millisecond)
	require.Equal(t, sourceSnapshot, readOperationTransferTestSnapshot(t, ctx, target))
	operationTransferTestExec(t, ctx, postgres, "fence the physical backup's original primary", `
		pg_ctl --pgdata=/tmp/operation-transfer/source --mode=fast --timeout=20 --wait stop
	`)
	var accepted bool
	require.NoError(t, target.QueryRow(ctx, `SELECT pg_promote(wait=>false)`).Scan(&accepted))
	require.True(t, accepted)
	require.Eventually(t, func() bool {
		var promoted bool
		err := target.QueryRow(ctx, `SELECT NOT pg_is_in_recovery() AND primary_timeline<>$1
			FROM kaname.operation_execution_instance`, original.timeline).Scan(&promoted)
		return err == nil && promoted
	}, 15*time.Second, 100*time.Millisecond)
	requireOperationTransferAdmissionClosed(t, ctx, target)

	targetBinding := strings.Repeat("c", 64)
	restore := func(step, kind string, args ...string) (string, error) {
		t.Helper()
		return runOperationRestoreCLI(t, targetDSN, append([]string{"operation-writer", "restore", step,
			"--kind", kind, "--binding", targetBinding, "--seal", transferTestSeal, "--evidence", evidence}, args...)...)
	}
	out, err := restore("inspect", "logical")
	require.Error(t, err)
	require.Empty(t, out)
	review, err = restore("inspect", "physical")
	require.NoError(t, err)
	require.NotEmpty(t, review)
	out, err = restore("attach", "physical", "--review", review, "--source-fenced", "--complete-copy")
	require.NoError(t, err)
	require.Equal(t, "attached", out)
	out, err = restore("status", "physical")
	require.NoError(t, err)
	require.Equal(t, "attached", out)
	current := readOperationRestoreAuthority(t, ctx, target)
	require.Equal(t, original.instance, current.instance)
	require.NotEqual(t, original.epoch, current.epoch)
	require.NotEqual(t, original.timeline, current.timeline)
	require.Equal(t, targetBinding, current.binding)
	requireOperationTransferAdmissionClosed(t, ctx, target)
}

func startOperationRestoreTarget(t *testing.T, ctx context.Context, postgres testcontainers.Container, directory, port string) {
	t.Helper()
	operationTransferTestExec(t, ctx, postgres, "initialize an independent PostgreSQL restore target", `
		umask 077
		cd /tmp/operation-transfer
		printf '%s\n' "$4" > restore-password
		initdb --pgdata="$1" --username=postgres --auth-local=peer --auth-host=scram-sha-256 --pwfile=restore-password
		rm restore-password
		gateway=$(ip -4 route show default | awk '/^default via / { print $3; exit }')
		test -n "$gateway"
		printf 'host %s restore_owner,transfer_runtime,restore_executor %s/32 scram-sha-256\n' "$3" "$gateway" >> "$1/pg_hba.conf"
		cat >> "$1/postgresql.conf" <<'CONF'
listen_addresses = '*'
unix_socket_directories = '/tmp/operation-transfer'
fsync = on
full_page_writes = on
synchronous_commit = on
CONF
		pg_ctl --pgdata="$1" --log="$1.log" --options="-p $2" --timeout=30 --wait start
		psql --host=/tmp/operation-transfer --port="$2" --user=postgres --dbname=postgres --no-psqlrc --set=ON_ERROR_STOP=1 --set=password="$4" <<'SQL'
CREATE ROLE restore_owner LOGIN SUPERUSER PASSWORD :'password';
CREATE ROLE transfer_runtime LOGIN NOINHERIT PASSWORD :'password';
CREATE ROLE restore_executor LOGIN NOINHERIT PASSWORD :'password';
SQL
		createdb --host=/tmp/operation-transfer --port="$2" --username=postgres --owner=restore_owner "$3"
	`, directory, port, transferTestDatabase, transferTestPassword)
}

func dumpOperationRestore(t *testing.T, ctx context.Context, postgres testcontainers.Container, archive string) {
	t.Helper()
	operationTransferTestExec(t, ctx, postgres, "dump the PostgreSQL operation fixture", `
		cd /tmp/operation-transfer
		pg_dump --host=/tmp/operation-transfer --port=5432 --username=postgres \
			--format=custom --file="$1" --dbname="$2"
	`, archive, transferTestDatabase)
}

func loadOperationRestore(t *testing.T, ctx context.Context, postgres testcontainers.Container, archive, port string) {
	t.Helper()
	operationTransferTestExec(t, ctx, postgres, "restore the archive on a distinct PostgreSQL system", `
		cd /tmp/operation-transfer
		pg_restore --host=/tmp/operation-transfer --port="$2" --username=postgres \
			--role=restore_owner --no-owner --exit-on-error --single-transaction --dbname="$3" "$1"
	`, archive, port, transferTestDatabase)
}

func readOperationRestoreRoles(t *testing.T, ctx context.Context, db *pgx.Conn) (roles struct {
	owner, runtime uint32
	system         string
}) {
	t.Helper()
	require.NoError(t, db.QueryRow(ctx, `SELECT current_user::regrole::oid,
		'transfer_runtime'::regrole::oid, system_identifier::text FROM pg_control_system()
		WHERE current_setting('server_version_num')::int / 10000=16
		AND current_user=(SELECT pg_get_userbyid(datdba) FROM pg_database WHERE datname=current_database())`).
		Scan(&roles.owner, &roles.runtime, &roles.system))
	return roles
}

func readOperationRestoreAuthority(t *testing.T, ctx context.Context, owner *pgx.Conn) (state operationRestoreTestAuthority) {
	t.Helper()
	require.NoError(t, owner.QueryRow(ctx, `SELECT operation_instance::text,operation_epoch::text,
		operation_timeline,operation_attachment FROM ONLY kaname.delivery_protocol WHERE singleton`).
		Scan(&state.instance, &state.epoch, &state.timeline, &state.binding))
	return state
}

func readOperationRestoreAttempt(t *testing.T, ctx context.Context, owner *pgx.Conn, id string) (attempt operationRestoreTestAttempt) {
	t.Helper()
	require.NoError(t, owner.QueryRow(ctx, `SELECT execution_instance::text,execution_epoch::text,
		coalesce(execution_token::text,''),coalesce(execution_effect,''),coalesce(execution_started_at,'2000-01-01'),
		execution_due_at,done FROM ONLY kaname.operations WHERE id=$1`, id).
		Scan(&attempt.instance, &attempt.epoch, &attempt.token, &attempt.effect, &attempt.started, &attempt.due, &attempt.done))
	return attempt
}

func readOperationRestoreReceipt(t *testing.T, ctx context.Context, owner *pgx.Conn, id string) string {
	t.Helper()
	var receipt string
	require.NoError(t, owner.QueryRow(ctx, `SELECT encode(sha256(convert_to(to_jsonb(o)::text,'UTF8')),'hex')
		FROM ONLY kaname.operations o WHERE o.id=$1`, id).Scan(&receipt))
	return receipt
}

func requireOperationRestoreAttemptFenced(t *testing.T, ctx context.Context, runtime *pgxpool.Pool, attempt shared.OperationExecution) {
	t.Helper()
	claimed, err := attempt.ClaimForExecution(ctx, transferTestWork)
	require.NoError(t, err)
	require.False(t, claimed)
	renewed, err := attempt.RenewExecution(ctx)
	require.NoError(t, err)
	require.False(t, renewed)
	tx, err := runtime.Begin(ctx)
	require.NoError(t, err)
	defer tx.Rollback(ctx)
	require.ErrorIs(t, attempt.RecordEffect(ctx, tx), kaname.ErrSourceUnconfirmed)
	require.NoError(t, tx.Rollback(ctx))
	require.ErrorIs(t, attempt.MarkError(ctx, transferTestWork, &rpcstatus.Status{Code: int32(codes.Internal)}), kaname.ErrSourceUnconfirmed)
}

func requireReboundOperationRestoreAttempt(t *testing.T, ctx context.Context, owner *pgx.Conn, id string,
	old operationRestoreTestAttempt, current operationRestoreTestAuthority,
) operationRestoreTestAttempt {
	t.Helper()
	rebound := readOperationRestoreAttempt(t, ctx, owner, id)
	require.Equal(t, current.instance, rebound.instance)
	require.Equal(t, current.epoch, rebound.epoch)
	require.NotEmpty(t, rebound.token)
	require.NotEqual(t, old.token, rebound.token)
	require.Equal(t, old.started, rebound.started)
	require.Equal(t, old.due, rebound.due)
	require.Equal(t, old.effect, rebound.effect)
	require.False(t, rebound.done)
	return rebound
}

// The launcher owns activation in a real installation. This disposable
// owner transaction models the approved transition so the test can exercise
// worker recovery on the exact attached coordinates without a Kubernetes
// installation. All negative checks use the real sealed or pending state.
func activateOperationRestoreFixture(t *testing.T, ctx context.Context, owner *pgx.Conn, a operationRestoreTestAuthority) {
	t.Helper()
	tx, err := owner.Begin(ctx)
	require.NoError(t, err)
	defer tx.Rollback(ctx)
	require.NoError(t, lockOperationTransfer(ctx, tx, false, false))
	versions, err := operationWriterVersions(migrations.FS)
	require.NoError(t, err)
	var ledger string
	require.NoError(t, operationWriterLedger(ctx, tx, versions, &ledger))
	require.NoError(t, verifyTransferDeliveryIdle(ctx, tx))
	_, err = tx.Exec(ctx, `LOCK TABLE ONLY kaname.authority_role_actor_login IN SHARE MODE NOWAIT`)
	require.NoError(t, err)
	tag, err := tx.Exec(ctx, `UPDATE ONLY kaname.delivery_protocol p
		SET leased=true,pending=false,response_review_pending=false,operation_approved_epoch=p.operation_epoch
		WHERE p.singleton AND NOT p.leased AND p.pending AND p.response_review_pending
		AND p.operation_seal IS NULL AND p.operation_approved_epoch IS NULL
		AND p.operation_instance=$1::uuid AND p.operation_epoch=$2::uuid
		AND p.operation_timeline=$3 AND p.operation_attachment=$4
		AND (p.operation_instance,p.operation_timeline)=(SELECT instance_id,primary_timeline FROM kaname.operation_execution_instance)
		AND `+operationTransferGuardsSQL+`
		AND EXISTS (
			SELECT FROM ONLY kaname.authority_role_actor_login a
			JOIN pg_roles r ON (r.oid,r.rolname)=(a.runtime_oid,a.runtime_name)
			JOIN pg_roles w ON (w.oid,w.rolname)=(a.role_oid,a.role_name)
			WHERE a.singleton AND r.rolname='transfer_runtime' AND w.rolname='restore_executor'
			AND kaname._authority_role_actor_ordinary_login_v1(r.oid)
			AND kaname._authority_role_actor_ordinary_login_v1(w.oid)
			AND has_table_privilege(r.oid,'kaname.operation_execution_instance','SELECT')
			AND has_function_privilege(w.oid,'kaname.record_operation_effect_v1(text,uuid,uuid,uuid)','EXECUTE')
			AND NOT EXISTS (SELECT FROM pg_stat_activity WHERE usename=w.rolname))`,
		a.instance, a.epoch, a.timeline, a.binding)
	require.NoError(t, err)
	require.EqualValues(t, 1, tag.RowsAffected())
	require.NoError(t, tx.Commit(ctx))
}
