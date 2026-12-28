// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/corelib/pgtest"
	repo "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/testsupport/iamtemplate"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
	"github.com/testcontainers/testcontainers-go"
	tcexec "github.com/testcontainers/testcontainers-go/exec"
	"github.com/testcontainers/testcontainers-go/modules/postgres"
	rpcstatus "google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/types/known/emptypb"
)

func runOperationTimelinePostgres(t *testing.T, ctx context.Context, c testcontainers.Container, args ...string) {
	t.Helper()
	exit, output, err := c.Exec(ctx, args, tcexec.WithUser("postgres"), tcexec.Multiplexed())
	require.NoError(t, err)
	if exit != 0 {
		message, err := io.ReadAll(output)
		require.NoError(t, err)
		t.Fatalf("%s exited with status %d\n%s", args[0], exit, message)
	}
}

type operationTimelineOrigin struct {
	instance, liveInstance, epoch, activatedTimeline, liveTimeline, walTimeline string
	reviewPending                                                               bool
}

func readOperationTimelineOrigin(t *testing.T, ctx context.Context, db *pgxpool.Pool) operationTimelineOrigin {
	t.Helper()
	var origin operationTimelineOrigin
	require.NoError(t, db.QueryRow(ctx, `
		SELECT p.operation_instance::text, i.instance_id::text, p.operation_epoch::text,
		       p.operation_timeline, i.primary_timeline, p.response_review_pending,
		       left(pg_walfile_name(pg_current_wal_insert_lsn()), 8)
		FROM ONLY kaname.delivery_protocol p CROSS JOIN kaname.operation_execution_instance i
		WHERE p.singleton`).Scan(&origin.instance, &origin.liveInstance, &origin.epoch,
		&origin.activatedTimeline, &origin.liveTimeline, &origin.reviewPending, &origin.walTimeline))
	return origin
}

func TestOperationTimeline_LostWALPreservesUncertainty(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping PostgreSQL integration test")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()

	// The physical backup needs exclusive control of the cluster. The pgtest
	// database-per-test helper shares a server, so prepare a separate server
	// with the same migrations and activation as its ordinary templates.
	container, err := postgres.Run(ctx, "postgres:16-alpine",
		postgres.WithDatabase("kacho_timeline_template"),
		postgres.BasicWaitStrategies(),
		testcontainers.WithExposedPorts("5433/tcp"),
		testcontainers.WithCmd("postgres", "-c", "fsync=on", "-c", "synchronous_commit=on"))
	testcontainers.CleanupContainer(t, container)
	require.NoError(t, err)
	dsn, err := container.ConnectionString(ctx, "sslmode=disable")
	require.NoError(t, err)
	require.NoError(t, iamtemplate.Migrate(ctx, dsn))
	owner, err := pgxpool.New(ctx, dsn)
	require.NoError(t, err)
	pgtest.ClosePoolAtEnd(t, owner)

	var version int
	var systemID string
	require.NoError(t, owner.QueryRow(ctx, `
		SELECT current_setting('server_version_num')::int, system_identifier::text
		FROM pg_control_system()`).Scan(&version, &systemID))
	require.Equal(t, 16, version/10000)

	runtime, role := deliveryProtocolRuntime(t, ctx, owner)
	_, err = owner.Exec(ctx, `
		CREATE TABLE kaname.operation_execution_test_facts (
		    operation_id text NOT NULL, fact text NOT NULL, PRIMARY KEY (operation_id, fact)
		)`)
	require.NoError(t, err)
	_, err = owner.Exec(ctx, `GRANT SELECT, INSERT ON kaname.operation_execution_test_facts TO `+pgx.Identifier{role}.Sanitize())
	require.NoError(t, err)

	standbyPort, err := container.MappedPort(ctx, "5433/tcp")
	require.NoError(t, err)
	standbyConfig := owner.Config()
	standbyConfig.ConnConfig.Port = standbyPort.Num()
	standby, err := pgxpool.NewWithConfig(ctx, standbyConfig)
	require.NoError(t, err)
	pgtest.ClosePoolAtEnd(t, standby)
	standbyAddress := net.JoinHostPort(standbyConfig.ConnConfig.Host, standbyPort.Port())

	// Keep the in-memory attempt and LOGIN across the switch. Only the next
	// connection's destination changes after the failed COMMIT reply.
	var usePromoted atomic.Bool
	var replyLoss atomic.Pointer[operationExecutionReplyLoss]
	workerConfig := runtime.Config()
	workerConfig.ConnConfig.DefaultQueryExecMode = pgx.QueryExecModeExec
	dial := workerConfig.ConnConfig.DialFunc
	workerConfig.ConnConfig.DialFunc = func(ctx context.Context, network, address string) (net.Conn, error) {
		if usePromoted.Load() {
			address = standbyAddress
		}
		conn, err := dial(ctx, network, address)
		if err != nil {
			return nil, err
		}
		return operationExecutionFaultConn{Conn: conn, next: &replyLoss}, nil
	}
	workerPool := openSecretSweepReplica(t, workerConfig)
	ops := operationRecoveryRepo(t, workerPool)

	// Copying the entire cluster can outlast a normal 30 second claim.
	// Start the physical standby before creating either operation, then
	// replicate the unmodified claim through WAL on the container socket.
	runOperationTimelinePostgres(t, ctx, container, "sh", "-ec", `
		pg_basebackup --host=/var/run/postgresql --port=5432 --username=postgres --pgdata=/tmp/kaname-timeline-standby --wal-method=stream --checkpoint=fast --write-recovery-conf
		pg_ctl --pgdata=/tmp/kaname-timeline-standby --log=/tmp/kaname-timeline-standby.log --options="-p 5433" --wait start
	`)
	require.Eventually(t, func() bool {
		var streaming bool
		return standby.QueryRow(ctx, `SELECT pg_is_in_recovery() AND EXISTS
			(SELECT FROM pg_stat_wal_receiver WHERE status='streaming')`).Scan(&streaming) == nil && streaming
	}, 5*time.Second, 10*time.Millisecond, "physical standby streams from the test primary before admission")

	const id, waiting = "aa-timeline-lost-wal", "aa-timeline-unclaimed"
	metadata := secretSweepMessage(t, &iamv1.BlockUserMetadata{UserId: "timeline-user"})
	for _, operationID := range []string{id, waiting} {
		now := time.Now()
		require.NoError(t, ops.Create(ctx, operations.Operation{
			ID: operationID, Description: "physical recovery fixture", Metadata: metadata,
			CreatedAt: now, ModifiedAt: now, Principal: operations.SystemPrincipal(),
		}))
	}
	attempt := ops.NewOperationExecution(id)
	claimed, err := attempt.ClaimForExecution(ctx, id)
	require.NoError(t, err)
	require.True(t, claimed)
	before := readOperationExecution(t, ctx, owner, id)
	require.NotNil(t, before.token)
	require.NotNil(t, before.started)
	require.NotNil(t, before.due)
	require.Nil(t, before.effect)
	waitingBefore := readOperationExecution(t, ctx, owner, waiting)
	require.NotNil(t, waitingBefore.due)
	require.Nil(t, waitingBefore.token)
	original := readOperationTimelineOrigin(t, ctx, owner)
	require.Equal(t, original.instance, original.liveInstance)
	require.NotEmpty(t, original.activatedTimeline)
	require.Equal(t, original.activatedTimeline, original.liveTimeline)
	require.False(t, original.reviewPending)
	var claimLSN string
	require.NoError(t, owner.QueryRow(ctx, `SELECT pg_current_wal_flush_lsn()::text`).Scan(&claimLSN))

	require.Eventually(t, func() bool {
		var caughtUp bool
		return standby.QueryRow(ctx, `SELECT pg_last_wal_replay_lsn() >= $1::pg_lsn`, claimLSN).
			Scan(&caughtUp) == nil && caughtUp
	}, 5*time.Second, 10*time.Millisecond, "replay the exact claim before disconnecting")
	// End streaming on this standby only. Observe both the cleared setting
	// and the absent receiver before the source is allowed to write effects.
	_, err = standby.Exec(ctx, `ALTER SYSTEM RESET primary_conninfo`)
	require.NoError(t, err)
	var reloaded bool
	require.NoError(t, standby.QueryRow(ctx, `SELECT pg_reload_conf()`).Scan(&reloaded))
	require.True(t, reloaded)
	require.Eventually(t, func() bool {
		var stopped bool
		return standby.QueryRow(ctx, `SELECT current_setting('primary_conninfo') = ''
			AND NOT EXISTS (SELECT FROM pg_stat_wal_receiver)`).Scan(&stopped) == nil && stopped
	}, 5*time.Second, 10*time.Millisecond, "end replication before the unacknowledged commit")
	var recovering, replayedClaim, disconnected bool
	var backupSystemID string
	require.NoError(t, standby.QueryRow(ctx, `
		SELECT pg_is_in_recovery(), pg_last_wal_replay_lsn() >= $1::pg_lsn,
		       current_setting('primary_conninfo') = '' AND NOT EXISTS (SELECT FROM pg_stat_wal_receiver),
		       system_identifier::text FROM pg_control_system()`, claimLSN).
		Scan(&recovering, &replayedClaim, &disconnected, &backupSystemID))
	require.True(t, recovering)
	require.True(t, replayedClaim)
	require.True(t, disconnected)
	require.Equal(t, systemID, backupSystemID)
	require.Equal(t, before, readOperationExecution(t, ctx, standby, id))
	require.Equal(t, waitingBefore, readOperationExecution(t, ctx, standby, waiting))

	tx, err := workerPool.Begin(ctx)
	require.NoError(t, err)
	defer tx.Rollback(ctx)
	writeOperationExecutionFacts(t, ctx, tx, id)
	require.NoError(t, attempt.RecordEffect(ctx, tx))
	loss := &operationExecutionReplyLoss{reached: make(chan struct{}), release: make(chan struct{}), ctx: ctx}
	replyLoss.Store(loss)
	commit := asyncOperationExecution(func() (struct{}, error) { return struct{}{}, tx.Commit(ctx) })
	select {
	case <-loss.reached:
	case <-ctx.Done():
		t.Fatal("worker never awaited the COMMIT reply")
	}
	// This independent session observes the durable effect before the
	// transport discards the COMMIT reply on the worker's connection.
	require.Eventually(t, func() bool {
		var applied bool
		return owner.QueryRow(ctx, `SELECT execution_effect IS NOT DISTINCT FROM 'applied'
			FROM ONLY kaname.operations WHERE id=$1`, id).Scan(&applied) == nil && applied
	}, 5*time.Second, 10*time.Millisecond)
	requireOperationExecutionFacts(t, ctx, owner, id, "audit", "effect", "outbox")
	close(loss.release)
	require.Error(t, awaitOperationExecution(t, ctx, commit).err)

	var sourceLSN string
	require.NoError(t, owner.QueryRow(ctx, `SELECT pg_current_wal_flush_lsn()::text`).Scan(&sourceLSN))
	var lagged bool
	require.NoError(t, standby.QueryRow(ctx, `SELECT pg_last_wal_replay_lsn() < $1::pg_lsn`, sourceLSN).Scan(&lagged))
	require.True(t, lagged)
	var promoted bool
	require.NoError(t, standby.QueryRow(ctx, `SELECT pg_promote(wait => true, wait_seconds => 15)`).Scan(&promoted))
	require.True(t, promoted)
	require.NoError(t, standby.QueryRow(ctx, `SELECT pg_is_in_recovery()`).Scan(&recovering))
	require.False(t, recovering)
	branch := readOperationTimelineOrigin(t, ctx, standby)
	require.Equal(t, original.instance, branch.instance)
	require.Equal(t, original.liveInstance, branch.liveInstance)
	require.Equal(t, original.epoch, branch.epoch)
	require.Equal(t, original.activatedTimeline, branch.activatedTimeline)
	require.False(t, branch.reviewPending)
	require.NotEqual(t, original.walTimeline, branch.walTimeline)
	require.NotEqual(t, branch.activatedTimeline, branch.liveTimeline)
	require.Equal(t, before, readOperationExecution(t, ctx, standby, id))
	requireOperationExecutionFacts(t, ctx, standby, id)

	usePromoted.Store(true)
	workerPool.Reset()
	var reachedBranch, runtimeLogin bool
	require.NoError(t, workerPool.QueryRow(ctx, `
		SELECT inet_server_port() = 5433, current_user = session_user AND current_user = $1
		    AND NOT (rolsuper OR rolcreaterole OR rolbypassrls)
		FROM pg_roles WHERE rolname = current_user`, role).Scan(&reachedBranch, &runtimeLogin))
	require.True(t, reachedBranch)
	require.True(t, runtimeLogin)
	var live bool
	require.NoError(t, standby.QueryRow(ctx, `SELECT execution_due_at > clock_timestamp()
		FROM ONLY kaname.operations WHERE id=$1`, id).Scan(&live))
	require.True(t, live, "test the original attempt while the copied lease is still live")

	for _, execution := range []string{id, waiting} {
		claimed, err := ops.NewOperationExecution(execution).ClaimForExecution(ctx, execution)
		require.NoError(t, err)
		require.False(t, claimed)
	}
	claimed, err = attempt.ClaimForExecution(ctx, id)
	require.NoError(t, err)
	require.False(t, claimed)
	renewed, err := attempt.RenewExecution(ctx)
	require.NoError(t, err)
	require.False(t, renewed)

	replay, err := workerPool.Begin(ctx)
	require.NoError(t, err)
	defer replay.Rollback(ctx)
	writeOperationExecutionFacts(t, ctx, replay, id)
	require.ErrorIs(t, attempt.RecordEffect(ctx, replay), repo.ErrSourceUnconfirmed)
	require.NoError(t, replay.Rollback(ctx))
	require.ErrorIs(t, attempt.MarkDone(ctx, id, secretSweepMessage(t, &emptypb.Empty{})), repo.ErrSourceUnconfirmed)
	require.ErrorIs(t, attempt.MarkError(ctx, id, &rpcstatus.Status{Code: int32(codes.Internal)}), repo.ErrSourceUnconfirmed)
	require.ErrorIs(t, ops.Cancel(ctx, id), operations.ErrAlreadyDone)
	require.ErrorIs(t, ops.Cancel(ctx, waiting), operations.ErrAlreadyDone)
	require.Equal(t, before, readOperationExecution(t, ctx, standby, id))
	require.Equal(t, waitingBefore, readOperationExecution(t, ctx, standby, waiting))

	// Advance the copied deadline through the primary's clock without
	// replacing the original token or changing any authority or outcome.
	tag, err := standby.Exec(ctx, `UPDATE ONLY kaname.operations
		SET execution_due_at=clock_timestamp()
		WHERE id=$1 AND execution_token=$2::uuid
		  AND execution_started_at<clock_timestamp() AND execution_due_at>clock_timestamp()`, id, *before.token)
	require.NoError(t, err)
	require.EqualValues(t, 1, tag.RowsAffected())
	var due bool
	require.NoError(t, standby.QueryRow(ctx, `SELECT execution_due_at<=clock_timestamp()
		FROM ONLY kaname.operations WHERE id=$1`, id).Scan(&due))
	require.True(t, due)
	expired := readOperationExecution(t, ctx, standby, id)
	before.due = expired.due
	require.Equal(t, before, expired)
	checkOperationRecovery(t, ctx, ops, pg.OperationRecoveryResult{})
	checkOperationRecoveryRow(t, ctx, standby, id, false, "", codes.OK, "")
	require.Equal(t, expired, readOperationExecution(t, ctx, standby, id))
	requireOperationExecutionFacts(t, ctx, standby, id)
	requireOperationExecutionFacts(t, ctx, owner, id, "audit", "effect", "outbox")
}
