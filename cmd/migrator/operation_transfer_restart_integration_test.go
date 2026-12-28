// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/migrations"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/testsupport/iamtemplate"
)

type operationTransferLostCommitReply struct {
	pgx.Tx
	committed bool
}

func (tx *operationTransferLostCommitReply) Commit(ctx context.Context) error {
	if err := tx.Tx.Commit(ctx); err != nil {
		return err
	}
	tx.committed = true
	return io.ErrUnexpectedEOF
}

func TestOperationTransferInterruptedSource(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: interrupted operation transfer on PostgreSQL")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	defer cancel()
	clearAddressEnv(t)

	postgres := startOperationTransferPostgreSQL(t, ctx)
	dsn := operationTransferTestDSN(t, ctx, postgres, "5432/tcp", "postgres")
	binding := strings.Repeat("a", 64)
	var seal pgtype.UUID
	require.NoError(t, seal.Scan(transferTestSeal))

	cli := func(t *testing.T, dsn string, args ...string) (string, error) {
		t.Helper()
		out, _, err := runCommandFS(t, migrations.FS, append(args, "--dsn", dsn), nil)
		return strings.TrimSpace(out), err
	}
	transfer := func(t *testing.T, dsn, step string, args ...string) (string, error) {
		t.Helper()
		return cli(t, dsn, append([]string{"operation-writer", "transfer", step,
			"--binding", binding, "--seal", transferTestSeal}, args...)...)
	}
	reject := func(t *testing.T, step string, want error, args ...string) {
		t.Helper()
		out, err := transfer(t, dsn, step, args...)
		require.ErrorIs(t, err, want)
		require.Empty(t, out)
	}
	prepare := iamtemplate.WithOperationProtocol(func(_ context.Context, dsn string) error {
		if _, err := cli(t, dsn, "up"); err != nil {
			return err
		}
		review, err := cli(t, dsn, "operation-writer", "inspect", "--binding", binding)
		if err != nil {
			return err
		}
		out, err := cli(t, dsn, "operation-writer", "attach", "--binding", binding, "--review", review)
		require.NoError(t, err)
		require.Equal(t, "attached", out)
		return nil
	})
	require.NoError(t, prepare(ctx, dsn))

	source := managedUpTestConn(t, dsn)
	var version int
	var systemID string
	require.NoError(t, source.QueryRow(ctx, `SELECT current_setting('server_version_num')::int,
		system_identifier::text, p.operation_attachment FROM pg_control_system()
		CROSS JOIN ONLY kaname.delivery_protocol p WHERE p.singleton`).Scan(&version, &systemID, &binding))
	require.Equal(t, 16, version/10000)

	managedUpTestExec(t, source, `INSERT INTO kaname.operations (id,description)
		VALUES ($1,'synthetic interrupted transfer')`, transferTestWork)
	sourcePool, err := pgxpool.New(ctx, dsn)
	require.NoError(t, err)
	t.Cleanup(sourcePool.Close)
	repo, err := pg.NewOperationRepo(sourcePool, shared.NewTerminalRefusalRepo(operations.NewRepo(sourcePool, "kaname")))
	require.NoError(t, err)
	claimed, err := repo.NewOperationExecution(transferTestWork).ClaimForExecution(ctx, transferTestWork)
	require.NoError(t, err)
	require.True(t, claimed)
	sourcePool.Close()
	active := readOperationTransferTestSnapshot(t, ctx, source)

	// The successor must replay both seal commits from a backup taken before
	// either transaction.
	operationTransferTestExec(t, ctx, postgres, "create the physical base backup", `
		pg_basebackup --host=/tmp/operation-transfer --port=5432 --username=postgres \
			--pgdata=/tmp/operation-transfer/full --wal-method=stream --checkpoint=fast
	`)

	originalReview, err := transfer(t, dsn, "inspect-source")
	require.NoError(t, err)
	versions, err := operationWriterVersions(migrations.FS)
	require.NoError(t, err)
	tx, state, receipt, err := beginOperationTransfer(ctx, source, versions, binding, seal, false, false)
	require.NoError(t, err)
	defer tx.Rollback(ctx)
	require.Nil(t, receipt)
	require.NoError(t, validateOperationTransferSource(state, receipt, seal))
	_, err = operationTransferReview("source", seal, state, nil, originalReview, false)
	require.NoError(t, err)

	// Discard the acknowledgement at the transaction boundary after a real
	// durable COMMIT. The error prevents the separate WAL boundary transaction.
	interrupted := &operationTransferLostCommitReply{Tx: tx}
	require.ErrorContains(t, sealOperationTransfer(ctx, interrupted, state, seal), "source seal commit was not confirmed")
	require.True(t, interrupted.committed, "the fault must occur after the first commit")

	var firstCommitFlush string
	require.NoError(t, source.QueryRow(ctx, "SELECT pg_current_wal_flush_lsn()::text").Scan(&firstCommitFlush))
	sealed := readOperationTransferTestSnapshot(t, ctx, source)
	require.True(t, active.operation == sealed.operation, "the first seal changed the queued operation or its lease")
	require.True(t, active.ledger == sealed.ledger && active.schema == sealed.schema)
	require.True(t, active.receipt != sealed.receipt && active.protocol != sealed.protocol)

	// Keep the whole receipt apart from the two fields recorded at the WAL boundary.
	const receiptDetails = `SELECT (to_jsonb(r)-'flush_lsn'-'boundary_started_at')::text,
		(SELECT count(*) FROM ONLY kaname.operations)
		FROM ONLY kaname_reconcile.operation_transfer_receipt r WHERE r.seal=$1`
	var preservedReceipt string
	var operationCount int
	require.NoError(t, source.QueryRow(ctx, receiptDetails, seal).Scan(&preservedReceipt, &operationCount))
	require.Equal(t, 1, operationCount)
	var boundaryPending bool
	require.NoError(t, source.QueryRow(ctx, `SELECT flush_lsn IS NULL AND boundary_started_at IS NULL
		AND source_started_at=$2 FROM ONLY kaname_reconcile.operation_transfer_receipt WHERE seal=$1`,
		seal, state.live.StartedAt).Scan(&boundaryPending))
	require.True(t, boundaryPending, "the first seal must preserve the original start without recording the WAL boundary")

	const continuity = "--confirm-source-continuity"
	assertPendingStatus := func(t *testing.T) {
		t.Helper()
		out, err := transfer(t, dsn, "status")
		require.NoError(t, err)
		require.Equal(t, "sealed awaiting-wal-boundary", out)
	}
	t.Run("status-before-restart", assertPendingStatus)
	var legacyHidden bool
	require.NoError(t, source.QueryRow(ctx, `SELECT live_seal IS NULL FROM kaname.operation_execution_instance`).Scan(&legacyHidden))
	require.True(t, legacyHidden, "isolated recovery cannot advertise a live switchover")
	t.Run("continuity-requires-restart", func(t *testing.T) {
		reject(t, "inspect-source", errOperationTransferState, continuity)
	})
	require.True(t, sealed == readOperationTransferTestSnapshot(t, ctx, source))
	require.NoError(t, source.Close(ctx))

	operationTransferTestExec(t, ctx, postgres, "restart the original primary", `
		cd /tmp/operation-transfer
		pg_ctl --pgdata=source --mode=fast --timeout=20 --wait stop
		pg_ctl --pgdata=source --log=source.log --options="-p 5432" --timeout=30 --wait start
	`)
	restarted := managedUpTestConn(t, dsn)
	var sameSource bool
	var restartedAt time.Time
	require.NoError(t, restarted.QueryRow(ctx, `SELECT pg_postmaster_start_time(),
		NOT pg_is_in_recovery() AND system_identifier::text=$1
		AND pg_postmaster_start_time()<>$2 AND i.primary_timeline=$3
		AND host(inet_server_addr())=$4 AND inet_server_port()=$5
		FROM pg_control_system() CROSS JOIN kaname.operation_execution_instance i`,
		systemID, state.live.StartedAt, state.live.Timeline, state.live.Address, int(state.live.Port)).Scan(&restartedAt, &sameSource))
	require.True(t, sameSource, "the postmaster must restart on the original cluster, timeline and TCP endpoint")
	require.True(t, sealed == readOperationTransferTestSnapshot(t, ctx, restarted))
	requireOperationTransferAdmissionClosed(t, ctx, restarted)

	t.Run("status-after-restart", assertPendingStatus)
	t.Run("inspect-requires-continuity", func(t *testing.T) {
		reject(t, "inspect-source", errOperationTransferState)
	})
	t.Run("seal-rejects-stale-review", func(t *testing.T) {
		reject(t, "seal", errOperationTransferReview, "--review", originalReview, "--writers-isolated", continuity)
	})
	recoveryReview, err := transfer(t, dsn, "inspect-source", continuity)
	require.NoError(t, err)
	_, digest, issued := strings.Cut(recoveryReview, ".")
	require.True(t, issued && managedUpDigest(digest) && recoveryReview != originalReview)
	t.Run("seal-requires-continuity", func(t *testing.T) {
		reject(t, "seal", errOperationTransferState, "--review", recoveryReview, "--writers-isolated")
	})
	require.True(t, sealed == readOperationTransferTestSnapshot(t, ctx, restarted), "status, review or refusal changed the partial seal")

	// Both checks need the actual boundary, including when selected separately.
	recoveredSeal, err := transfer(t, dsn, "seal", "--review", recoveryReview, "--writers-isolated", continuity)
	require.NoError(t, err)
	var boundary, boundaryCommitFlush string
	var sourceStartedAt, boundaryStartedAt time.Time
	var durable bool
	require.NoError(t, restarted.QueryRow(ctx, `SELECT flush_lsn::text, pg_current_wal_flush_lsn()::text,
		source_started_at, boundary_started_at,
		flush_lsn >= $2::pg_lsn AND pg_current_wal_flush_lsn() > flush_lsn
		FROM ONLY kaname_reconcile.operation_transfer_receipt WHERE seal=$1`,
		seal, firstCommitFlush).Scan(&boundary, &boundaryCommitFlush, &sourceStartedAt, &boundaryStartedAt, &durable))
	t.Run("seal-records-only-wal-boundary", func(t *testing.T) {
		require.True(t, durable, "recovered boundary must cover the first commit and precede its own recording")
		require.True(t, sourceStartedAt.Equal(state.live.StartedAt), "recovery changed the original source postmaster start")
		require.True(t, boundaryStartedAt.Equal(restartedAt), "the WAL boundary must identify the restarted postmaster")
		require.Equal(t, "sealed "+boundary, recoveredSeal)
		status, err := transfer(t, dsn, "status")
		require.NoError(t, err)
		require.Equal(t, recoveredSeal, status)

		var receiptAfter string
		require.NoError(t, restarted.QueryRow(ctx, receiptDetails, seal).Scan(&receiptAfter, &operationCount))
		require.True(t, preservedReceipt == receiptAfter, "recovery changed receipt fields other than flush_lsn and boundary_started_at")
		require.Equal(t, 1, operationCount)
		recovered := readOperationTransferTestSnapshot(t, ctx, restarted)
		require.True(t, recovered.operation == sealed.operation && recovered.protocol == sealed.protocol,
			"recovery rewrote the operation or the sealed authority")
		require.True(t, recovered.ledger == sealed.ledger && recovered.schema == sealed.schema)
		requireOperationTransferAdmissionClosed(t, ctx, restarted)
	})

	t.Run("restarted-source-has-no-predecessor", func(t *testing.T) {
		require.NotEmpty(t, boundary)
		require.NotEmpty(t, boundaryCommitFlush)
		recovered := readOperationTransferTestSnapshot(t, ctx, restarted)
		managedUpTestExec(t, restarted, "SELECT pg_switch_wal()")
		operationTransferTestExec(t, ctx, postgres, "start the physical successor", `
			cd /tmp/operation-transfer
			cat >> full/postgresql.auto.conf <<'CONF'
archive_mode = off
restore_command = 'cp /tmp/operation-transfer/archive/%f "%p"'
recovery_target_timeline = 'current'
wal_retrieve_retry_interval = '250ms'
CONF
			touch full/standby.signal
			pg_ctl --pgdata=full --log=full.log --options="-p 5434" --timeout=30 --wait start
		`)
		targetDSN := operationTransferTestDSN(t, ctx, postgres, "5434/tcp", "postgres")
		target := managedUpTestConn(t, targetDSN)
		require.Eventually(t, func() bool {
			var replayed bool
			err := target.QueryRow(ctx, `SELECT pg_is_in_recovery() AND system_identifier::text=$1
				AND pg_last_wal_replay_lsn() >= $2::pg_lsn
				AND EXISTS (SELECT FROM ONLY kaname_reconcile.operation_transfer_receipt
					WHERE seal=$3 AND flush_lsn=$4::pg_lsn AND boundary_started_at=$5 AND target_timeline IS NULL)
				FROM pg_control_system()`, systemID, boundaryCommitFlush, seal, boundary, restartedAt).Scan(&replayed)
			return err == nil && replayed
		}, 20*time.Second, 100*time.Millisecond, "successor must replay the recovered boundary commit")
		require.True(t, recovered == readOperationTransferTestSnapshot(t, ctx, target), "standby differs from the recovered source")
		out, err := transfer(t, targetDSN, "verify-standby")
		require.NoError(t, err)
		require.Equal(t, "replayed "+boundary, out)

		operationTransferTestExec(t, ctx, postgres, "fence the restarted primary", `
			pg_ctl --pgdata=/tmp/operation-transfer/source --mode=fast --timeout=20 --wait stop
		`)
		var requested bool
		require.NoError(t, target.QueryRow(ctx, "SELECT pg_promote(wait => false)").Scan(&requested))
		require.True(t, requested)
		require.Eventually(t, func() bool {
			var writable bool
			err := target.QueryRow(ctx, "SELECT NOT pg_is_in_recovery() AND current_setting('transaction_read_only')='off'").Scan(&writable)
			return err == nil && writable
		}, 15*time.Second, 100*time.Millisecond, "the physical successor must leave recovery")
		requireOperationTransferAdmissionClosed(t, ctx, target)
		review, err := transfer(t, targetDSN, "inspect-target")
		require.NoError(t, err)
		out, err = transfer(t, targetDSN, "activate", "--review", review, "--old-primary-fenced")
		require.NoError(t, err)
		require.Equal(t, "activated", out)

		// Read back the candidate under the predecessor conditions other than
		// the boundary writer's start. The actual transfer must be the only
		// candidate and still identify the original source at the seal.
		var candidateCount int
		var candidateReceipt, candidateBoundary string
		var candidateSourceAt, candidateBoundaryAt time.Time
		require.NoError(t, target.QueryRow(ctx, `SELECT count(*) OVER (),
			(to_jsonb(r)-'flush_lsn'-'boundary_started_at'
				|| '{"target_timeline":null,"target_started_at":null}'::jsonb)::text,
			r.flush_lsn::text, r.source_started_at, r.boundary_started_at
			FROM ONLY kaname_reconcile.operation_transfer_receipt r
			JOIN ONLY kaname.delivery_protocol p ON p.singleton AND p.leased AND NOT p.pending
				AND NOT p.response_review_pending AND p.operation_seal IS NULL
				AND p.operation_approved_epoch=p.operation_epoch AND p.operation_instance=r.instance_id
				AND p.operation_epoch=r.operation_epoch AND p.operation_attachment COLLATE "C"=r.attachment
				AND p.generation=r.generation AND p.operation_timeline COLLATE "C"=r.target_timeline
			JOIN pg_database d ON d.datname=current_database()
				AND r.database_name=d.datname AND r.database_oid=d.oid AND r.owner_oid=d.datdba
			CROSS JOIN kaname.operation_execution_instance i
			WHERE r.restore_kind IS NULL AND r.flush_lsn IS NOT NULL
				AND r.instance_id=i.instance_id AND r.target_timeline COLLATE "C"=i.primary_timeline
				AND r.source_timeline COLLATE "C"<r.target_timeline AND r.target_started_at=pg_postmaster_start_time()`).
			Scan(&candidateCount, &candidateReceipt, &candidateBoundary, &candidateSourceAt, &candidateBoundaryAt))
		require.Equal(t, 1, candidateCount, "the completed transfer must be the sole predecessor candidate")
		require.True(t, preservedReceipt == candidateReceipt, "activation changed fields from the original source receipt")
		require.Equal(t, boundary, candidateBoundary)
		require.True(t, candidateSourceAt.Equal(state.live.StartedAt))
		require.True(t, candidateBoundaryAt.Equal(restartedAt))
		require.False(t, candidateSourceAt.Equal(candidateBoundaryAt), "the seal and boundary must come from different postmasters")

		var previousWriter *string
		require.NoError(t, target.QueryRow(ctx, "SELECT previous_writer FROM kaname.operation_execution_instance").Scan(&previousWriter))
		require.Nil(t, previousWriter, "the restarted source must not attest continuity for the previous writer")
		activated := readOperationTransferTestSnapshot(t, ctx, target)
		require.True(t, activated.operation == active.operation, "activation changed the original operation or its lease")
		require.True(t, activated.ledger == active.ledger && activated.schema == active.schema)

		var admitted string
		require.NoError(t, target.QueryRow(ctx, `INSERT INTO kaname.operations (id,description)
			VALUES ('after-restarted-transfer','synthetic admission') RETURNING id`).Scan(&admitted))
		require.Equal(t, "after-restarted-transfer", admitted)
	})
}
