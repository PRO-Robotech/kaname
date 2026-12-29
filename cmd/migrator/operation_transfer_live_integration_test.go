// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"io"
	"net"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
	rpcstatus "google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/wrapperspb"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/migrations"
	kanamerepo "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/testsupport/iamtemplate"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

const liveTransferHeartbeatID = "live-transfer-heartbeat"

func TestOperationWriterLiveTransferPostgreSQL(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: synchronous PostgreSQL switchover")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Minute)
	defer cancel()
	clearAddressEnv(t)

	sourceNode, selectedNode, otherNode := startLiveTransferTestCluster(t, ctx)
	cli := func(ctx context.Context, dsn string, args ...string) (string, error) {
		cmd := newRootCmd(migrations.FS)
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetErr(io.Discard)
		cmd.SetArgs(append(args, "--dsn", dsn))
		err := cmd.ExecuteContext(ctx)
		return strings.TrimSpace(out.String()), err
	}
	binding := strings.Repeat("a", 64)
	prepare := iamtemplate.WithOperationProtocol(func(ctx context.Context, dsn string) error {
		_, err := cli(ctx, dsn, "up")
		require.NoError(t, err)
		review, err := cli(ctx, dsn, "operation-writer", "inspect", "--binding", binding)
		require.NoError(t, err)
		out, err := cli(ctx, dsn, "operation-writer", "attach", "--binding", binding, "--review", review)
		require.NoError(t, err)
		require.Equal(t, "attached", out)
		return nil
	})
	require.NoError(t, prepare(ctx, sourceNode.dsn))
	source := managedUpTestConn(t, sourceNode.dsn)
	var systemID, sourceTimeline, instance, epoch string
	var major int
	require.NoError(t, source.QueryRow(ctx, `SELECT current_setting('server_version_num')::int / 10000,
		system_identifier::text,p.operation_timeline,p.operation_instance::text,p.operation_epoch::text,p.operation_attachment
		FROM pg_control_system() CROSS JOIN ONLY kaname.delivery_protocol p WHERE p.singleton`).
		Scan(&major, &systemID, &sourceTimeline, &instance, &epoch, &binding))
	require.Equal(t, 16, major)
	managedUpTestExec(t, source, `CREATE ROLE transfer_runtime LOGIN NOINHERIT PASSWORD 'isolated-operation-transfer-fixture';
		SELECT kaname.authority_protocol_grant_runtime('transfer_runtime'::regrole);
		-- This login was enrolled after migration. Use the same account
		-- admission gate as the runtime bootstrap for owner cancellation.
		GRANT EXECUTE ON FUNCTION kaname.operation_hold_active_account(text,uuid) TO transfer_runtime;
		CREATE TABLE kaname.live_transfer_test_facts (
			operation_id text NOT NULL, kind text NOT NULL, PRIMARY KEY (operation_id,kind)
		);
		GRANT INSERT ON kaname.live_transfer_test_facts TO transfer_runtime`)
	seedLiveTransferCommitFixtures(t, ctx, source)

	transferCommand := func(ctx context.Context, dsn, step string, args ...string) (string, error) {
		return cli(ctx, dsn, append([]string{"operation-writer", "transfer", "live", step,
			"--binding", binding, "--seal", transferTestSeal}, args...)...)
	}
	transfer := func(dsn, step string, args ...string) (string, error) {
		return transferCommand(ctx, dsn, step, args...)
	}
	confirm := func(dsn, step string, args ...string) string {
		t.Helper()
		out, err := transfer(dsn, step, args...)
		require.NoError(t, err, "%s", step)
		require.True(t, out != "", "%s returned no result", step)
		return out
	}
	reject := func(dsn, step string, want error, args ...string) {
		t.Helper()
		out, err := transfer(dsn, step, args...)
		require.ErrorIs(t, err, want, "%s", step)
		require.True(t, out == "", "%s returned a result on refusal", step)
	}

	targetSync := liveTransferSynchronousNames(sourceNode, otherNode)
	selectedNode.configure(t, ctx, sourceNode.name, targetSync)
	selectedNode.backup(t, ctx, sourceNode.name)
	otherNode.configure(t, ctx, sourceNode.name, "")
	otherNode.backup(t, ctx, sourceNode.name)
	selected := managedUpTestConn(t, selectedNode.dsn)
	other := managedUpTestConn(t, otherNode.dsn)
	sourceSync := liveTransferSynchronousNames(selectedNode, otherNode)
	sourceNode.configure(t, ctx, "", sourceSync)
	sourceNode.reload(t, ctx)
	requireLiveTransferSynchronous(t, ctx, source, sourceSync, selectedNode, otherNode)

	// Retain the same worker and its cached authority across TCP reconnects.
	// Only a deliberate reset after promotion changes the endpoint it dials.
	workerConfig, err := pgxpool.ParseConfig(sourceNode.runtimeDSN)
	require.NoError(t, err)
	heartbeatTrace := &liveTransferHeartbeatTrace{
		started: make(chan struct{}), sealed: make(chan struct{}), result: make(chan error, 1),
		interrupted: make(chan struct{}, 1),
	}
	workerConfig.ConnConfig.Tracer = heartbeatTrace
	targetConfig, err := pgxpool.ParseConfig(selectedNode.runtimeDSN)
	require.NoError(t, err)
	targetAddress := net.JoinHostPort(targetConfig.ConnConfig.Host, strconv.Itoa(int(targetConfig.ConnConfig.Port)))
	var useSelected atomic.Bool
	dial := workerConfig.ConnConfig.DialFunc
	workerConfig.ConnConfig.DialFunc = func(ctx context.Context, network, address string) (net.Conn, error) {
		if useSelected.Load() {
			address = targetAddress
		}
		conn, err := dial(ctx, network, address)
		heartbeatTrace.observeInterruption(err)
		return conn, err
	}
	workerPool, err := pgxpool.NewWithConfig(ctx, workerConfig)
	require.NoError(t, err)
	t.Cleanup(workerPool.Close)
	requireLiveTransferRuntime(t, ctx, workerPool, sourceNode.address, false)
	worker := liveTransferTestRepo(t, workerPool)
	metadata, err := anypb.New(&iamv1.BlockUserMetadata{UserId: "synthetic-live-transfer-user"})
	require.NoError(t, err)
	reply, err := anypb.New(wrapperspb.String("synthetic committed receipt"))
	require.NoError(t, err)
	admit := func(id string) {
		t.Helper()
		now := time.Now()
		require.NoError(t, worker.Create(ctx, operations.Operation{
			ID: id, Description: "synthetic synchronous transfer", Principal: operations.SystemPrincipal(),
			CreatedAt: now, ModifiedAt: now, Metadata: metadata,
		}))
	}
	commitChecks := newLiveTransferCommitChecks(t, ctx, source, workerPool, worker,
		workerConfig, targetAddress, selectedNode.address)

	// Transfer an already expired attempt as well as a live one. Let the
	// server's real lease run out without changing the row or the clock.
	const expiredID = "live-transfer-expired"
	admit(expiredID)
	expiredAttempt := worker.NewOperationExecution(expiredID)
	owned, err := expiredAttempt.ClaimForExecution(ctx, expiredID)
	require.NoError(t, err)
	require.True(t, owned)

	// Both transactions commit identical classes of synthetic business
	// facts and a typed response. Only the first caller sees COMMIT succeed.
	const confirmed, lost = "live-transfer-confirmed", "live-transfer-no-reply"
	lostReply, err := anypb.New(wrapperspb.String("synthetic result without a commit reply"))
	require.NoError(t, err)
	record := func(id string, response *anypb.Any, loseReply bool) context.Context {
		t.Helper()
		admit(id)
		receiptCtx, stop, err := shared.StartOperation(ctx, worker, id)
		require.NoError(t, err)
		defer stop()
		write, err := workerPool.Begin(ctx)
		require.NoError(t, err)
		defer write.Rollback(ctx)
		_, err = write.Exec(ctx, `INSERT INTO kaname.live_transfer_test_facts (operation_id,kind)
			VALUES ($1,'effect'),($1,'audit'),($1,'outbox')`, id)
		require.NoError(t, err)
		require.NoError(t, shared.RecordOperationResult(receiptCtx, write, metadata, response))
		if loseReply {
			interrupted := &operationTransferLostCommitReply{Tx: write}
			require.ErrorIs(t, interrupted.Commit(ctx), io.ErrUnexpectedEOF)
			require.True(t, interrupted.committed)
		} else {
			require.NoError(t, write.Commit(ctx))
		}
		return receiptCtx
	}
	receiptCtx := record(confirmed, reply, false)
	require.NoError(t, shared.ConfirmOperationResult(receiptCtx, metadata, reply))
	requireLiveTransferKnownResult(t, ctx, source, confirmed, reply)
	lostCtx := record(lost, lostReply, true)
	waitLiveTransferTest(t, ctx, 32*time.Second, "the first lease must expire before the source is sealed", func(ctx context.Context) bool {
		var expired bool
		err := source.QueryRow(ctx, `SELECT NOT done AND execution_due_at<=clock_timestamp()
			FROM ONLY kaname.operations WHERE id=$1`, expiredID).Scan(&expired)
		return err == nil && expired
	})
	commitChecks.startRecovery(t, ctx, source)

	admit(transferTestWork)
	if !t.Run("delivery-drain-retains-expired-claim", func(t *testing.T) {
		managedUpTestExec(t, source, `INSERT INTO kaname.invite_mail_delivery(mail_id,lease_token,lease_until)
			VALUES (1289,gen_random_uuid(),clock_timestamp()-interval '1 second')`)
		readAttempt := func() string {
			var snapshot string
			err := source.QueryRow(ctx, `SELECT jsonb_build_array(d.xmin::text,to_jsonb(d))::text
				FROM ONLY kaname.invite_mail_delivery d WHERE mail_id=1289`).Scan(&snapshot)
			require.NoError(t, err)
			return snapshot
		}
		beforeClaim := readAttempt()
		before := readOperationTransferTestSnapshot(t, ctx, source)
		review, err := transfer(sourceNode.dsn, "inspect-source")
		require.NoError(t, err)
		out, err := transfer(sourceNode.dsn, "seal", "--review", review, "--confirm-planned-switchover")
		require.ErrorIs(t, err, errTransferDeliveryInFlight)
		require.Empty(t, out)
		checkLiveTransferClaimGateReleased(t, ctx, workerPool)
		require.True(t, before == readOperationTransferTestSnapshot(t, ctx, source))
		require.True(t, beforeClaim == readAttempt(), "expired claim must remain intact")
		tag, err := source.Exec(ctx, `DELETE FROM kaname.invite_mail_delivery
			WHERE mail_id=1289 AND lease_token IS NOT NULL AND lease_until<=clock_timestamp()`)
		require.NoError(t, err)
		require.EqualValues(t, 1, tag.RowsAffected())
	}) {
		t.FailNow()
	}
	if !t.Run("delivery-drain-refuses-late-idle", func(t *testing.T) {
		checkTransferLateIdle(t, ctx, source, workerPool)
	}) {
		t.FailNow()
	}
	if !t.Run("delivery-drain-bounds-slow-poll", func(t *testing.T) {
		checkTransferSlowIdle(t, ctx, source, workerPool)
	}) {
		t.FailNow()
	}
	if !t.Run("delivery-seal-refuses-legacy-claim-after-drain", func(t *testing.T) {
		const event = "evt_00000000000000000000001290"
		managedUpTestExec(t, source, `INSERT INTO kaname.audit_outbox(id,event_type,event_payload)
			VALUES ($1,'iam.user.updated','{}')`, event)
		before := readOperationTransferTestSnapshot(t, ctx, source)
		versions, err := operationWriterVersions(migrations.FS)
		require.NoError(t, err)
		var seal pgtype.UUID
		require.NoError(t, seal.Scan(transferTestSeal))

		tx, err := source.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted, AccessMode: pgx.ReadWrite})
		require.NoError(t, err)
		defer tx.Rollback(ctx)
		require.NoError(t, drainOperationDeliveries(ctx, tx))
		open, err := liveTransferMayClaim(ctx, workerPool)
		require.NoError(t, err)
		require.False(t, open, "new workers must be fenced after the successful drain")

		// The previous worker still takes the delivery protocol and generation
		// fence, but has no claim gate. Commit before the owner locks the queues.
		var legacyAttempt string
		require.NoError(t, pgx.BeginFunc(ctx, workerPool, func(claim pgx.Tx) error {
			if _, err := claim.Exec(ctx, "SET LOCAL lock_timeout='1s'"); err != nil {
				return err
			}
			var generation string
			if err := claim.QueryRow(ctx, `WITH protocol AS MATERIALIZED (
				SELECT generation FROM kaname.delivery_protocol WHERE singleton AND leased FOR SHARE
			) SELECT kaname.mark_delivery_fence_generation_v1(generation,'audit') FROM protocol`).Scan(&generation); err != nil {
				return err
			}
			return claim.QueryRow(ctx, `INSERT INTO kaname.audit_delivery AS d(event_id,generation,lease_token,lease_until)
				SELECT id,$2::text::uuid,gen_random_uuid(),clock_timestamp()+interval '30 seconds'
				FROM kaname.audit_outbox WHERE id=$1 AND sent_at IS NULL AND status='pending'
				FOR UPDATE NOWAIT RETURNING to_jsonb(d)::text`, event, generation).Scan(&legacyAttempt)
		}))

		state, receipt, err := loadOperationTransfer(ctx, tx, versions, binding, seal, false, false, transferLive)
		require.NoError(t, err)
		require.Nil(t, receipt)
		require.NoError(t, validateOperationLiveSource(state, receipt, seal))
		err = sealOperationTransferWithMode(ctx, tx, state, seal, true)
		require.ErrorIs(t, err, errTransferDeliveryInFlight)
		require.ErrorIs(t, refuseTransferDrain(ctx, tx, err), errTransferDeliveryInFlight)
		checkLiveTransferClaimGateReleased(t, ctx, workerPool)

		var preservedAttempt string
		require.NoError(t, source.QueryRow(ctx, `SELECT to_jsonb(d)::text
			FROM ONLY kaname.audit_delivery d WHERE event_id=$1`, event).Scan(&preservedAttempt))
		require.Equal(t, legacyAttempt, preservedAttempt)
		require.Equal(t, before, readOperationTransferTestSnapshot(t, ctx, source), "refusal must leave the seal receipt and source authority unchanged")
		managedUpTestExec(t, source, `DELETE FROM ONLY kaname.audit_delivery WHERE event_id=$1`, event)
		managedUpTestExec(t, source, `DELETE FROM ONLY kaname.audit_outbox WHERE id=$1`, event)
	}) {
		t.FailNow()
	}
	attempt := worker.NewOperationExecution(transferTestWork)
	sourceReview := confirm(sourceNode.dsn, "inspect-source")
	admit(liveTransferHeartbeatID)
	heartbeatCtx, stopHeartbeat, err := shared.StartOperation(ctx, worker, liveTransferHeartbeatID)
	require.NoError(t, err)
	defer stopHeartbeat()
	originalHeartbeat := readLiveTransferTestLease(t, ctx, source, liveTransferHeartbeatID)
	heartbeatTick, releaseTick := context.WithTimeout(ctx, 12*time.Second)
	defer releaseTick()
	select {
	case <-heartbeatTrace.started:
	case <-heartbeatTick.Done():
		t.Fatal("the real heartbeat did not reach its first tick")
	}
	releaseTick()

	claimed, err := attempt.ClaimForExecution(ctx, transferTestWork)
	require.NoError(t, err)
	require.True(t, claimed)
	originalLease := readLiveTransferTestLease(t, ctx, source, transferTestWork)

	confirmAudit := holdLiveTransferAudit(t, ctx, source, workerPool)
	sealProof, sealPosition := liveTransferTestSourceProof(t, confirm(sourceNode.dsn, "seal",
		"--review", sourceReview, "--confirm-planned-switchover"))
	close(heartbeatTrace.sealed)
	confirmAudit()
	select {
	case err := <-heartbeatTrace.result:
		require.NoError(t, err, "the first heartbeat must observe the sealed source before it stops")
	case <-time.After(4 * time.Second):
		t.Fatal("the sealed source did not reply to the first heartbeat")
	}
	require.Equal(t, originalHeartbeat, readLiveTransferTestLease(t, ctx, source, liveTransferHeartbeatID))
	writeHeartbeatResult := func() error {
		write, err := workerPool.Begin(heartbeatCtx)
		if err != nil {
			return err
		}
		defer write.Rollback(ctx)
		_, err = write.Exec(heartbeatCtx, `INSERT INTO kaname.live_transfer_test_facts (operation_id,kind)
			VALUES ($1,'effect'),($1,'audit'),($1,'outbox')`, liveTransferHeartbeatID)
		if err != nil {
			return err
		}
		if err := shared.RecordOperationResult(heartbeatCtx, write, metadata, reply); err != nil {
			return err
		}
		return write.Commit(heartbeatCtx)
	}
	require.ErrorIs(t, writeHeartbeatResult(), kanamerepo.ErrSourceUnconfirmed,
		"waiting for the transfer cannot license the effect on the sealed source")
	var noHeartbeatFacts bool
	require.NoError(t, source.QueryRow(ctx, `SELECT NOT EXISTS (
		SELECT FROM kaname.live_transfer_test_facts WHERE operation_id=$1)`, liveTransferHeartbeatID).Scan(&noHeartbeatFacts))
	require.True(t, noHeartbeatFacts)

	_, statusPosition := liveTransferTestSourceProof(t, confirm(sourceNode.dsn, "status"))
	var sealedOK bool
	require.NoError(t, source.QueryRow(ctx, `SELECT
		r.live_switchover AND r.source_address=host(inet_server_addr()) AND r.source_port=inet_server_port()
		AND r.source_timeline=$2 AND r.source_started_at=pg_postmaster_start_time()
		AND r.boundary_started_at=r.source_started_at
		AND r.instance_id=p.operation_instance AND r.operation_epoch=p.operation_epoch
		AND r.flush_lsn < $3::text::pg_lsn AND $3::text::pg_lsn <= $4::text::pg_lsn
		AND r.target_timeline IS NULL AND r.target_started_at IS NULL
		AND p.operation_seal=r.seal AND NOT p.leased AND NOT p.pending AND p.response_review_pending
		AND p.operation_approved_epoch IS NULL
		FROM ONLY kaname.delivery_protocol p CROSS JOIN ONLY kaname_reconcile.operation_transfer_receipt r
		WHERE p.singleton AND r.seal=$1`, transferTestSeal, sourceTimeline, sealPosition, statusPosition).Scan(&sealedOK))
	require.True(t, sealedOK, "seal and status must observe the durable receipt and a post-commit WAL position")
	requireOperationTransferAdmissionClosed(t, ctx, source)
	claimed, err = attempt.ClaimForExecution(ctx, transferTestWork)
	require.NoError(t, err)
	require.False(t, claimed)
	sealed := readOperationTransferTestSnapshot(t, ctx, source)

	verify := func(node liveTransferTestNode, replica *pgx.Conn) string {
		t.Helper()
		requireLiveTransferReplay(t, ctx, replica, node, systemID, sealPosition)
		require.True(t, sealed == readOperationTransferTestSnapshot(t, ctx, replica),
			"%s did not replay the same receipt, protocol and live operation", node.name)
		requireLiveTransferKnownResult(t, ctx, replica, confirmed, reply)
		requireLiveTransferKnownResult(t, ctx, replica, lost, lostReply)
		parts := strings.Fields(confirm(node.dsn, "verify-standby", "--source-proof", sealProof))
		require.True(t, len(parts) == 3 && parts[0] == "replayed", "unexpected format of standby evidence")
		var replayOK bool
		require.NoError(t, replica.QueryRow(ctx, `SELECT pg_is_in_recovery()
			AND pg_last_wal_replay_lsn() >= $1::text::pg_lsn AND $1::text::pg_lsn >= $2::text::pg_lsn`,
			parts[1], sealPosition).Scan(&replayOK))
		require.True(t, replayOK, "CLI evidence must report an applied WAL position")
		return parts[2]
	}
	selectedProof := verify(selectedNode, selected)
	otherProof := verify(otherNode, other)
	require.True(t, selectedProof != otherProof)
	proofs := []string{"--source-proof", sealProof, "--selected-standby-proof", selectedProof, "--other-standby-proof", otherProof}
	out, err := transfer(selectedNode.dsn, "inspect-target", proofs...)
	// A read-only inspection can open a snapshot on a standby, but must
	// reject it as a candidate before producing a successor review.
	require.ErrorIs(t, err, errOperationTransferOwner)
	require.True(t, out == "", "a standby cannot be inspected as the successor")

	heartbeatTrace.observeBreak.Store(true)
	sourceNode.exec(t, ctx, "stop original primary before promotion", `
		pg_ctl --pgdata=data --mode=fast --timeout=10 --wait stop
		test ! -e data/postmaster.pid
	`)
	stopped, err := pgx.Connect(ctx, sourceNode.dsn)
	if err == nil {
		_ = stopped.Close(ctx)
		t.Fatal("the original primary still accepted connections before promotion")
	}
	select {
	case <-heartbeatTrace.interrupted:
	case <-time.After(5 * time.Second):
		t.Fatal("the waiting heartbeat did not observe the loss of its source connection")
	}
	var promoted bool
	require.NoError(t, selected.QueryRow(ctx, `SELECT pg_promote(wait=>true,wait_seconds=>10)`).Scan(&promoted))
	require.True(t, promoted)
	var targetTimeline string
	var successorOK bool
	require.NoError(t, selected.QueryRow(ctx, `SELECT i.primary_timeline,
		NOT pg_is_in_recovery() AND current_setting('transaction_read_only')='off'
		AND system_identifier::text=$1 AND host(inet_server_addr())=$2
		AND p.operation_timeline=$3 AND p.operation_instance=i.instance_id
		AND pg_last_wal_replay_lsn() >= $4::text::pg_lsn
		FROM ONLY kaname.delivery_protocol p CROSS JOIN kaname.operation_execution_instance i
		CROSS JOIN pg_control_system() WHERE p.singleton`,
		systemID, selectedNode.address, sourceTimeline, sealPosition).Scan(&targetTimeline, &successorOK))
	require.True(t, successorOK)
	require.Greater(t, targetTimeline, sourceTimeline)
	require.True(t, sealed == readOperationTransferTestSnapshot(t, ctx, selected))
	requireOperationTransferAdmissionClosed(t, ctx, selected)
	reject(selectedNode.dsn, "verify-standby", errOperationTransferOwner, "--source-proof", sealProof)

	// Restore two synchronous followers before making the owner assertions.
	// Rewind uses the stopped data directory with the original system ID.
	otherNode.configure(t, ctx, selectedNode.name, "")
	otherNode.reload(t, ctx)
	_, err = selected.Exec(ctx, "CHECKPOINT")
	require.NoError(t, err)
	sourceNode.configure(t, ctx, selectedNode.name, "")
	sourceNode.exec(t, ctx, "rewind and rejoin original primary as a replica", `
		PGPASSWORD="$3" pg_rewind --target-pgdata=data \
			--source-server="host=$1 port=5432 user=postgres dbname=$2 sslmode=disable connect_timeout=2"
		touch data/standby.signal
		pg_ctl --pgdata=data --log=postgres.log --timeout=10 --wait start
	`, selectedNode.name, transferTestDatabase, transferTestPassword)
	rejoined := managedUpTestConn(t, sourceNode.dsn)
	requireLiveTransferSynchronous(t, ctx, selected, targetSync, sourceNode, otherNode)
	requireLiveTransferReplay(t, ctx, rejoined, sourceNode, systemID, sealPosition)
	requireLiveTransferReplay(t, ctx, other, otherNode, systemID, sealPosition)
	require.True(t, sealed == readOperationTransferTestSnapshot(t, ctx, rejoined))

	workerPool.Reset()
	requireLiveTransferRuntime(t, ctx, workerPool, sourceNode.address, true)
	claimed, err = attempt.ClaimForExecution(ctx, transferTestWork)
	var readOnly *pgconn.PgError
	require.ErrorAs(t, err, &readOnly)
	require.Equal(t, "25006", readOnly.Code)
	require.False(t, claimed)
	useSelected.Store(true)
	workerPool.Reset()
	requireLiveTransferRuntime(t, ctx, workerPool, selectedNode.address, false)
	claimed, err = attempt.ClaimForExecution(ctx, transferTestWork)
	require.NoError(t, err)
	require.False(t, claimed, "the promoted primary must remain sealed before activation")
	require.ErrorIs(t, writeHeartbeatResult(), kanamerepo.ErrSourceUnconfirmed,
		"the promoted primary must also refuse the original worker's effect before activation")
	commitChecks.requireClosed(t, ctx, selected, worker)
	reject(sourceNode.dsn, "status", errOperationTransferOwner)
	reject(selectedNode.runtimeDSN, "inspect-target", errOperationTransferOwner, proofs...)

	activateLiveTransferWithWaiters(t, ctx, selected, selectedNode.dsn, func() string {
		review := confirm(selectedNode.dsn, "inspect-target", proofs...)
		require.True(t, review != sourceReview, "source and target reviews must differ")
		return review
	}, func(ctx context.Context, review string) (string, error) {
		return transferCommand(ctx, selectedNode.dsn, "activate", append(proofs, "--review", review,
			"--confirm-source-fenced-and-rejoined", "--confirm-sole-successor")...)
	})
	commitChecks.requireConfirmed(t, ctx, selected)
	require.Equal(t, "activated", confirm(selectedNode.dsn, "status"))
	var activatedOK bool
	require.NoError(t, selected.QueryRow(ctx, `SELECT
		p.leased AND NOT p.pending AND NOT p.response_review_pending AND p.operation_seal IS NULL
		AND p.operation_instance::text=$2 AND p.operation_instance=r.instance_id
		AND p.operation_epoch::text=$3 AND p.operation_epoch=r.operation_epoch AND p.operation_approved_epoch=p.operation_epoch
		AND p.operation_timeline=$4 AND p.operation_timeline=r.target_timeline AND r.target_started_at=pg_postmaster_start_time()
		AND r.source_timeline=$5 AND r.live_switchover AND r.flush_lsn < $6::text::pg_lsn
		FROM ONLY kaname.delivery_protocol p CROSS JOIN ONLY kaname_reconcile.operation_transfer_receipt r
		WHERE p.singleton AND r.seal=$1`, transferTestSeal, instance, epoch, targetTimeline, sourceTimeline, sealPosition).Scan(&activatedOK))
	require.True(t, activatedOK, "activation must preserve the source authority pair and approve it on the new timeline")
	activated := readOperationTransferTestSnapshot(t, ctx, selected)
	require.True(t, activated.operation == sealed.operation && activated.schema == sealed.schema && activated.ledger == sealed.ledger)
	for _, replica := range []*pgx.Conn{rejoined, other} {
		waitLiveTransferTest(t, ctx, 5*time.Second, "standby did not replay the activation receipt", func(ctx context.Context) bool {
			var ready bool
			err := replica.QueryRow(ctx, `SELECT pg_is_in_recovery() AND target_timeline=$2
				FROM ONLY kaname_reconcile.operation_transfer_receipt WHERE seal=$1`, transferTestSeal, targetTimeline).Scan(&ready)
			return err == nil && ready
		})
		require.True(t, activated == readOperationTransferTestSnapshot(t, ctx, replica))
		requireLiveTransferKnownResult(t, ctx, replica, confirmed, reply)
		requireLiveTransferKnownResult(t, ctx, replica, lost, lostReply)
	}
	requireLiveTransferKnownResult(t, ctx, selected, confirmed, reply)
	require.NoError(t, shared.ConfirmOperationResult(receiptCtx, metadata, reply))
	// The first application-level resolution of the lost COMMIT is on
	// the successor, without executing the transaction a second time.
	require.NoError(t, shared.ConfirmOperationResult(lostCtx, metadata, lostReply))
	requireLiveTransferKnownResult(t, ctx, selected, lost, lostReply)

	require.Equal(t, originalHeartbeat, readLiveTransferTestLease(t, ctx, selected, liveTransferHeartbeatID),
		"the interrupted tick must not change the UUIDs or initial deadline")
	require.NoError(t, writeHeartbeatResult(), "the same worker must survive the sealed tick and reconnect")
	require.NoError(t, shared.ConfirmOperationResult(heartbeatCtx, metadata, reply))
	requireLiveTransferKnownResult(t, ctx, selected, liveTransferHeartbeatID, reply)

	var stillLive bool
	require.NoError(t, selected.QueryRow(ctx, `SELECT execution_due_at > clock_timestamp()
		FROM ONLY kaname.operations WHERE id=$1`, transferTestWork).Scan(&stillLive))
	require.True(t, stillLive, "switchover must complete within the existing, unextended attempt lease")
	claimed, err = attempt.ClaimForExecution(ctx, transferTestWork)
	require.NoError(t, err)
	require.True(t, claimed, "the surviving live UUID can still claim its own operation")
	require.True(t, originalLease == readLiveTransferTestLease(t, ctx, selected, transferTestWork), "retry changed token or deadline")
	claimed, err = attempt.ClaimForExecution(ctx, confirmed)
	require.ErrorIs(t, err, kanamerepo.ErrSourceUnconfirmed)
	require.False(t, claimed)

	newPool, err := pgxpool.NewWithConfig(ctx, targetConfig)
	require.NoError(t, err)
	t.Cleanup(newPool.Close)
	recovery := liveTransferTestRepo(t, newPool)
	renewExpired, err := expiredAttempt.RenewExecution(ctx)
	require.NoError(t, err)
	require.False(t, renewExpired)
	recoveredExpired, err := recovery.RecoverOperation(ctx)
	require.NoError(t, err)
	require.Equal(t, pg.OperationRecoveryInterrupted, recoveredExpired.Outcome)
	var closed bool
	require.NoError(t, selected.QueryRow(ctx, `SELECT done AND error_code=$2 AND execution_effect IS NULL
		AND execution_review IS NULL AND NOT EXISTS (SELECT FROM kaname.live_transfer_test_facts WHERE operation_id=$1)
		FROM ONLY kaname.operations WHERE id=$1`, expiredID, int32(codes.Internal)).Scan(&closed))
	require.True(t, closed)
	claimed, err = expiredAttempt.ClaimForExecution(ctx, expiredID)
	require.NoError(t, err)
	require.False(t, claimed)
	require.True(t, originalLease == readLiveTransferTestLease(t, ctx, selected, transferTestWork))
	for _, id := range []string{confirmed, lost, liveTransferHeartbeatID} {
		claimed, err = recovery.NewOperationExecution(id).ClaimForExecution(ctx, id)
		require.NoError(t, err)
		require.False(t, claimed, "a committed receipt must not be replayed")
	}
	claimed, err = recovery.NewOperationExecution(transferTestWork).ClaimForExecution(ctx, transferTestWork)
	require.NoError(t, err)
	require.False(t, claimed, "another UUID cannot take a live lease")
	admit("live-transfer-new-admission")
	commitChecks.requireNewAdmission(t, ctx, selected, worker, instance, epoch)

	waitLiveTransferTest(t, ctx, 32*time.Second, "the preserved attempt did not reach its original deadline", func(ctx context.Context) bool {
		var expired bool
		err := selected.QueryRow(ctx, `SELECT execution_due_at<=clock_timestamp()
			FROM ONLY kaname.operations WHERE id=$1`, transferTestWork).Scan(&expired)
		return err == nil && expired
	})
	renewed, err := attempt.RenewExecution(ctx)
	require.NoError(t, err)
	require.False(t, renewed)
	recovered, err := recovery.RecoverOperation(ctx)
	require.NoError(t, err)
	require.Equal(t, pg.OperationRecoveryInterrupted, recovered.Outcome)
	claimed, err = attempt.ClaimForExecution(ctx, transferTestWork)
	require.NoError(t, err)
	require.False(t, claimed)
	renewed, err = attempt.RenewExecution(ctx)
	require.NoError(t, err)
	require.False(t, renewed)
	effect, err := workerPool.Begin(ctx)
	require.NoError(t, err)
	recordErr := attempt.RecordEffect(ctx, effect)
	require.NoError(t, effect.Rollback(ctx))
	require.ErrorIs(t, recordErr, kanamerepo.ErrSourceUnconfirmed)
	require.ErrorIs(t, attempt.MarkError(ctx, transferTestWork, &rpcstatus.Status{Code: int32(codes.Unavailable)}), operations.ErrAlreadyDone)
	var recoveryOK bool
	require.NoError(t, selected.QueryRow(ctx, `SELECT done AND error_code=$2 AND response_type IS NULL
		AND execution_effect IS NULL AND execution_review IS NULL
		FROM ONLY kaname.operations WHERE id=$1`, transferTestWork, int32(codes.Internal)).Scan(&recoveryOK))
	require.True(t, recoveryOK)
	requireLiveTransferKnownResult(t, ctx, selected, confirmed, reply)
	requireLiveTransferKnownResult(t, ctx, selected, lost, lostReply)
	t.Run("physical-restore-on-promoted-timeline", func(t *testing.T) {
		checkTransferRestoreBoundary(t, ctx, selected)
	})

	// Use the activated primary for a second seal, after exercising the
	// uninterrupted handoff above. Both synchronous followers stay attached.
	const retrySeal = "3f6539ce-3d79-4f84-bada-bc1e712eb22a"
	retryTransfer := func(dsn, step string, args ...string) (string, error) {
		t.Helper()
		return cli(ctx, dsn, append([]string{"operation-writer", "transfer", "live", step,
			"--binding", binding, "--seal", retrySeal}, args...)...)
	}
	retryProof, retryPosition := checkLiveTransferBoundaryRetry(t, ctx, selected, selectedNode.dsn, binding, retrySeal, retryTransfer)
	retried := readOperationTransferTestSnapshot(t, ctx, selected)
	var standbyProofs []string
	for _, standby := range []struct {
		node liveTransferTestNode
		conn *pgx.Conn
	}{{sourceNode, rejoined}, {otherNode, other}} {
		requireLiveTransferReplay(t, ctx, standby.conn, standby.node, systemID, retryPosition)
		require.True(t, retried == readOperationTransferTestSnapshot(t, ctx, standby.conn),
			"%s did not replay the retried seal and its boundary", standby.node.name)
		out, err := retryTransfer(standby.node.dsn, "verify-standby", "--source-proof", retryProof)
		require.NoError(t, err)
		parts := strings.Fields(out)
		require.True(t, len(parts) == 3 && parts[0] == "replayed")
		require.GreaterOrEqual(t, operationLiveLSN(parts[1]), operationLiveLSN(retryPosition))
		standbyProofs = append(standbyProofs, parts[2])
	}
	require.NotEqual(t, standbyProofs[0], standbyProofs[1])
}

func activateLiveTransferWithWaiters(t *testing.T, ctx context.Context, observer *pgx.Conn, dsn string,
	inspect func() string, activate func(context.Context, string) (string, error),
) {
	t.Helper()
	const holdAuthority = `SELECT pg_catalog.pg_advisory_xact_lock_shared(1262569283,0)`
	first := managedUpTestConn(t, dsn)
	for _, key := range []int32{managedUpInitLock, managedUpAuthorityLock} {
		// A managed migration's parent holds this shared gate while the
		// child still needs a shared try-lock to commit on another backend.
		parent, err := first.Begin(ctx)
		require.NoError(t, err)
		_, err = parent.Exec(ctx, "SELECT pg_catalog.pg_advisory_xact_lock_shared($1,$2)", managedUpLockNamespace, key)
		require.NoError(t, err)
		candidate, err := observer.Begin(ctx)
		require.NoError(t, err)
		require.ErrorIs(t, transferLiveActivation.lockOperationTransfer(ctx, candidate, false, false), errOperationTransferBusy)
		// A lock timeout would have aborted the transaction. A try-lock
		// refusal leaves the transaction usable up to the explicit rollback.
		require.Equal(t, byte('T'), observer.PgConn().TxStatus(), "activation must not queue behind a migration")
		require.NoError(t, candidate.Rollback(ctx))
		require.NoError(t, parent.Rollback(ctx))
	}
	holder, err := first.Begin(ctx)
	require.NoError(t, err)
	defer holder.Rollback(ctx)
	_, err = holder.Exec(ctx, holdAuthority)
	require.NoError(t, err)

	sealed := readOperationTransferTestSnapshot(t, ctx, observer)
	review := inspect()
	started := time.Now()
	out, err := activate(ctx, review)
	require.ErrorIs(t, err, errOperationTransferBusy)
	require.Empty(t, out)
	require.GreaterOrEqual(t, time.Since(started), time.Second, "activation returned before lock_timeout")
	require.Equal(t, sealed, readOperationTransferTestSnapshot(t, ctx, observer),
		"a timed-out activation must preserve the sealed protocol, epoch and receipt")

	review = inspect()
	second := managedUpTestConn(t, dsn)
	secondPID := int32(second.PgConn().PID())
	queueCtx, cancel := context.WithCancel(ctx)
	type activationResult struct {
		out string
		err error
	}
	activated := make(chan activationResult, 1)
	go func() {
		defer close(activated)
		out, err := activate(queueCtx, review)
		activated <- activationResult{out: out, err: err}
	}()
	defer func() {
		cancel()
		<-activated
	}()

	var activationPID int32
	waitLiveTransferTest(t, queueCtx, time.Second, "activation did not queue behind the first shared holder", func(ctx context.Context) bool {
		return observer.QueryRow(ctx, `SELECT pid FROM pg_catalog.pg_locks
			WHERE locktype='advisory' AND classid=1262569283 AND objid=0 AND objsubid=2
			AND mode='ExclusiveLock' AND NOT granted AND $1::integer=ANY(pg_catalog.pg_blocking_pids(pid))`,
			int32(first.PgConn().PID())).Scan(&activationPID) == nil
	})

	late := make(chan error, 1)
	go func() {
		defer close(late)
		_, err := second.Exec(queueCtx, holdAuthority)
		late <- err
	}()
	defer func() {
		cancel()
		<-late
	}()
	waitLiveTransferTest(t, queueCtx, time.Second, "second shared request did not queue behind activation", func(ctx context.Context) bool {
		var waiting bool
		err := observer.QueryRow(ctx, `SELECT EXISTS (SELECT FROM pg_catalog.pg_locks
			WHERE pid=$1 AND locktype='advisory' AND classid=1262569283 AND objid=0 AND objsubid=2
			AND mode='ShareLock' AND NOT granted AND $2::integer=ANY(pg_catalog.pg_blocking_pids(pid)))`,
			secondPID, activationPID).Scan(&waiting)
		return err == nil && waiting
	})

	require.NoError(t, holder.Rollback(ctx))
	result := <-activated
	require.NoError(t, result.err)
	require.Equal(t, "activated", result.out)
	require.NoError(t, <-late)
}

func checkLiveTransferBoundaryRetry(t *testing.T, ctx context.Context, source *pgx.Conn, dsn, binding, sealID string,
	transfer func(dsn, step string, args ...string) (string, error),
) (proof, position string) {
	t.Helper()
	var seal pgtype.UUID
	require.NoError(t, seal.Scan(sealID))
	inspect := func() string {
		t.Helper()
		review, err := transfer(dsn, "inspect-source")
		require.NoError(t, err)
		require.NotEmpty(t, review)
		return review
	}
	sealFromReview := func(review string) (string, error) {
		return transfer(dsn, "seal", "--review", review, "--confirm-planned-switchover")
	}
	firstReview := inspect()
	expected, err := operationWriterVersions(migrations.FS)
	require.NoError(t, err)
	tx, state, receipt, err := beginOperationTransferWithMode(ctx, source, expected, binding, seal, false, false, transferLive)
	require.NoError(t, err)
	defer tx.Rollback(ctx)
	require.Nil(t, receipt)
	require.NoError(t, validateOperationLiveSource(state, receipt, seal))
	require.NoError(t, requireOperationLiveSynchronous(ctx, tx))
	_, err = operationTransferReview("live/source", seal, state, nil, firstReview, false)
	require.NoError(t, err)
	require.NoError(t, sealOperationTransferWithMode(ctx, tx, state, seal, true))

	// The receipt only becomes lockable once the first real COMMIT finishes.
	// A row lock lets the CLI obtain its table locks and fail at the WAL UPDATE.
	blocker := managedUpTestConn(t, dsn)
	blocked, err := blocker.Begin(ctx)
	require.NoError(t, err)
	defer blocked.Rollback(ctx)
	var locked string
	require.NoError(t, blocked.QueryRow(ctx, `SELECT seal::text
		FROM ONLY kaname_reconcile.operation_transfer_receipt WHERE seal=$1
		FOR NO KEY UPDATE`, seal).Scan(&locked))
	require.Equal(t, sealID, locked)
	const firstSeal = `SELECT (to_jsonb(r)-'flush_lsn'-'boundary_started_at'-'source_observed_at')::text,
		source_observed_at, pg_current_wal_flush_lsn()::text,
		flush_lsn IS NULL AND boundary_started_at IS NULL AND live_switchover
		AND source_started_at=pg_postmaster_start_time()
		AND source_address=host(inet_server_addr()) AND source_port=inet_server_port()
		FROM ONLY kaname_reconcile.operation_transfer_receipt r WHERE seal=$1`
	var firstReceipt, firstFlush string
	var firstObserved time.Time
	var pending bool
	require.NoError(t, source.QueryRow(ctx, firstSeal, seal).Scan(&firstReceipt, &firstObserved, &firstFlush, &pending))
	require.True(t, pending, "the committed seal must still need its WAL boundary")
	partial := readOperationTransferTestSnapshot(t, ctx, source)

	// Reviews of the same source and seal can match within one second.
	out, err := sealFromReview(inspect())
	require.ErrorContains(t, err, "record source WAL flush boundary")
	var lockError *pgconn.PgError
	require.ErrorAs(t, err, &lockError)
	require.Equal(t, "55P03", lockError.Code)
	require.Empty(t, out, "a failed boundary write must return no source proof")
	status, err := transfer(dsn, "status")
	require.NoError(t, err)
	require.Equal(t, "sealed awaiting-wal-boundary", status)
	requireOperationTransferAdmissionClosed(t, ctx, source)
	require.True(t, partial == readOperationTransferTestSnapshot(t, ctx, source),
		"the refused boundary write must leave the committed seal intact")

	require.NoError(t, blocked.Rollback(ctx))
	out, err = sealFromReview(inspect())
	require.NoError(t, err)
	proof, position = liveTransferTestSourceProof(t, out)
	var completedReceipt string
	var complete bool
	var pendingCount int
	require.NoError(t, source.QueryRow(ctx, `SELECT (to_jsonb(r)-'flush_lsn'-'boundary_started_at'-'source_observed_at')::text,
		flush_lsn >= $2::text::pg_lsn AND flush_lsn < $3::text::pg_lsn
		AND boundary_started_at=source_started_at AND source_observed_at >= $4,
		(SELECT count(*) FROM ONLY kaname_reconcile.operation_transfer_receipt WHERE target_timeline IS NULL)
		FROM ONLY kaname_reconcile.operation_transfer_receipt r WHERE seal=$1`,
		seal, firstFlush, position, firstObserved).Scan(&completedReceipt, &complete, &pendingCount))
	require.True(t, complete, "the same postmaster must record a boundary covering the first commit before returning a proof")
	require.True(t, firstReceipt == completedReceipt, "the retry must preserve the first receipt's identity and scope")
	require.Equal(t, 1, pendingCount)
	recovered := readOperationTransferTestSnapshot(t, ctx, source)
	require.True(t, recovered.operation == partial.operation && recovered.protocol == partial.protocol,
		"recording the WAL boundary must preserve the operation and the sealed authority")
	require.True(t, recovered.ledger == partial.ledger && recovered.schema == partial.schema)
	requireOperationTransferAdmissionClosed(t, ctx, source)
	return proof, position
}

type liveTransferTestLease struct {
	token, instance, epoch string
	started, due           time.Time
}

func readLiveTransferTestLease(t *testing.T, ctx context.Context, db *pgx.Conn, id string) liveTransferTestLease {
	t.Helper()
	var lease liveTransferTestLease
	require.NoError(t, db.QueryRow(ctx, `SELECT execution_token::text,execution_started_at,execution_due_at,
		execution_instance::text,execution_epoch::text
		FROM ONLY kaname.operations WHERE id=$1`, id).Scan(&lease.token, &lease.started, &lease.due, &lease.instance, &lease.epoch))
	return lease
}

type liveTransferHeartbeatTraceKey struct{}

// Put the first real heartbeat on the committed side of the source seal.
// The statement still runs with the production heartbeat deadline and pool.
type liveTransferHeartbeatTrace struct {
	first        atomic.Bool
	observeBreak atomic.Bool
	started      chan struct{}
	sealed       chan struct{}
	result       chan error
	interrupted  chan struct{}
}

func (tr *liveTransferHeartbeatTrace) TraceQueryStart(ctx context.Context, _ *pgx.Conn, query pgx.TraceQueryStartData) context.Context {
	if len(query.Args) == 0 || query.Args[0] != liveTransferHeartbeatID {
		return ctx
	}
	if strings.Contains(query.SQL, "AND o.execution_due_at=$7") {
		return context.WithValue(ctx, liveTransferHeartbeatTraceKey{}, false)
	}
	if !strings.Contains(query.SQL, "SET execution_due_at=least") || !tr.first.CompareAndSwap(false, true) {
		return ctx
	}
	close(tr.started)
	select {
	case <-tr.sealed:
	case <-ctx.Done():
	}
	return context.WithValue(ctx, liveTransferHeartbeatTraceKey{}, true)
}

func (tr *liveTransferHeartbeatTrace) TraceQueryEnd(ctx context.Context, _ *pgx.Conn, result pgx.TraceQueryEndData) {
	first, observed := ctx.Value(liveTransferHeartbeatTraceKey{}).(bool)
	if observed && first {
		tr.result <- result.Err
	}
	if observed && !first {
		tr.observeInterruption(result.Err)
	}
}

func (tr *liveTransferHeartbeatTrace) observeInterruption(err error) {
	if err != nil && tr.observeBreak.Load() {
		select {
		case tr.interrupted <- struct{}{}:
		default:
		}
	}
}

func liveTransferTestRepo(t *testing.T, pool *pgxpool.Pool) *pg.OperationRepo {
	t.Helper()
	repo, err := pg.NewOperationRepo(pool, shared.NewTerminalRefusalRepo(operations.NewRepo(pool, "kaname")))
	require.NoError(t, err)
	return repo
}

func liveTransferTestSourceProof(t *testing.T, result string) (proof, position string) {
	t.Helper()
	proof, ok := strings.CutPrefix(result, "sealed ")
	require.True(t, ok, "expected a source WAL proof")
	position, digest, ok := strings.Cut(proof, ".")
	require.True(t, ok && position != "" && len(digest) == 64, "unexpected format of source WAL proof")
	return proof, position
}

func requireLiveTransferReplay(t *testing.T, ctx context.Context, db *pgx.Conn, node liveTransferTestNode, systemID, position string) {
	t.Helper()
	waitLiveTransferTest(t, ctx, 10*time.Second, node.name+" must replay the sealed source position as a read-only standby", func(ctx context.Context) bool {
		var reached bool
		err := db.QueryRow(ctx, `SELECT pg_is_in_recovery() AND current_setting('transaction_read_only')='on'
			AND current_setting('server_version_num')::int / 10000=16 AND system_identifier::text=$1
			AND host(inet_server_addr())=$2 AND pg_last_wal_replay_lsn()>=$3::text::pg_lsn
			FROM pg_control_system()`, systemID, node.address, position).Scan(&reached)
		return err == nil && reached
	})
}

func requireLiveTransferRuntime(t *testing.T, ctx context.Context, pool *pgxpool.Pool, address string, recovery bool) {
	t.Helper()
	var direct bool
	require.NoError(t, pool.QueryRow(ctx, `SELECT current_user=session_user AND current_user='transfer_runtime'
		AND NOT (rolsuper OR rolcreaterole OR rolbypassrls) AND host(inet_server_addr())=$1 AND pg_is_in_recovery()=$2
		FROM pg_roles WHERE rolname=current_user`, address, recovery).Scan(&direct))
	require.True(t, direct, "worker did not reconnect as the same ordinary runtime LOGIN on the expected endpoint")
}

func requireLiveTransferKnownResult(t *testing.T, ctx context.Context, db *pgx.Conn, id string, reply *anypb.Any) {
	t.Helper()
	var consistent bool
	require.NoError(t, db.QueryRow(ctx, `SELECT o.done AND o.execution_effect='applied'
		AND o.execution_review IS NULL AND o.error_code IS NULL
		AND o.response_type=$2 AND o.response_data=$3
		AND (SELECT array_agg(kind ORDER BY kind) FROM kaname.live_transfer_test_facts WHERE operation_id=o.id)
			= ARRAY['audit','effect','outbox']
		FROM ONLY kaname.operations o WHERE o.id=$1`, id, reply.TypeUrl, reply.Value).Scan(&consistent))
	require.True(t, consistent, "confirmed operation, effect and synthetic delivery facts must agree")
}
