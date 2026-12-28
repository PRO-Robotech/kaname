// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/grpcsrv"
	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/callerorigin"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/anypb"
)

const (
	liveCommitUser         = "usr00000000000000072"
	liveCommitSession      = "live-transfer-commit-session"
	liveCommitNewAdmission = "live-transfer-commit-new-admission"
)

func seedLiveTransferCommitFixtures(t *testing.T, ctx context.Context, source *pgx.Conn) {
	t.Helper()
	_, err := source.Exec(ctx, `BEGIN;
		SET CONSTRAINTS ALL DEFERRED;
		INSERT INTO kaname.accounts (id,name,owner_user_id)
		VALUES ('acc00000000000000072','live-transfer-commit','usr00000000000000072');
		INSERT INTO kaname.users (id,external_id,email,account_id,invite_status,recovery_path_opened_at)
		VALUES ('usr00000000000000072','live-transfer-commit','live-transfer@example.invalid',
		        'acc00000000000000072','ACTIVE',now());
		INSERT INTO kaname.human_sessions
			(id,user_id,bearer_digest,authenticated_at,last_presented_at,expires_at,assurance_level,presented_methods,operation_scope)
		VALUES ('live-transfer-commit-session','usr00000000000000072',repeat('7',64),now(),now(),
		        now()+interval '15 minutes','1',ARRAY['password'],'global');
		COMMIT;`)
	require.NoError(t, err)
}

type liveTransferCommitChecks struct {
	author           context.Context
	owner            operations.Owner
	metadata         *anypb.Any
	cancel, recovery [2]*liveTransferCommitCall
}

func newLiveTransferCommitChecks(t *testing.T, ctx context.Context, source *pgx.Conn, workerPool *pgxpool.Pool,
	worker *pg.OperationRepo, cfg *pgxpool.Config, targetAddress, targetHost string,
) *liveTransferCommitChecks {
	t.Helper()
	principal := operations.Principal{Type: "user", ID: liveCommitUser}
	author := operations.WithPrincipal(ctx, principal)
	author = grpcsrv.WithTrustedPrincipal(author, principal, true)
	author = callerorigin.WithSessionID(author, liveCommitSession)
	metadata, err := anypb.New(&iamv1.BlockUserMetadata{UserId: liveCommitUser})
	require.NoError(t, err)
	c := &liveTransferCommitChecks{author: author, owner: operations.OwnerFromPrincipal(principal), metadata: metadata}
	// The second case for each path has its own committed terminal and its
	// original caller resolves the missing response while the target is closed.
	for i, suffix := range []string{"", "-closed"} {
		id := "live-transfer-commit-cancel" + suffix
		require.NoError(t, c.admit(worker, id))
		call, repo := newLiveTransferCommitCall(t, ctx, cfg, targetAddress, targetHost, id)
		c.cancel[i] = call
		owned, ok := operations.AsOwned(repo.PublicReads())
		require.True(t, ok)
		go func() {
			op, err := owned.CancelOwned(author, id, c.owner)
			call.result <- liveTransferCommitResult{operation: op, err: err}
		}()
		call.observeCommitted(t, ctx, source, "", codes.Canceled, "operation cancelled")
	}
	for i, suffix := range []string{"", "-closed"} {
		id := "live-transfer-commit-recovery" + suffix
		require.NoError(t, c.admit(worker, id))
		attempt := worker.NewOperationExecution(id)
		claimed, err := attempt.ClaimForExecution(ctx, id)
		require.NoError(t, err)
		require.True(t, claimed)
		// The two recovery candidates enter the queue before the existing
		// expired attempt. All three expire during the same lease wait.
		write, err := workerPool.Begin(ctx)
		require.NoError(t, err)
		defer write.Rollback(ctx)
		_, err = write.Exec(ctx, `INSERT INTO kaname.live_transfer_test_facts (operation_id,kind) VALUES ($1,'effect')`, id)
		require.NoError(t, err)
		require.NoError(t, attempt.RecordEffect(ctx, write))
		require.NoError(t, write.Commit(ctx))
		call, repo := newLiveTransferCommitCall(t, ctx, cfg, targetAddress, targetHost, id)
		call.recovery = repo
		c.recovery[i] = call
	}
	return c
}

func (c *liveTransferCommitChecks) admit(repo *pg.OperationRepo, id string) error {
	now := time.Now()
	return repo.Create(c.author, operations.Operation{
		ID: id, Description: "synthetic terminal commit transfer", Principal: operations.PrincipalFromContext(c.author),
		CreatedAt: now, ModifiedAt: now, Metadata: c.metadata,
	})
}

func (c *liveTransferCommitChecks) startRecovery(t *testing.T, ctx context.Context, source *pgx.Conn) {
	t.Helper()
	for _, call := range c.recovery {
		go func() {
			res, err := call.recovery.RecoverOperation(ctx)
			call.result <- liveTransferCommitResult{recovery: res, err: err}
		}()
		call.observeCommitted(t, ctx, source, "applied", codes.OK, "")
	}
}

func (c *liveTransferCommitChecks) requireClosed(t *testing.T, ctx context.Context, target *pgx.Conn, worker *pg.OperationRepo) {
	t.Helper()
	c.cancel[1].release()
	c.recovery[1].release()
	if !t.Run("CancelOwned-refuses-confirmation-before-activation", func(t *testing.T) {
		got := c.cancel[1].check(t, ctx, target)
		require.Equal(t, codes.Unavailable, status.Code(got.err))
		require.Nil(t, got.operation)
	}) {
		t.FailNow()
	}
	if !t.Run("RecoverOperation-refuses-confirmation-before-activation", func(t *testing.T) {
		got := c.recovery[1].check(t, ctx, target)
		require.ErrorIs(t, got.err, pg.ErrOperationRecoveryCommitUnconfirmed)
		require.Zero(t, got.recovery)
	}) {
		t.FailNow()
	}
	if !t.Run("CancelOwned-replay-before-activation", func(t *testing.T) {
		c.requireReplay(t, ctx, target, worker, false)
	}) {
		t.FailNow()
	}
	require.Equal(t, codes.Unavailable, status.Code(c.admit(worker, liveCommitNewAdmission)))
	var absent bool
	require.NoError(t, target.QueryRow(ctx, `SELECT NOT EXISTS (SELECT FROM ONLY kaname.operations WHERE id=$1)
		AND NOT EXISTS (SELECT FROM ONLY kaname.operation_admissions WHERE operation_id=$1)`, liveCommitNewAdmission).Scan(&absent))
	require.True(t, absent)
}

func (c *liveTransferCommitChecks) requireConfirmed(t *testing.T, ctx context.Context, target *pgx.Conn) {
	t.Helper()
	c.cancel[0].release()
	c.recovery[0].release()
	if !t.Run("CancelOwned-confirms-original-commit-on-successor", func(t *testing.T) {
		call := c.cancel[0]
		got := call.check(t, ctx, target)
		require.NoError(t, got.err)
		require.NotNil(t, got.operation)
		require.Equal(t, call.id, got.operation.ID)
		require.True(t, got.operation.Done)
		require.EqualValues(t, codes.Canceled, got.operation.Error.GetCode())
		require.Nil(t, got.operation.Response)
	}) {
		t.FailNow()
	}
	if !t.Run("RecoverOperation-confirms-original-commit-on-successor", func(t *testing.T) {
		got := c.recovery[0].check(t, ctx, target)
		require.NoError(t, got.err)
		require.Equal(t, pg.OperationRecoveryResult{Outcome: pg.OperationRecoveryApplied}, got.recovery)
	}) {
		t.FailNow()
	}
}

func (c *liveTransferCommitChecks) requireReplay(t *testing.T, ctx context.Context, target *pgx.Conn, worker *pg.OperationRepo, activated bool) {
	t.Helper()
	owned, ok := operations.AsOwned(worker.PublicReads())
	require.True(t, ok)
	call := c.cancel[1]
	result, err := owned.CancelOwned(c.author, call.id, c.owner)
	if activated {
		require.NoError(t, err)
		require.NotNil(t, result)
		require.Equal(t, call.id, result.ID)
		require.True(t, result.Done)
		require.EqualValues(t, codes.Canceled, result.Error.GetCode())
	} else {
		require.Equal(t, codes.Unavailable, status.Code(err))
		require.Nil(t, result)
	}
	state, err := readLiveTransferCommitState(ctx, target, call.id)
	require.NoError(t, err)
	require.Equal(t, call.source, state, "the original cancellation must remain unchanged on replay")
}

func (c *liveTransferCommitChecks) requireNewAdmission(t *testing.T, ctx context.Context, target *pgx.Conn,
	worker *pg.OperationRepo, instance, epoch string,
) {
	t.Helper()
	if !t.Run("CancelOwned-replay-after-activation", func(t *testing.T) {
		c.requireReplay(t, ctx, target, worker, true)
	}) {
		t.FailNow()
	}
	require.NoError(t, c.admit(worker, liveCommitNewAdmission))
	var issued bool
	require.NoError(t, target.QueryRow(ctx, `SELECT NOT o.done AND o.execution_instance::text=$2 AND o.execution_epoch::text=$3
		AND a.principal_type='user' AND a.principal_id=$4 AND a.target_id=$4 AND a.target_generation IS NOT NULL
		AND a.issued_at=o.created_at AND a.metadata_type=o.metadata_type
		FROM ONLY kaname.operations o JOIN ONLY kaname.operation_admissions a ON a.operation_id=o.id
		WHERE o.id=$1`, liveCommitNewAdmission, instance, epoch, liveCommitUser).Scan(&issued))
	require.True(t, issued, "the successor must admit a new operation under the preserved authority")
}

type liveTransferCommitResult struct {
	operation *operations.Operation
	recovery  pg.OperationRecoveryResult
	err       error
}

// Use the actual promoted timeline so all the identity and ordering
// predicates match. Change only receipt classification in a transaction
// rolled back before this fixture closes. The runtime tests above exercise
// the original projection through the unprivileged role.
func checkTransferRestoreBoundary(t *testing.T, ctx context.Context, target *pgx.Conn) {
	t.Helper()
	tx, err := target.Begin(ctx)
	require.NoError(t, err)
	defer tx.Rollback(ctx)
	const previous = "SELECT previous_writer FROM kaname.operation_execution_instance"
	var writer *string
	require.NoError(t, tx.QueryRow(ctx, previous).Scan(&writer))
	require.NotNil(t, writer)
	var source string
	require.NoError(t, tx.QueryRow(ctx, `SELECT ROW(source_timeline,EXTRACT(EPOCH FROM source_started_at))::text
		FROM ONLY kaname_reconcile.operation_transfer_receipt
		WHERE seal=$1 AND target_timeline>source_timeline AND restore_kind IS NULL`, transferTestSeal).Scan(&source))
	require.Equal(t, source, *writer)
	tag, err := tx.Exec(ctx, `UPDATE ONLY kaname_reconcile.operation_transfer_receipt
		SET live_switchover=false, restore_kind='physical', restore_evidence=repeat('0',64),
		    restore_instance=instance_id,restore_epoch=gen_random_uuid(),
		    restore_attachment=CASE WHEN attachment=repeat('1',64) THEN repeat('2',64) ELSE repeat('1',64) END
		WHERE seal=$1`, transferTestSeal)
	require.NoError(t, err)
	require.EqualValues(t, 1, tag.RowsAffected())
	require.NoError(t, tx.QueryRow(ctx, previous).Scan(&writer))
	require.Nil(t, writer)
	require.NoError(t, tx.Rollback(ctx))
	require.NoError(t, target.QueryRow(ctx, previous).Scan(&writer))
	require.NotNil(t, writer)
	require.Equal(t, source, *writer)
}

type liveTransferCommitCall struct {
	id                              string
	recovery                        *pg.OperationRepo
	release                         func()
	result                          chan liveTransferCommitResult
	pool                            *pgxpool.Pool
	commitStarts, confirmationReads atomic.Int32
	terminalUpdates                 atomic.Int64
	drop, injected                  atomic.Bool
	targetConnection                atomic.Pointer[pgx.Conn]
	confirmation                    atomic.Pointer[liveTransferCommitConfirmation]
	commitError                     chan error
	source                          liveTransferCommitState
}

type liveTransferCommitConfirmation struct {
	id, xid string
}

func newLiveTransferCommitCall(t *testing.T, ctx context.Context, cfg *pgxpool.Config,
	targetAddress, targetHost, id string,
) (*liveTransferCommitCall, *pg.OperationRepo) {
	t.Helper()
	resume := make(chan struct{})
	call := &liveTransferCommitCall{id: id, result: make(chan liveTransferCommitResult, 1), commitError: make(chan error, 1)}
	call.release = sync.OnceFunc(func() { close(resume) })
	config := cfg.Copy()
	config.MinConns, config.MinIdleConns, config.MaxConns = 0, 0, 1
	config.ConnConfig.DefaultQueryExecMode = pgx.QueryExecModeExec
	config.ConnConfig.Tracer = call
	dial := config.ConnConfig.DialFunc
	config.ConnConfig.DialFunc = func(ctx context.Context, network, address string) (net.Conn, error) {
		if call.commitStarts.Load() > 0 {
			return dial(ctx, network, targetAddress)
		}
		conn, err := dial(ctx, network, address)
		if err != nil {
			return nil, err
		}
		return liveTransferCommitReplyConn{Conn: conn, drop: &call.drop, injected: &call.injected, release: resume}, nil
	}
	config.AfterConnect = func(ctx context.Context, conn *pgx.Conn) error {
		var onTarget bool
		if err := conn.QueryRow(ctx, `SELECT host(inet_server_addr())=$1 AND NOT pg_is_in_recovery()
			AND current_user=session_user AND current_user='transfer_runtime'`, targetHost).Scan(&onTarget); err != nil {
			return err
		}
		if onTarget {
			call.targetConnection.Store(conn)
		}
		return nil
	}
	pool, err := pgxpool.NewWithConfig(ctx, config)
	require.NoError(t, err)
	call.pool = pool
	t.Cleanup(func() {
		call.release()
		pool.Close()
	})
	return call, liveTransferTestRepo(t, pool)
}

type liveTransferCommitTraceKey struct{}

const (
	liveTransferCommitTraceWrite  = "terminal update"
	liveTransferCommitTraceCommit = "commit"
)

func (c *liveTransferCommitCall) TraceQueryStart(ctx context.Context, conn *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	if strings.EqualFold(data.SQL, "commit") && c.commitStarts.Add(1) == 1 {
		c.drop.Store(true)
		return context.WithValue(ctx, liveTransferCommitTraceKey{}, liveTransferCommitTraceCommit)
	}
	if strings.Contains(data.SQL, "SET done=true,modified_at=") {
		return context.WithValue(ctx, liveTransferCommitTraceKey{}, liveTransferCommitTraceWrite)
	}
	if conn == c.targetConnection.Load() && strings.Contains(data.SQL, "pg_xact_status") {
		c.confirmationReads.Add(1)
		var confirmation liveTransferCommitConfirmation
		switch args := data.Args; len(args) {
		case 1:
			if named, ok := args[0].(pgx.NamedArgs); ok {
				confirmation.id, _ = named["id"].(string)
				confirmation.xid, _ = named["commit_xid"].(string)
			}
		case 2:
			confirmation.id, _ = args[0].(string)
			confirmation.xid, _ = args[1].(string)
		}
		c.confirmation.Store(&confirmation)
	}
	return ctx
}

func (c *liveTransferCommitCall) TraceQueryEnd(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryEndData) {
	switch ctx.Value(liveTransferCommitTraceKey{}) {
	case liveTransferCommitTraceCommit:
		c.commitError <- data.Err
	case liveTransferCommitTraceWrite:
		c.terminalUpdates.Add(data.CommandTag.RowsAffected())
	}
}

// The tracer arms a single local read failure on the isolated client. No
// response bytes are inspected. The original backend can finish the COMMIT
// while the caller waits for the test to release its read.
type liveTransferCommitReplyConn struct {
	net.Conn
	drop, injected *atomic.Bool
	release        <-chan struct{}
}

func (c liveTransferCommitReplyConn) Read(dst []byte) (int, error) {
	if !c.drop.Swap(false) {
		return c.Conn.Read(dst)
	}
	<-c.release
	_ = c.Conn.Close()
	c.injected.Store(true)
	return 0, io.ErrUnexpectedEOF
}

type liveTransferCommitState struct {
	operation, admission, instance, epoch, token, xid, effect, message string
	effects                                                            int64
	code                                                               int32
	valid                                                              bool
}

func readLiveTransferCommitState(ctx context.Context, db *pgx.Conn, id string) (liveTransferCommitState, error) {
	var s liveTransferCommitState
	// These transactions are ordinary top-level writes in a freshly initialized
	// cluster. The test cannot wrap the XID epoch during this switchover.
	err := db.QueryRow(ctx, `SELECT ROW(o.tableoid,o.xmin,o.ctid)::text,ROW(a.tableoid,a.xmin,a.ctid)::text,
		o.execution_instance::text,o.execution_epoch::text,coalesce(o.execution_token::text,''),
		o.xmin::text,coalesce(o.execution_effect,''),coalesce(o.error_code,0),coalesce(o.error_message,''),
		(SELECT count(*) FROM kaname.live_transfer_test_facts WHERE operation_id=o.id AND kind='effect'),
		pg_catalog.pg_xact_status(o.xmin::text::xid8)='committed'
		AND o.error_details IS NULL AND o.execution_review IS NULL AND o.response_type IS NULL AND o.response_data IS NULL
		AND a.issued_at=o.created_at AND a.metadata_type=o.metadata_type AND a.principal_id=o.principal_id
		AND a.principal_type='user' AND a.principal_id=$2
		FROM ONLY kaname.operations o JOIN ONLY kaname.operation_admissions a ON a.operation_id=o.id
		WHERE o.id=$1 AND o.done`, id, liveCommitUser).Scan(&s.operation, &s.admission, &s.instance,
		&s.epoch, &s.token, &s.xid, &s.effect, &s.code, &s.message, &s.effects, &s.valid)
	return s, err
}

func (c *liveTransferCommitCall) observeCommitted(t *testing.T, ctx context.Context, source *pgx.Conn,
	effect string, code codes.Code, message string,
) {
	t.Helper()
	waitLiveTransferTest(t, ctx, 6*time.Second, c.id+" did not commit on the source", func(ctx context.Context) bool {
		select {
		case got := <-c.result:
			t.Fatalf("%s returned before its COMMIT reply was released: %v", c.id, got.err)
		default:
		}
		state, err := readLiveTransferCommitState(ctx, source, c.id)
		if err != nil {
			return false
		}
		c.source = state
		return state.valid
	})
	require.Equal(t, effect, c.source.effect)
	require.EqualValues(t, code, c.source.code)
	require.Equal(t, message, c.source.message)
	require.EqualValues(t, 1, c.terminalUpdates.Load())
	if effect == "applied" {
		require.EqualValues(t, 1, c.source.effects)
		require.NotEmpty(t, c.source.token)
	} else {
		require.Zero(t, c.source.effects)
		require.Empty(t, c.source.token)
	}
	require.EqualValues(t, 1, c.commitStarts.Load())
	require.Zero(t, c.confirmationReads.Load())
	require.False(t, c.injected.Load())
	require.Len(t, c.commitError, 0, "the original response must remain pending on the source")
	require.Len(t, c.result, 0)
}

func (c *liveTransferCommitCall) check(t *testing.T, ctx context.Context, target *pgx.Conn) liveTransferCommitResult {
	t.Helper()
	select {
	case err := <-c.commitError:
		// pgx can surface a closed connection instead of the original EOF.
		// Prove the failure at the read boundary and the rejected COMMIT reply.
		require.True(t, c.injected.Load(), "the original COMMIT read must have failed at the armed boundary")
		require.Error(t, err)
	case <-ctx.Done():
		t.Fatal("the armed COMMIT read did not report the injected failure")
	}
	var got liveTransferCommitResult
	select {
	case got = <-c.result:
	case <-ctx.Done():
		t.Fatal("the original caller did not return after the COMMIT read was released")
	}
	require.EqualValues(t, 2, c.pool.Stat().NewConnsCount(), "one original and one confirmation connection")
	require.EqualValues(t, 1, c.confirmationReads.Load(), "the first successor connection must check the COMMIT exactly once")
	require.Equal(t, &liveTransferCommitConfirmation{id: c.id, xid: c.source.xid}, c.confirmation.Load(),
		"confirmation must check the original operation and transaction ID")
	require.EqualValues(t, 1, c.terminalUpdates.Load(), "the original writer must only change one terminal row")
	require.EqualValues(t, 1, c.commitStarts.Load(), "the original writer must only execute COMMIT once")
	state, err := readLiveTransferCommitState(ctx, target, c.id)
	require.NoError(t, err)
	require.Equal(t, c.source, state, "the successor must see the original terminal XID, operation and admission tuples")
	return got
}
