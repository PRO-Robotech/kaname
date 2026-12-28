// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	kanamerepo "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
	rpcstatus "google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

type operationExecutionState struct {
	token, effect, responseType, errorMessage *string
	started, due                              *time.Time
	done                                      bool
	response                                  []byte
	errorCode                                 *int32
}

type operationExecutionQueryer interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

func readOperationExecution(t *testing.T, ctx context.Context, db operationExecutionQueryer, id string) operationExecutionState {
	t.Helper()
	var s operationExecutionState
	require.NoError(t, db.QueryRow(ctx, `
		SELECT execution_token::text, execution_effect, execution_started_at, execution_due_at,
		       done, response_type, response_data, error_code, error_message
		FROM ONLY kaname.operations WHERE id=$1`, id).
		Scan(&s.token, &s.effect, &s.started, &s.due, &s.done, &s.responseType, &s.response, &s.errorCode, &s.errorMessage))
	return s
}

// The next server reply is lost only after a different connection has checked
// the committed state. QueryExecModeExec gives each tested command one round trip.
type operationExecutionReplyLoss struct {
	reached, release chan struct{}
	ctx              context.Context
}

type operationExecutionFaultConn struct {
	net.Conn
	next *atomic.Pointer[operationExecutionReplyLoss]
}

func (c operationExecutionFaultConn) Read(dst []byte) (int, error) {
	loss := c.next.Swap(nil)
	if loss == nil {
		return c.Conn.Read(dst)
	}
	close(loss.reached)
	select {
	case <-loss.release:
	case <-loss.ctx.Done():
	}
	_ = c.Conn.Close()
	return 0, io.ErrUnexpectedEOF
}

type operationExecutionOutcome[T any] struct {
	value T
	err   error
}

func asyncOperationExecution[T any](action func() (T, error)) <-chan operationExecutionOutcome[T] {
	done := make(chan operationExecutionOutcome[T], 1)
	go func() {
		value, err := action()
		done <- operationExecutionOutcome[T]{value: value, err: err}
	}()
	return done
}

func awaitOperationExecution[T any](t *testing.T, ctx context.Context, done <-chan operationExecutionOutcome[T]) operationExecutionOutcome[T] {
	t.Helper()
	select {
	case result := <-done:
		return result
	case <-ctx.Done():
		t.Fatal("database command did not return")
		return operationExecutionOutcome[T]{}
	}
}

func operationExecutionWaitForLock(t *testing.T, ctx context.Context, db *pgxpool.Pool, pid int32) time.Time {
	t.Helper()
	var queryStart time.Time
	require.Eventually(t, func() bool {
		return db.QueryRow(ctx, `
			SELECT query_start FROM pg_stat_activity
			WHERE pid=$1 AND wait_event_type='Lock' AND cardinality(pg_blocking_pids(pid))>0`, pid).
			Scan(&queryStart) == nil
	}, 5*time.Second, 10*time.Millisecond, "the contender must be waiting for a PostgreSQL lock")
	return queryStart
}

func lockOperationExecution(t *testing.T, ctx context.Context, db *pgxpool.Pool, id string) pgx.Tx {
	t.Helper()
	tx, err := db.Begin(ctx)
	require.NoError(t, err)
	t.Cleanup(func() { _ = tx.Rollback(context.WithoutCancel(ctx)) })
	var locked string
	require.NoError(t, tx.QueryRow(ctx, "SELECT id FROM ONLY kaname.operations WHERE id=$1 FOR NO KEY UPDATE", id).Scan(&locked))
	require.Equal(t, id, locked)
	return tx
}

const insertOperationExecutionFacts = `
	INSERT INTO kaname.operation_execution_test_facts(operation_id, fact)
	VALUES($1, 'effect'), ($1, 'audit'), ($1, 'outbox')`

func writeOperationExecutionFacts(t *testing.T, ctx context.Context, tx pgx.Tx, id string) {
	t.Helper()
	_, err := tx.Exec(ctx, insertOperationExecutionFacts, id)
	require.NoError(t, err)
}

func requireOperationExecutionFacts(t *testing.T, ctx context.Context, db operationExecutionQueryer, id string, want ...string) {
	t.Helper()
	var facts []string
	require.NoError(t, db.QueryRow(ctx, `
		SELECT array_agg(fact ORDER BY fact) FROM kaname.operation_execution_test_facts
		WHERE operation_id=$1`, id).Scan(&facts))
	require.Equal(t, want, facts)
}

func TestOperationExecutionAttempts(t *testing.T) {
	base, owner, runtime := secretSweepDatabase(t)
	ctx, cancel := context.WithTimeout(base, 90*time.Second)
	defer cancel()

	faults := new(atomic.Pointer[operationExecutionReplyLoss])
	claimCommitLoss := new(atomic.Pointer[operationExecutionReplyLoss])
	cfg := runtime.Config()
	cfg.ConnConfig.DefaultQueryExecMode = pgx.QueryExecModeExec
	cfg.ConnConfig.Tracer = secretSweepTraceFunc(func(_ context.Context, data pgx.TraceQueryStartData) {
		if strings.EqualFold(data.SQL, "commit") {
			if loss := claimCommitLoss.Swap(nil); loss != nil {
				faults.Store(loss)
			}
		}
	})
	dial := cfg.ConnConfig.DialFunc
	cfg.ConnConfig.DialFunc = func(ctx context.Context, network, address string) (net.Conn, error) {
		conn, err := dial(ctx, network, address)
		if err != nil {
			return nil, err
		}
		return operationExecutionFaultConn{Conn: conn, next: faults}, nil
	}
	a := openSecretSweepReplica(t, cfg)
	b := openSecretSweepReplica(t, runtime.Config())
	c := openSecretSweepReplica(t, runtime.Config())
	replicas := []*pgxpool.Pool{a, b, c}
	backend := func(t *testing.T, pool *pgxpool.Pool) int32 {
		t.Helper()
		var pid int32
		var directLogin bool
		var version int
		require.NoError(t, pool.QueryRow(ctx, `
			SELECT pg_backend_pid(), current_user=session_user AND current_user=$1,
			       current_setting('server_version_num')::integer`, cfg.ConnConfig.User).
			Scan(&pid, &directLogin, &version))
		require.True(t, directLogin)
		require.Equal(t, 16, version/10000)
		return pid
	}
	repos := make([]*kanamepg.OperationRepo, len(replicas))
	var pids []int32
	for i, pool := range replicas {
		require.EqualValues(t, 1, pool.Config().MaxConns)
		pids = append(pids, backend(t, pool))
		repo, err := kanamepg.NewOperationRepo(pool, shared.NewTerminalRefusalRepo(operations.NewRepo(pool, "kaname")))
		require.NoError(t, err)
		repos[i] = repo
	}
	require.NotEqual(t, pids[0], pids[1])
	require.NotEqual(t, pids[0], pids[2])
	require.NotEqual(t, pids[1], pids[2])

	// These rows stand in for the three business writes. Only the production
	// RecordEffect method writes the execution witness in their transaction.
	_, err := owner.Exec(ctx, `
		CREATE TABLE kaname.operation_execution_test_facts (
			operation_id text NOT NULL, fact text NOT NULL, PRIMARY KEY (operation_id, fact)
		)`)
	require.NoError(t, err)
	_, err = owner.Exec(ctx, "GRANT SELECT, INSERT ON kaname.operation_execution_test_facts TO "+pgx.Identifier{cfg.ConnConfig.User}.Sanitize())
	require.NoError(t, err)

	admit := func(t *testing.T, id string) operationExecutionState {
		t.Helper()
		var before, after time.Time
		require.NoError(t, owner.QueryRow(ctx, "SELECT clock_timestamp()").Scan(&before))
		// Keep the caller timestamps deliberately distant from the primary clock.
		callerTime := time.Date(2024, 11, 5, 0, 0, 0, 0, time.UTC)
		require.NoError(t, repos[0].Create(ctx, operations.Operation{
			ID:          id,
			Description: "Synthetic execution attempt",
			CreatedAt:   callerTime,
			ModifiedAt:  callerTime,
			Principal:   operations.SystemPrincipal(),
			ResourceID:  "same-synthetic-resource",
		}))
		s := readOperationExecution(t, ctx, c, id)
		require.NoError(t, owner.QueryRow(ctx, "SELECT clock_timestamp()").Scan(&after))
		require.NotNil(t, s.due)
		require.False(t, s.due.Before(before.Add(120*time.Second)))
		require.False(t, s.due.After(after.Add(120*time.Second)))
		require.Equal(t, operationExecutionState{due: s.due}, s)
		return s
	}
	claim := func(t *testing.T, attempt shared.OperationExecution, id string) operationExecutionState {
		t.Helper()
		ok, err := attempt.ClaimForExecution(ctx, id)
		require.NoError(t, err)
		require.True(t, ok)
		s := readOperationExecution(t, ctx, c, id)
		require.NotNil(t, s.token)
		require.NotNil(t, s.started)
		require.NotNil(t, s.due)
		require.Equal(t, 30*time.Second, s.due.Sub(*s.started))
		require.Equal(t, operationExecutionState{token: s.token, started: s.started, due: s.due}, s)
		return s
	}
	response := secretSweepMessage(t, wrapperspb.String("receipt for synthetic operation"))
	failure := &rpcstatus.Status{Code: int32(codes.Unavailable), Message: "synthetic execution failure"}
	begin := func(t *testing.T, pool *pgxpool.Pool) pgx.Tx {
		t.Helper()
		tx, err := pool.BeginTx(ctx, pgx.TxOptions{})
		require.NoError(t, err)
		t.Cleanup(func() { _ = tx.Rollback(context.WithoutCancel(ctx)) })
		return tx
	}
	armLoss := func(t *testing.T, next *atomic.Pointer[operationExecutionReplyLoss]) *operationExecutionReplyLoss {
		t.Helper()
		lossCtx, cancel := context.WithCancel(ctx)
		t.Cleanup(cancel)
		loss := &operationExecutionReplyLoss{make(chan struct{}), make(chan struct{}), lossCtx}
		require.True(t, next.CompareAndSwap(nil, loss))
		t.Cleanup(func() {
			next.CompareAndSwap(loss, nil)
			faults.CompareAndSwap(loss, nil)
		})
		return loss
	}
	waitForLostReply := func(t *testing.T, loss *operationExecutionReplyLoss) {
		t.Helper()
		select {
		case <-loss.reached:
		case <-ctx.Done():
			t.Fatal("the replica did not reach the reply barrier")
		}
	}

	t.Run("concurrent-claim-and-exact-id", func(t *testing.T) {
		const id, otherID = "lro-claim-race", "lro-independent-claim"
		pending := admit(t, id)
		admit(t, otherID)
		first := repos[0].NewOperationExecution(id)
		second := repos[1].NewOperationExecution(id)
		third := repos[2].NewOperationExecution(otherID)
		ok, err := first.ClaimForExecution(ctx, otherID)
		require.ErrorIs(t, err, kanamerepo.ErrSourceUnconfirmed)
		require.False(t, ok)
		require.ErrorIs(t, first.MarkDone(ctx, otherID, response), kanamerepo.ErrSourceUnconfirmed)
		require.ErrorIs(t, first.MarkError(ctx, otherID, failure), kanamerepo.ErrSourceUnconfirmed)

		gate := lockOperationExecution(t, ctx, owner, id)
		left := asyncOperationExecution(func() (bool, error) { return first.ClaimForExecution(ctx, id) })
		right := asyncOperationExecution(func() (bool, error) { return second.ClaimForExecution(ctx, id) })
		operationExecutionWaitForLock(t, ctx, owner, pids[0])
		operationExecutionWaitForLock(t, ctx, owner, pids[1])
		unrelated := claim(t, third, otherID)
		require.Equal(t, pending, readOperationExecution(t, ctx, c, id))
		require.NoError(t, gate.Commit(ctx))

		leftResult := awaitOperationExecution(t, ctx, left)
		rightResult := awaitOperationExecution(t, ctx, right)
		require.NoError(t, leftResult.err)
		require.NoError(t, rightResult.err)
		require.NotEqual(t, leftResult.value, rightResult.value, "exactly one claim may succeed")
		winner, loser := first, second
		if rightResult.value {
			winner, loser = second, first
		}
		owned := claim(t, winner, id)
		require.NotEqual(t, *unrelated.token, *owned.token)
		ok, err = loser.ClaimForExecution(ctx, id)
		require.NoError(t, err)
		require.False(t, ok)
		ok, err = loser.RenewExecution(ctx)
		require.NoError(t, err)
		require.False(t, ok)
		require.ErrorIs(t, loser.MarkDone(ctx, id, response), kanamerepo.ErrSourceUnconfirmed)
		require.ErrorIs(t, loser.MarkError(ctx, id, failure), kanamerepo.ErrSourceUnconfirmed)
		require.Equal(t, owned, readOperationExecution(t, ctx, c, id))
		require.Equal(t, unrelated, readOperationExecution(t, ctx, c, otherID))
	})

	t.Run("two-first-claims-of-one-invocation", func(t *testing.T) {
		const id = "lro-concurrent-same-attempt"
		admit(t, id)
		cfg := b.Config()
		cfg.MaxConns = 2
		cfg.ConnConfig.RuntimeParams["application_name"] = id
		pool, err := pgxpool.NewWithConfig(ctx, cfg)
		require.NoError(t, err)
		t.Cleanup(pool.Close)
		attempt := operationRecoveryRepo(t, pool).NewOperationExecution(id)
		gate := lockOperationExecution(t, ctx, owner, id)
		contend := func() (bool, error) { return attempt.ClaimForExecution(ctx, id) }
		left, right := asyncOperationExecution(contend), asyncOperationExecution(contend)
		require.Eventually(t, func() bool {
			var waiting int
			err := owner.QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity
				WHERE application_name=$1 AND wait_event_type='Lock' AND cardinality(pg_blocking_pids(pid))>0`, id).Scan(&waiting)
			return err == nil && waiting == 2
		}, 5*time.Second, 10*time.Millisecond)
		require.NoError(t, gate.Commit(ctx))
		first, second := awaitOperationExecution(t, ctx, left), awaitOperationExecution(t, ctx, right)
		require.NoError(t, first.err)
		require.NoError(t, second.err)
		require.NotEqual(t, first.value, second.value)
		committed := readOperationExecution(t, ctx, c, id)
		require.Equal(t, committed, claim(t, attempt, id))
	})

	t.Run("canceled-claim-does-not-acquire", func(t *testing.T) {
		const id = "lro-claim-cancel"
		pending := admit(t, id)
		gate := lockOperationExecution(t, ctx, owner, id)
		workerCtx, stop := context.WithCancel(ctx)
		defer stop()
		attempt := repos[1].NewOperationExecution(id)
		pid := backend(t, b)
		done := asyncOperationExecution(func() (bool, error) { return attempt.ClaimForExecution(workerCtx, id) })
		operationExecutionWaitForLock(t, ctx, owner, pid)
		stop()
		result := awaitOperationExecution(t, ctx, done)
		require.ErrorIs(t, result.err, context.Canceled)
		require.False(t, result.value)
		// Client cancellation can precede PostgreSQL receiving the cancel
		// request. Keep the row locked until the server has stopped the query.
		require.Eventually(t, func() bool {
			var stopped bool
			err := owner.QueryRow(ctx, `
				SELECT NOT EXISTS (SELECT FROM pg_stat_activity WHERE pid=$1 AND state='active')`, pid).Scan(&stopped)
			return err == nil && stopped
		}, 5*time.Second, 10*time.Millisecond)
		require.NoError(t, gate.Rollback(ctx))
		require.Equal(t, pending, readOperationExecution(t, ctx, c, id))
		claim(t, repos[2].NewOperationExecution(id), id)
	})

	t.Run("lost-claim-and-renew-replies", func(t *testing.T) {
		const id = "lro-claim-lost-reply"
		admit(t, id)
		attempt := repos[0].NewOperationExecution(id)
		other := repos[1].NewOperationExecution(id)
		loss := armLoss(t, claimCommitLoss)
		done := asyncOperationExecution(func() (bool, error) { return attempt.ClaimForExecution(ctx, id) })
		waitForLostReply(t, loss)
		var committed operationExecutionState
		require.Eventually(t, func() bool {
			committed = readOperationExecution(t, ctx, c, id)
			return committed.token != nil
		}, 5*time.Second, 10*time.Millisecond)
		close(loss.release)
		outcome := awaitOperationExecution(t, ctx, done)
		require.Error(t, outcome.err)
		require.False(t, outcome.value)
		require.NotEqual(t, pids[0], backend(t, a), "the retry must use a new primary connection")
		ok, err := other.ClaimForExecution(ctx, id)
		require.NoError(t, err)
		require.False(t, ok)
		require.Equal(t, committed, claim(t, attempt, id), "a retried claim must retain its original token and deadline")

		loss = armLoss(t, faults)
		done = asyncOperationExecution(func() (bool, error) { return attempt.RenewExecution(ctx) })
		waitForLostReply(t, loss)
		var renewed operationExecutionState
		require.Eventually(t, func() bool {
			renewed = readOperationExecution(t, ctx, c, id)
			return renewed.due.After(*committed.due)
		}, 5*time.Second, 10*time.Millisecond)
		close(loss.release)
		outcome = awaitOperationExecution(t, ctx, done)
		require.Error(t, outcome.err)
		require.False(t, outcome.value)
		committed.due = renewed.due
		require.Equal(t, committed, renewed, "renewal may only advance the original attempt's deadline")
		ok, err = other.RenewExecution(ctx)
		require.NoError(t, err)
		require.False(t, ok)
		ok, err = attempt.RenewExecution(ctx)
		require.NoError(t, err)
		require.True(t, ok)
	})

	t.Run("renewal-cap-and-expiry-after-lock-wait", func(t *testing.T) {
		const id = "lro-lease-cap"
		admit(t, id)
		attempt := repos[1].NewOperationExecution(id)
		claim(t, attempt, id)
		// Move the fixture near its cap without waiting for a full lease.
		_, err := owner.Exec(ctx, `
			WITH sample AS (SELECT clock_timestamp() AS at)
			UPDATE ONLY kaname.operations SET execution_started_at=sample.at-interval '250 seconds',
				execution_due_at=sample.at+interval '10 seconds'
			FROM sample WHERE id=$1`, id)
		require.NoError(t, err)
		before := readOperationExecution(t, ctx, c, id)
		ok, err := attempt.RenewExecution(ctx)
		require.NoError(t, err)
		require.True(t, ok)
		renewed := readOperationExecution(t, ctx, c, id)
		require.True(t, renewed.due.After(*before.due))
		require.Equal(t, 270*time.Second, renewed.due.Sub(*before.started))
		before.due = renewed.due
		require.Equal(t, before, renewed)

		gate := lockOperationExecution(t, ctx, owner, id)
		pid := backend(t, b)
		done := asyncOperationExecution(func() (bool, error) { return attempt.RenewExecution(ctx) })
		startedWaiting := operationExecutionWaitForLock(t, ctx, owner, pid)
		var expiredAt time.Time
		require.NoError(t, gate.QueryRow(ctx, `
			UPDATE ONLY kaname.operations SET execution_due_at=clock_timestamp()
			WHERE id=$1 RETURNING execution_due_at`, id).Scan(&expiredAt))
		require.True(t, expiredAt.After(startedWaiting))
		require.Equal(t, renewed, readOperationExecution(t, ctx, c, id))
		require.NoError(t, gate.Commit(ctx))
		outcome := awaitOperationExecution(t, ctx, done)
		require.NoError(t, outcome.err)
		require.False(t, outcome.value, "renewal must read time after waiting for the operation lock")

		renewed.due = &expiredAt
		ok, err = attempt.ClaimForExecution(ctx, id)
		require.NoError(t, err)
		require.False(t, ok)
		ok, err = repos[2].NewOperationExecution(id).ClaimForExecution(ctx, id)
		require.NoError(t, err)
		require.False(t, ok)
		require.ErrorIs(t, attempt.MarkDone(ctx, id, response), kanamerepo.ErrSourceUnconfirmed)
		require.ErrorIs(t, attempt.MarkError(ctx, id, failure), kanamerepo.ErrSourceUnconfirmed)
		tx := begin(t, b)
		writeOperationExecutionFacts(t, ctx, tx, id)
		require.ErrorIs(t, attempt.RecordEffect(ctx, tx), kanamerepo.ErrSourceUnconfirmed)
		require.NoError(t, tx.Rollback(ctx))
		require.Equal(t, renewed, readOperationExecution(t, ctx, c, id))
		requireOperationExecutionFacts(t, ctx, c, id)
	})

	t.Run("atomic-effect-rollback-and-no-bare-success", func(t *testing.T) {
		const id = "lro-effect-rollback"
		admit(t, id)
		attempt := repos[0].NewOperationExecution(id)
		expected := claim(t, attempt, id)
		require.ErrorIs(t, attempt.MarkDone(ctx, id, response), kanamerepo.ErrSourceUnconfirmed)
		require.Equal(t, expected, readOperationExecution(t, ctx, c, id))

		tx := begin(t, a)
		writeOperationExecutionFacts(t, ctx, tx, id)
		require.NoError(t, attempt.RecordEffect(ctx, tx))
		uncommitted := readOperationExecution(t, ctx, tx, id)
		require.NotNil(t, uncommitted.effect)
		require.Equal(t, "applied", *uncommitted.effect)
		requireOperationExecutionFacts(t, ctx, tx, id, "audit", "effect", "outbox")
		require.Equal(t, expected, readOperationExecution(t, ctx, c, id))
		requireOperationExecutionFacts(t, ctx, c, id)
		require.NoError(t, tx.Rollback(ctx))
		require.Equal(t, expected, readOperationExecution(t, ctx, c, id))
		requireOperationExecutionFacts(t, ctx, c, id)
		require.ErrorIs(t, attempt.MarkDone(ctx, id, response), kanamerepo.ErrSourceUnconfirmed)

		require.NoError(t, attempt.MarkError(ctx, id, failure))
		failed := readOperationExecution(t, ctx, c, id)
		expected.done, expected.errorCode, expected.errorMessage = true, &failure.Code, &failure.Message
		require.Equal(t, expected, failed)
	})

	t.Run("foreign-stale-and-locked-attempt-cannot-apply", func(t *testing.T) {
		const id = "lro-effect-stale"
		admit(t, id)
		old := repos[0].NewOperationExecution(id)
		current := repos[1].NewOperationExecution(id)
		initial := claim(t, old, id)
		tx := begin(t, b)
		writeOperationExecutionFacts(t, ctx, tx, id)
		require.ErrorIs(t, current.RecordEffect(ctx, tx), kanamerepo.ErrSourceUnconfirmed)
		require.NoError(t, tx.Rollback(ctx))
		require.Equal(t, initial, readOperationExecution(t, ctx, c, id))
		requireOperationExecutionFacts(t, ctx, c, id)

		gate := lockOperationExecution(t, ctx, owner, id)
		tx = begin(t, a)
		writeOperationExecutionFacts(t, ctx, tx, id)
		nowait, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		requireAccessDefinitionSQLState(t, old.RecordEffect(nowait, tx), "55P03")
		require.NoError(t, tx.Rollback(ctx))
		require.NoError(t, gate.Rollback(ctx))
		require.Equal(t, initial, readOperationExecution(t, ctx, c, id))
		requireOperationExecutionFacts(t, ctx, c, id)

		// Install a fresh admission window in the fixture to isolate the
		// stale-token fence from the recovery worker's state machine.
		_, err := owner.Exec(ctx, `
			UPDATE ONLY kaname.operations SET execution_token=NULL, execution_started_at=NULL,
				execution_due_at=clock_timestamp()+interval '120 seconds' WHERE id=$1`, id)
		require.NoError(t, err)
		replaced := claim(t, current, id)
		require.NotEqual(t, *initial.token, *replaced.token)
		ok, err := old.ClaimForExecution(ctx, id)
		require.NoError(t, err)
		require.False(t, ok)
		ok, err = old.RenewExecution(ctx)
		require.NoError(t, err)
		require.False(t, ok)
		tx = begin(t, a)
		writeOperationExecutionFacts(t, ctx, tx, id)
		require.ErrorIs(t, old.RecordEffect(ctx, tx), kanamerepo.ErrSourceUnconfirmed)
		require.NoError(t, tx.Rollback(ctx))
		require.ErrorIs(t, old.MarkDone(ctx, id, response), kanamerepo.ErrSourceUnconfirmed)
		require.ErrorIs(t, old.MarkError(ctx, id, failure), kanamerepo.ErrSourceUnconfirmed)
		require.Equal(t, replaced, readOperationExecution(t, ctx, c, id))
		requireOperationExecutionFacts(t, ctx, c, id)

		tx = begin(t, b)
		writeOperationExecutionFacts(t, ctx, tx, id)
		require.NoError(t, current.RecordEffect(ctx, tx))
		require.NoError(t, tx.Commit(ctx))
		require.NoError(t, current.MarkDone(ctx, id, response))
		require.ErrorIs(t, old.MarkError(ctx, id, failure), operations.ErrAlreadyDone)
		applied := "applied"
		replaced.done, replaced.effect = true, &applied
		replaced.responseType, replaced.response = &response.TypeUrl, response.Value
		require.Equal(t, replaced, readOperationExecution(t, ctx, c, id))
		requireOperationExecutionFacts(t, ctx, c, id, "audit", "effect", "outbox")
	})

	t.Run("lost-effect-commit-reply-witness-wins", func(t *testing.T) {
		const id = "lro-effect-lost-commit"
		admit(t, id)
		attempt := repos[0].NewOperationExecution(id)
		foreign := repos[1].NewOperationExecution(id)
		expected := claim(t, attempt, id)
		priorBackend := backend(t, a)
		tx := begin(t, a)
		writeOperationExecutionFacts(t, ctx, tx, id)
		require.NoError(t, attempt.RecordEffect(ctx, tx))

		// An invocation without a claim must already be refused while the
		// effect transaction is still open. A third replica can read the
		// original state until COMMIT.
		require.ErrorIs(t, foreign.MarkError(ctx, id, failure), kanamerepo.ErrSourceUnconfirmed)
		require.Equal(t, expected, readOperationExecution(t, ctx, c, id))
		requireOperationExecutionFacts(t, ctx, c, id)

		loss := armLoss(t, faults)
		commit := asyncOperationExecution(func() (struct{}, error) { return struct{}{}, tx.Commit(ctx) })
		waitForLostReply(t, loss)
		require.Eventually(t, func() bool {
			state := readOperationExecution(t, ctx, c, id)
			return state.effect != nil && *state.effect == "applied"
		}, 5*time.Second, 10*time.Millisecond)
		applied := "applied"
		expected.effect = &applied
		require.Equal(t, expected, readOperationExecution(t, ctx, c, id))
		requireOperationExecutionFacts(t, ctx, c, id, "audit", "effect", "outbox")
		require.ErrorIs(t, foreign.MarkError(ctx, id, failure), kanamerepo.ErrSourceUnconfirmed)
		close(loss.release)

		require.Error(t, awaitOperationExecution(t, ctx, commit).err)
		require.NotEqual(t, priorBackend, backend(t, a))
		ok, err := attempt.ClaimForExecution(ctx, id)
		require.NoError(t, err)
		require.False(t, ok)
		ok, err = attempt.RenewExecution(ctx)
		require.NoError(t, err)
		require.False(t, ok)
		require.NoError(t, attempt.MarkError(ctx, id, failure))
		expected.done = true
		require.Equal(t, expected, readOperationExecution(t, ctx, c, id))
		requireOperationExecutionFacts(t, ctx, c, id, "audit", "effect", "outbox")
		require.ErrorIs(t, attempt.MarkDone(ctx, id, response), operations.ErrAlreadyDone)
		require.Equal(t, expected, readOperationExecution(t, ctx, c, id))
	})

	t.Run("releases-single-connection-before-work", func(t *testing.T) {
		const id = "lro-dispatch-pool"
		admit(t, id)
		reached, release := make(chan struct{}), make(chan struct{})
		workCtx, stop := context.WithCancel(ctx)
		defer stop()
		shared.RunOperation(workCtx, repos[0], id, func(ctx context.Context) (*anypb.Any, error) {
			close(reached)
			select {
			case <-release:
			case <-workCtx.Done():
				return nil, workCtx.Err()
			}
			tx, err := a.Begin(ctx)
			if err != nil {
				return nil, err
			}
			defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
			if _, err := tx.Exec(ctx, insertOperationExecutionFacts, id); err != nil {
				return nil, err
			}
			if err := shared.RecordOperationEffect(ctx, tx); err != nil {
				return nil, err
			}
			return response, tx.Commit(ctx)
		})
		select {
		case <-reached:
		case <-ctx.Done():
			t.Fatal("dispatcher did not reach the worker")
		}
		require.Zero(t, a.Stat().AcquiredConns())
		probe, stopProbe := context.WithTimeout(ctx, 3*time.Second)
		defer stopProbe()
		require.NoError(t, a.Ping(probe), "the only connection must be usable while the worker is paused")
		close(release)
		require.Eventually(t, func() bool {
			return readOperationExecution(t, ctx, c, id).done
		}, 5*time.Second, 10*time.Millisecond)
		final := readOperationExecution(t, ctx, c, id)
		require.NotNil(t, final.effect)
		require.Equal(t, "applied", *final.effect)
		require.NotNil(t, final.responseType)
		require.Equal(t, response.TypeUrl, *final.responseType)
		require.Equal(t, response.Value, final.response)
		require.Nil(t, final.errorCode)
		requireOperationExecutionFacts(t, ctx, c, id, "audit", "effect", "outbox")
		for _, pool := range replicas {
			require.Eventually(t, func() bool { return pool.Stat().AcquiredConns() == 0 }, 3*time.Second, 10*time.Millisecond)
			require.NoError(t, pool.Ping(ctx))
			require.Zero(t, pool.Stat().AcquiredConns())
		}
	})

	t.Run("lost-first-claim-cannot-adopt-new-epoch", func(t *testing.T) {
		const id = "lro-claim-lost-epoch"
		admit(t, id)
		attempt := repos[0].NewOperationExecution(id)
		loss := armLoss(t, claimCommitLoss)
		done := asyncOperationExecution(func() (bool, error) { return attempt.ClaimForExecution(ctx, id) })
		waitForLostReply(t, loss)
		var committed operationExecutionState
		require.Eventually(t, func() bool {
			committed = readOperationExecution(t, ctx, c, id)
			return committed.token != nil
		}, 5*time.Second, 10*time.Millisecond)
		rebindOperationExecution(t, ctx, owner, false, id)
		close(loss.release)
		outcome := awaitOperationExecution(t, ctx, done)
		require.Error(t, outcome.err)
		require.False(t, outcome.value)

		ok, err := attempt.ClaimForExecution(ctx, id)
		require.NoError(t, err)
		require.False(t, ok)
		ok, err = attempt.RenewExecution(ctx)
		require.NoError(t, err)
		require.False(t, ok)
		require.Equal(t, committed, readOperationExecution(t, ctx, c, id))
	})
}
