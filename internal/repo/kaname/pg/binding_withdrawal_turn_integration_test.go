// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/pgtest"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
)

// Fail the single scheduling query on this test's own connection before
// any discovery starts. The request context and the pool remain usable.
type withdrawalProbeLoss struct {
	fired bool
	err   error
}

func (l *withdrawalProbeLoss) TraceQueryStart(ctx context.Context, conn *pgx.Conn, q pgx.TraceQueryStartData) context.Context {
	if strings.HasPrefix(q.SQL, "SELECT pg_catalog.pg_try_advisory_xact_lock(") && !l.fired {
		l.fired = true
		l.err = conn.Close(ctx)
	}
	return ctx
}
func (*withdrawalProbeLoss) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

// Occupy both spare seats after the capacity check and return them as
// soon as the probe rolls back. A new probe would appear to have capacity.
type withdrawalSeatRace struct {
	pool             *pgxpool.Pool
	held             []*pgxpool.Conn
	borrowed, probes int
}

func (r *withdrawalSeatRace) TraceQueryStart(ctx context.Context, _ *pgx.Conn, q pgx.TraceQueryStartData) context.Context {
	if strings.HasPrefix(q.SQL, "SELECT pg_catalog.pg_try_advisory_xact_lock(") {
		r.probes++
		if r.probes == 1 {
			r.held = r.pool.AcquireAllIdle(ctx)
			r.borrowed = len(r.held)
		}
	}
	return ctx
}

func (r *withdrawalSeatRace) TraceQueryEnd(_ context.Context, _ *pgx.Conn, q pgx.TraceQueryEndData) {
	if q.CommandTag.String() == "ROLLBACK" {
		r.release()
	}
}

func (r *withdrawalSeatRace) release() {
	for _, seat := range r.held {
		seat.Release()
	}
	r.held = nil
}

func TestBindingWithdrawalRetryCapacity(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL 16")
	}
	dsn := pgtest.NewEmptyDB(t)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	poolFor := func(t *testing.T, size int32, after func(*pgx.Conn) bool, tracer pgx.QueryTracer) *pgxpool.Pool {
		t.Helper()
		cfg, err := pgxpool.ParseConfig(dsn)
		require.NoError(t, err)
		cfg.MaxConns = size
		cfg.MinConns = 0
		cfg.MinIdleConns = 0
		cfg.AfterRelease = after
		cfg.ConnConfig.Tracer = tracer
		pool, err := pgxpool.NewWithConfig(ctx, cfg)
		require.NoError(t, err)
		t.Cleanup(pool.Close)
		return pool
	}
	free := func(t *testing.T, p *pgxpool.Pool) {
		t.Helper()
		require.Eventually(t, func() bool { return p.Stat().AcquiredConns() == 0 }, time.Second, time.Millisecond)
	}
	hold := func(t *testing.T, p *pgxpool.Pool) *bindingWithdrawalStage {
		t.Helper()
		conn, turn, err := acquireWithdrawalBackend(ctx, p, true)
		require.NoError(t, err)
		stage := &bindingWithdrawalStage{turn: turn, bindingStage: &bindingStage{conn: conn}}
		t.Cleanup(stage.close)
		require.True(t, turn != nil)
		require.NotEqual(t, conn.Conn().PgConn().PID(), turn.Conn().PgConn().PID())
		var clean bool
		require.NoError(t, conn.QueryRow(ctx, `SELECT pg_current_xact_id_if_assigned() IS NULL AND
 NOT EXISTS(SELECT FROM pg_locks WHERE pid=pg_backend_pid() AND locktype='advisory')`).Scan(&clean))
		require.True(t, clean)
		return stage
	}

	t.Run("first attempt and cancelled contender", func(t *testing.T) {
		holder := poolFor(t, 3, nil, nil)
		owner := hold(t, holder)
		seen := make(chan struct{})
		var once sync.Once
		other := poolFor(t, 3, func(*pgx.Conn) bool { once.Do(func() { close(seen) }); return true }, nil)
		waiting, stop := context.WithCancel(ctx)
		defer stop()
		done := make(chan error, 1)
		go func() {
			conn, turn, err := acquireWithdrawalBackend(waiting, other, true)
			if conn != nil {
				conn.Release()
			}
			if turn != nil {
				_ = releaseWithdrawalTurn(turn)
			}
			done <- err
		}()
		select {
		case <-seen:
		case <-ctx.Done():
			t.Fatal("no completed scheduling probe")
		}
		stop()
		require.ErrorIs(t, <-done, context.Canceled)
		free(t, other)
		for _, p := range []*pgxpool.Pool{holder, other} {
			conn, turn, err := acquireWithdrawalBackend(ctx, p, false)
			require.NoError(t, err)
			err = conn.Ping(ctx)
			conn.Release()
			require.True(t, turn == nil)
			require.NoError(t, err)
		}
		owner.close()
		free(t, holder)
		next := hold(t, other)
		next.close()
		free(t, other)
	})
	t.Run("one or two seats", func(t *testing.T) {
		for _, n := range []int32{1, 2} {
			p := poolFor(t, n, nil, nil)
			conn, turn, err := acquireWithdrawalBackend(ctx, p, true)
			require.NoError(t, err)
			require.EqualValues(t, 1, p.Stat().AcquiredConns())
			conn.Release()
			require.True(t, turn == nil)
			free(t, p)
		}
	})

	t.Run("no spare seat", func(t *testing.T) {
		p := poolFor(t, 3, nil, nil)
		a, err := p.Acquire(ctx)
		require.NoError(t, err)
		defer a.Release()
		b, err := p.Acquire(ctx)
		require.NoError(t, err)
		defer b.Release()
		// One idle seat, then none, then two. The optional scheduling
		// transaction must not consume the seat needed by the writer.
		ready, stop := context.WithTimeout(ctx, time.Second)
		defer stop()
		conn, turn, err := acquireWithdrawalBackend(ready, p, true)
		require.NoError(t, err)
		defer conn.Release()
		require.True(t, turn == nil)
		require.NoError(t, conn.Ping(ready))
		require.EqualValues(t, 3, p.Stat().AcquiredConns())
		waiting, cancelWait := context.WithTimeout(ctx, 125*time.Millisecond)
		defer cancelWait()
		blocked, turn, err := acquireWithdrawalBackend(waiting, p, true)
		require.ErrorIs(t, err, context.DeadlineExceeded)
		require.True(t, turn == nil && blocked == nil)
		conn.Release()
		b.Release()
		single, turn, err := acquireWithdrawalBackend(ready, p, true)
		require.NoError(t, err)
		single.Release()
		require.True(t, turn == nil)
		a.Release()
		next := hold(t, p)
		next.close()
		free(t, p)
	})
	t.Run("last seat during probe", func(t *testing.T) {
		race := &withdrawalSeatRace{}
		p := poolFor(t, 3, nil, race)
		race.pool = p
		defer race.release()
		for range 3 {
			conn, err := p.Acquire(ctx)
			require.NoError(t, err)
			race.held = append(race.held, conn)
		}
		race.release()
		free(t, p)
		conn, turn, err := acquireWithdrawalBackend(ctx, p, true)
		require.NoError(t, err)
		defer conn.Release()
		if turn != nil {
			defer func() { _ = releaseWithdrawalTurn(turn) }()
		}
		require.NoError(t, conn.Ping(ctx))
		require.Equal(t, 2, race.borrowed, "checkout lost both spare seats")
		require.Empty(t, race.held, "the scheduling transaction rolled back")
		require.Equal(t, 1, race.probes, "use the released seat without another probe")
		require.True(t, turn == nil)
		conn.Release()
		free(t, p)
	})
	t.Run("loss of scheduling session before discovery", func(t *testing.T) {
		loss := &withdrawalProbeLoss{}
		p := poolFor(t, 3, nil, loss)
		conn, turn, err := acquireWithdrawalBackend(ctx, p, true)
		require.NoError(t, err)
		if turn != nil {
			defer func() { _ = releaseWithdrawalTurn(turn) }()
		}
		defer conn.Release()
		require.True(t, loss.fired)
		require.NoError(t, loss.err)
		require.True(t, turn == nil)
		require.NoError(t, conn.Ping(ctx))
		conn.Release()
		free(t, p)
		next := hold(t, p)
		next.close()
		free(t, p)
	})
	t.Run("loss of scheduling session after commit", func(t *testing.T) {
		first, second := poolFor(t, 3, nil, nil), poolFor(t, 3, nil, nil)
		stage := hold(t, first)
		_, err := stage.conn.Exec(ctx, `CREATE TABLE public.withdrawal_turn_receipt(n int PRIMARY KEY)`)
		require.NoError(t, err)
		business, err := stage.conn.Begin(ctx)
		require.NoError(t, err)
		_, err = business.Exec(ctx, `INSERT INTO public.withdrawal_turn_receipt VALUES(1)`)
		require.NoError(t, err)
		require.NoError(t, business.Commit(ctx))
		require.NoError(t, stage.turn.Conn().Close(ctx))
		stage.close()
		free(t, first)
		next := hold(t, second)
		var count int
		require.NoError(t, next.conn.QueryRow(ctx, "SELECT count(*) FROM public.withdrawal_turn_receipt").Scan(&count))
		require.Equal(t, 1, count)
		next.close()
		free(t, second)
	})
}
