// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"errors"
	"log/slog"
	"math/rand/v2"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// A rejected full population snapshot is shared by every account in this
// database. Schedule only the next Revoke attempt on that exact error. The
// original request, all other writers and unrelated retries ignore this key.
// Losing the control session affects scheduling only. A fresh RR census and
// both signed RC comparisons remain mandatory on the ordinary backend.
const (
	withdrawalPopulationTurn = 1262569350
	withdrawalTurnBudget     = 5 * time.Second
	withdrawalProbeInterval  = 50 * time.Millisecond
	withdrawalSpareBudget    = 50 * time.Millisecond
)

func releaseWithdrawalTurn(tx pgx.Tx) error {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	// pgxpool releases the seat on every exit and retires a broken backend.
	return tx.Rollback(ctx)
}

func (s *bindingWithdrawalStage) close() {
	// The writer has already committed or rolled back. Failure to return
	// the independent scheduling seat cannot classify or replay its effect.
	defer s.bindingStage.close()
	if turn := s.turn; turn != nil {
		s.turn = nil
		if err := releaseWithdrawalTurn(turn); err != nil {
			slog.Warn("binding withdrawal scheduling transaction did not confirm rollback")
		}
	}
}

// tryWithdrawalTurn returns no resources on a busy key. A connection with an
// advisory lock cannot be used for the signed writer entry. Only the winner
// asks this same pool for a second seat, with a short, bounded wait.
func tryWithdrawalTurn(ctx context.Context, pool *pgxpool.Pool) (*pgxpool.Conn, pgx.Tx, error) {
	tx, err := pool.BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, nil, err
	}
	transferred := false
	defer func() {
		if !transferred {
			if err := releaseWithdrawalTurn(tx); err != nil {
				slog.Warn("binding withdrawal scheduling probe did not confirm rollback")
			}
		}
	}()
	var won bool
	if err = tx.QueryRow(ctx, "SELECT pg_catalog.pg_try_advisory_xact_lock($1::integer,0)", withdrawalPopulationTurn).Scan(&won); err != nil || !won {
		return nil, nil, err
	}
	spare, cancel := context.WithTimeout(ctx, withdrawalSpareBudget)
	defer cancel()
	writer, err := pool.Acquire(spare)
	if err != nil {
		// A failed checkout is different from losing the scheduling race.
		// Release the probe and let the ordinary writer use its single seat.
		return nil, nil, err
	}
	transferred = true
	return writer, tx, nil
}

func acquireWithdrawalBackend(ctx context.Context, pool *pgxpool.Pool, repeated bool) (*pgxpool.Conn, pgx.Tx, error) {
	ordinary := func() (*pgxpool.Conn, pgx.Tx, error) {
		conn, err := pool.Acquire(ctx)
		return conn, nil, err
	}
	if !repeated {
		return ordinary()
	}
	// Keep the one-connection path for small pools. The standard operator
	// pool has ten seats. No separate pool or extra database login is needed.
	stats := pool.Stat()
	if stats.MaxConns() < 3 {
		return ordinary()
	}
	// Leave time for discovery and the actual mutation on short requests.
	budget := withdrawalTurnBudget
	if deadline, ok := ctx.Deadline(); ok {
		budget = min(budget, time.Until(deadline)/2)
	}
	schedule, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	for attempts := 0; attempts < int(withdrawalTurnBudget/withdrawalProbeInterval); attempts++ {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		if schedule.Err() != nil {
			break
		}
		// This is a hint only: admission is still safe if the pool fills
		// between sampling, beginning the control transaction and checkout.
		if pool.Stat().AcquiredConns() > stats.MaxConns()-3 {
			// Do not wait for a second seat when a single writer can proceed.
			break
		}
		writer, turn, err := tryWithdrawalTurn(schedule, pool)
		if writer != nil {
			return writer, turn, nil
		}
		if err != nil {
			// No discovery or mutation has started. A broken probe does not
			// spend a business attempt. The caller's cancellation still wins.
			if schedule.Err() == nil && !errors.Is(err, context.DeadlineExceeded) {
				slog.Warn("binding withdrawal scheduling probe unavailable")
			}
			break
		}
		select {
		case <-schedule.Done():
		case <-time.After(withdrawalProbeInterval + rand.N(withdrawalProbeInterval/2)):
		}
	}
	// Saturation or a stalled coordinator cannot permanently block a new
	// ordinary attempt. Its original context and attempt count still apply.
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	return ordinary()
}
