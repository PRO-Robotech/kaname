// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

const bindingProjectPopulationChanged = "full policy population changed"

type bindingProjectWithdrawalBarrier struct {
	allReady  chan struct{}
	cancelled <-chan struct{}
	want      int32
	arrived   atomic.Int32
}

func (b *bindingProjectWithdrawalBarrier) wait(ctx context.Context) {
	if b.arrived.Add(1) == b.want {
		close(b.allReady)
	}
	select {
	case <-b.allReady:
	case <-b.cancelled:
	case <-ctx.Done():
	}
}

type bindingProjectWithdrawalTraceKey struct{}

type bindingProjectWithdrawalSQLFailure struct {
	state             string
	populationChanged bool
}

type bindingProjectWithdrawalAttempt struct {
	failures   map[bindingProjectWithdrawalSQLFailure]int
	committed  bool
	rolledBack bool
}

type bindingProjectWithdrawalTrace struct {
	barrier                 *bindingProjectWithdrawalBarrier
	mu                      sync.Mutex
	discoveryPID, writerPID uint32
	discoveryCommitted      bool
	attempts                []bindingProjectWithdrawalAttempt
	schedulingProbes        int
}

type bindingProjectWithdrawalTracer struct{ *bindingProjectAdmissionTrace }

func (tr bindingProjectWithdrawalTracer) TraceQueryStart(ctx context.Context, conn *pgx.Conn, q pgx.TraceQueryStartData) context.Context {
	if sample, ok := ctx.Value(bindingProjectWithdrawalTraceKey{}).(*bindingProjectWithdrawalTrace); ok {
		if first := sample.start(conn.PgConn().PID(), q.SQL); first {
			// Every first RR has committed on its own backend when the
			// last participant arrives. No first RC has been sent yet.
			sample.barrier.wait(ctx)
		}
	}
	return tr.bindingProjectAdmissionTrace.TraceQueryStart(ctx, conn, q)
}

func (s *bindingProjectWithdrawalTrace) start(pid uint32, sql string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case strings.HasPrefix(sql, "SELECT pg_catalog.pg_try_advisory_xact_lock("):
		s.schedulingProbes++
	case strings.HasPrefix(sql, "CREATE TEMP TABLE kaname_binding_withdrawal_headers"):
		s.discoveryPID, s.discoveryCommitted = pid, false
	case sql == "begin isolation level read committed" && s.discoveryCommitted && s.discoveryPID == pid:
		s.discoveryPID, s.discoveryCommitted = 0, false
		s.writerPID = pid
		s.attempts = append(s.attempts, bindingProjectWithdrawalAttempt{})
		return len(s.attempts) == 1
	}
	return false
}

func (tr bindingProjectWithdrawalTracer) TraceQueryEnd(ctx context.Context, conn *pgx.Conn, q pgx.TraceQueryEndData) {
	if sample, ok := ctx.Value(bindingProjectWithdrawalTraceKey{}).(*bindingProjectWithdrawalTrace); ok {
		sample.end(conn.PgConn().PID(), q)
	}
	tr.bindingProjectAdmissionTrace.TraceQueryEnd(ctx, conn, q)
}

func (s *bindingProjectWithdrawalTrace) end(pid uint32, q pgx.TraceQueryEndData) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.discoveryPID == pid && q.Err == nil && q.CommandTag.String() == "COMMIT" {
		s.discoveryCommitted = true
	}
	if s.writerPID != pid {
		return
	}
	a := &s.attempts[len(s.attempts)-1]
	var pgErr *pgconn.PgError
	if errors.As(q.Err, &pgErr) {
		if a.failures == nil {
			a.failures = make(map[bindingProjectWithdrawalSQLFailure]int)
		}
		failure := bindingProjectWithdrawalSQLFailure{state: pgErr.Code, populationChanged: pgErr.Message == bindingProjectPopulationChanged}
		a.failures[failure]++
	}
	if q.Err == nil {
		switch q.CommandTag.String() {
		case "COMMIT":
			a.committed = true
			s.writerPID = 0
		case "ROLLBACK":
			a.rolledBack = true
			s.writerPID = 0
		}
	}
}
