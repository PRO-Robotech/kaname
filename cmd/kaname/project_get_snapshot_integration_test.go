// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/multitracer"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
)

func TestPublishedFullProjectGetUsesOnePrimaryConfirmation(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	ctx, owner, _, logger := bootRolesOnLiveBase(t)
	trace := &projectGetSnapshotTrace{}
	world := newMembershipLatencyWorld(t, ctx, owner, logger,
		membershipLatencySettings{authority: "published-full", samples: 1, runtimeMaxConns: 3},
		membershipLatencyStartupObserver{runtimePool: trace.runtimePool, rpc: trace.observeRPC})
	require.Equal(t, []membershipLatencyPools{{Runtime: 3, Writer: 2}, {Runtime: 3, Writer: 2}}, world.pools)
	bearer := world.bearer(t, ctx, world.targets[0].user, false)

	for i, node := range world.nodes {
		t.Run(fmt.Sprintf("replica-%d", i+1), func(t *testing.T) {
			// This member holds an ordinary project grant in each account.
			// Repeating A checks that the confirmation is fresh for each call.
			for _, project := range []string{world.projectA, world.projectB, world.projectA} {
				callCtx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
				got, err := node.projects.Get(membershipProfileBearer(callCtx, bearer), &iamv1.GetProjectRequest{ProjectId: project})
				cancel()
				require.NoError(t, err)
				require.Equal(t, project, got.GetId())
				requireOneProjectGetSnapshot(t, trace.take())
			}
		})
	}
}

func requireOneProjectGetSnapshot(t *testing.T, calls [][]projectGetSnapshotEvent) {
	t.Helper()
	require.Len(t, calls, 1, "one server observation per completed Project.Get")
	events := calls[0]
	phases := make([]string, 0, len(events))
	confirmations := 0
	for _, event := range events {
		require.False(t, event.failed, "SQL failed during %s", event.phase)
		phases = append(phases, event.phase)
		if event.phase == "full-confirmation" {
			confirmations++
		}
	}
	require.Equal(t, 1, confirmations, "FULL confirmations in this RPC, observed phases %v", phases)
	require.Equal(t, []string{"begin-repeatable-read", "full-confirmation", "project-row", "rollback"}, phases)
	require.NotZero(t, events[0].backend)
	for _, event := range events[1:] {
		require.Equal(t, events[0].backend, event.backend, "same primary connection for %s", event.phase)
	}
	require.Equal(t, byte('T'), events[1].txStatus)
	require.Equal(t, byte('T'), events[2].txStatus)
}

type projectGetSnapshotEvent struct {
	phase    string
	backend  uint32
	txStatus byte
	failed   bool
}

type projectGetSnapshotCall struct{}
type projectGetSnapshotSQL struct{}

type projectGetSnapshotTrace struct {
	mu        sync.Mutex
	completed [][]projectGetSnapshotEvent
}

func (trace *projectGetSnapshotTrace) runtimePool(t *testing.T, ctx context.Context, runtime *pgxpool.Pool) *pgxpool.Pool {
	t.Helper()
	cfg := runtime.Config()
	if previous := cfg.ConnConfig.Tracer; previous != nil {
		combined := multitracer.New(previous, trace)
		if _, batches := previous.(pgx.BatchTracer); batches {
			cfg.ConnConfig.Tracer = combined
		} else {
			cfg.ConnConfig.Tracer = fullStartupDiagnosticQueryOnly{combined}
		}
	} else {
		cfg.ConnConfig.Tracer = trace
	}
	runtime.Close()
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	return pool
}

func (trace *projectGetSnapshotTrace) observeRPC(ctx context.Context, req any, info *grpc.UnaryServerInfo,
	handler grpc.UnaryHandler,
) (any, error) {
	if info.FullMethod != iamv1.ProjectService_Get_FullMethodName {
		return handler(ctx, req)
	}
	var events []projectGetSnapshotEvent
	out, err := handler(context.WithValue(ctx, projectGetSnapshotCall{}, &events), req)
	trace.mu.Lock()
	trace.completed = append(trace.completed, events)
	trace.mu.Unlock()
	return out, err
}

func (trace *projectGetSnapshotTrace) TraceQueryStart(ctx context.Context, conn *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	if ctx.Value(projectGetSnapshotCall{}) == nil {
		return ctx
	}
	sql := strings.Join(strings.Fields(strings.ToLower(data.SQL)), " ")
	var phase string
	switch {
	case strings.HasPrefix(sql, "begin") && strings.Contains(sql, "repeatable read") && strings.Contains(sql, "read only"):
		phase = "begin-repeatable-read"
	case strings.HasPrefix(sql, "begin"):
		phase = "begin"
	case strings.Contains(sql, "kaname.authority_full_contract_validate_v3("):
		phase = "full-confirmation"
	case strings.Contains(sql, " from projects where id = $1"):
		phase = "project-row"
	case sql == "rollback" || sql == "commit":
		phase = sql
	default:
		return ctx
	}
	event := projectGetSnapshotEvent{phase: phase, backend: conn.PgConn().PID(), txStatus: conn.PgConn().TxStatus()}
	return context.WithValue(ctx, projectGetSnapshotSQL{}, event)
}

func (trace *projectGetSnapshotTrace) TraceQueryEnd(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryEndData) {
	event, ok := ctx.Value(projectGetSnapshotSQL{}).(projectGetSnapshotEvent)
	if !ok {
		return
	}
	events := ctx.Value(projectGetSnapshotCall{}).(*[]projectGetSnapshotEvent)
	event.failed = data.Err != nil
	trace.mu.Lock()
	*events = append(*events, event)
	trace.mu.Unlock()
}

func (trace *projectGetSnapshotTrace) take() [][]projectGetSnapshotEvent {
	trace.mu.Lock()
	defer trace.mu.Unlock()
	calls := trace.completed
	trace.completed = nil
	return calls
}
