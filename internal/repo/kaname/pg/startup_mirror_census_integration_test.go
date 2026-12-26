// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"

	"github.com/PRO-Robotech/corelib/pgtest"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
)

func TestStartupMirrorCensusCancellationAndIndependentKeys(t *testing.T) {
	if testing.Short() {
		t.Skip("PostgreSQL 16 integration")
	}
	dsn := setupTestDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	gate := newStartupMirrorBarrier("AS repairable")
	first := newStartupMirrorPool(t, ctx, dsn, gate)
	second := newStartupMirrorPool(t, ctx, dsn, nil)

	const objectType = "vpc.network"
	const revision = "census-cancellation"
	insertMirrorRow(t, ctx, second, objectType, "orphan-held", "", "")
	insertDanglingMirrorRow(t, ctx, second, objectType)

	firstAdapter := kanamepg.NewOrphanMirrorAdapter(first).ForRelease(revision)
	secondAdapter := kanamepg.NewOrphanMirrorAdapter(second).ForRelease(revision)
	stopped, abort := context.WithCancel(ctx)
	defer abort()
	done := make(chan error, 1)
	go func() {
		_, _, _, err := firstAdapter.ScanOrphanMirrors(stopped, 10)
		done <- err
	}()
	waitStartupMirror(t, ctx, gate.entered)
	require.EqualValues(t, 1, first.Stat().AcquiredConns())

	// The first scan has read its count and still holds its transaction lock.
	// Old session-based readers use the same lock namespace and key.
	var legacyAcquired bool
	require.NoError(t, second.QueryRow(ctx, `SELECT pg_try_advisory_lock($1)`, int64(0x4F_4D_53_57)).Scan(&legacyAcquired))
	require.False(t, legacyAcquired)
	executed, _, _, err := secondAdapter.ScanOrphanMirrors(ctx, 10)
	require.NoError(t, err)
	require.False(t, executed)

	dangling := kanamepg.NewDanglingProjectMirrorAdapter(second).ForRelease(revision)
	executed, total, rows, orphans, err := dangling.ScanDanglingProjectMirrors(ctx, 10)
	require.NoError(t, err)
	require.True(t, executed, "the named-parent census has an independent key")
	require.Equal(t, 2, total)
	require.Equal(t, 1, orphans)
	require.Len(t, rows, 1)

	abort()
	require.ErrorIs(t, waitStartupMirror(t, ctx, done), context.Canceled)

	// Cancellation does not leave a completed marker or a session lock.
	executed, total, recovered, err := secondAdapter.ScanOrphanMirrors(ctx, 10)
	require.NoError(t, err)
	require.True(t, executed)
	require.Equal(t, 2, total)
	require.Equal(t, []seed.OrphanMirrorRow{{ObjectType: objectType, ObjectID: "orphan-held"}}, recovered)
	executed, _, _, err = firstAdapter.ScanOrphanMirrors(ctx, 10)
	require.NoError(t, err, "the one-slot pool can read the committed marker after cancellation")
	require.False(t, executed, "another instance completed this release")

	executed, _, _, _, err = dangling.ScanDanglingProjectMirrors(ctx, 10)
	require.NoError(t, err)
	require.False(t, executed)
	executed, _, _, _, err = dangling.ForRelease("new-release").ScanDanglingProjectMirrors(ctx, 10)
	require.NoError(t, err)
	require.True(t, executed, "a different release needs a fresh scan")
}

func TestStartupMirrorCensusCountAndListShareSnapshot(t *testing.T) {
	if testing.Short() {
		t.Skip("PostgreSQL 16 integration")
	}
	type observation struct {
		executed bool
		total    int
		named    int
		orphans  int
		err      error
	}
	cases := []struct {
		name, sql, project string
		scan               func(context.Context, *pgxpool.Pool) observation
	}{
		{
			name: "missing-parent",
			sql:  "AS repairable",
			scan: func(ctx context.Context, pool *pgxpool.Pool) observation {
				executed, total, rows, err := kanamepg.NewOrphanMirrorAdapter(pool).ScanOrphanMirrors(ctx, 10)
				return observation{executed: executed, total: total, named: len(rows), orphans: len(rows), err: err}
			},
		},
		{
			name:    "dangling-project",
			sql:     "count(*) OVER () AS total",
			project: "prj-dangling-census",
			scan: func(ctx context.Context, pool *pgxpool.Pool) observation {
				executed, total, rows, orphans, err := kanamepg.NewDanglingProjectMirrorAdapter(pool).ScanDanglingProjectMirrors(ctx, 10)
				return observation{executed: executed, total: total, named: len(rows), orphans: orphans, err: err}
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dsn := setupTestDB(t)
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			gate := newStartupMirrorBarrier(tc.sql)
			reader := newStartupMirrorPool(t, ctx, dsn, gate)
			writer := newStartupMirrorPool(t, ctx, dsn, nil)
			insertMirrorRow(t, ctx, writer, "vpc.network", "before-snapshot", tc.project, "")

			result := make(chan observation, 1)
			go func() { result <- tc.scan(ctx, reader) }()
			waitStartupMirror(t, ctx, gate.entered)
			insertMirrorRow(t, ctx, writer, "vpc.network", "after-count", tc.project, "")
			close(gate.resume)
			require.Equal(t, observation{executed: true, total: 1, named: 1, orphans: 1},
				waitStartupMirror(t, ctx, result), "list must see the same snapshot as count")
			require.Equal(t, observation{executed: true, total: 2, named: 2, orphans: 2},
				tc.scan(ctx, reader), "unstamped calls acquire a fresh snapshot")
		})
	}
}

func TestStartupMirrorCensusOwnerRepairIgnoresReleaseMarker(t *testing.T) {
	if testing.Short() {
		t.Skip("PostgreSQL 16 integration")
	}
	dsn := setupTestDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	pool := newStartupMirrorPool(t, ctx, dsn, nil)
	_, project := seedAccountProjectForMirror(t, ctx, pool, "census-owner")
	const objectType, objectID = "vpc.network", "net-owner-census"
	insertMirrorRow(t, ctx, pool, objectType, objectID, "", "")
	insertParentEdge(t, ctx, pool, "vpc_network", objectID, "project", project, 1)
	repo := kanamepg.New(pool, nil)
	require.NoError(t, repo.PrepareAuthorityBundle(ctx, semanticBundleDB(t, ctx, pool)))

	const revision = "owner-release"
	runtime := kanamepg.NewOrphanMirrorAdapter(pool).ForRelease(revision)
	cfg := seed.OrphanMirrorConfig{Logger: slog.New(slog.DiscardHandler)}
	report, err := seed.NewOrphanMirrorSweeper(runtime, cfg).RunOnce(ctx)
	require.NoError(t, err)
	require.Contains(t, report.NeedsOwnerRepair, seed.OrphanMirrorRow{
		ObjectType: objectType, ObjectID: objectID, RepairableFromChain: true,
	})
	require.Zero(t, report.Repaired)
	require.Nil(t, runtime.OwnerRepair(), "startup has no write capability")
	const marker = `SELECT finished_at FROM kaname.startup_sweep_schedule WHERE kind=$1`
	const key = int64(0x4F_4D_53_57)
	var before time.Time
	require.NoError(t, pool.QueryRow(ctx, marker, key).Scan(&before))

	owner, err := runtime.ForOwnerRepair(ctx)
	require.NoError(t, err)
	sweep := seed.NewOrphanMirrorSweeper(owner.ForRelease(revision), cfg)
	report, err = sweep.RunOnce(ctx)
	require.NoError(t, err)
	require.True(t, report.Executed)
	require.Equal(t, 1, report.Repaired, "signed repair can reuse the only pool connection")
	found, _ := mirrorParents(t, ctx, pool, objectType, objectID)
	require.Equal(t, project, found)

	report, err = sweep.RunOnce(ctx)
	require.NoError(t, err)
	require.True(t, report.Executed, "manual repair does not write a release marker")
	require.Zero(t, report.Orphans)
	var after time.Time
	require.NoError(t, pool.QueryRow(ctx, marker, key).Scan(&after))
	require.Equal(t, before, after)
}

type startupMirrorBarrier struct {
	sql     string
	once    sync.Once
	entered chan struct{}
	resume  chan struct{}
}

func newStartupMirrorBarrier(sql string) *startupMirrorBarrier {
	return &startupMirrorBarrier{sql: sql, entered: make(chan struct{}), resume: make(chan struct{})}
}

func (b *startupMirrorBarrier) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	if strings.Contains(data.SQL, b.sql) {
		b.once.Do(func() {
			close(b.entered)
			select {
			case <-ctx.Done():
			case <-b.resume:
			}
		})
	}
	return ctx
}

func (*startupMirrorBarrier) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

func newStartupMirrorPool(t *testing.T, ctx context.Context, dsn string, tracer pgx.QueryTracer) *pgxpool.Pool {
	t.Helper()
	cfg, err := pgxpool.ParseConfig(dsn)
	require.NoError(t, err)
	cfg.MaxConns, cfg.MinConns, cfg.MinIdleConns = 1, 0, 0
	cfg.ConnConfig.Tracer = tracer
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	require.NoError(t, err)
	pgtest.ClosePoolAtEnd(t, pool)
	return pool
}

func waitStartupMirror[T any](t *testing.T, ctx context.Context, done <-chan T) T {
	t.Helper()
	select {
	case result := <-done:
		return result
	case <-ctx.Done():
		t.Fatalf("mirror census did not finish before the test deadline: %v", ctx.Err())
		var zero T
		return zero
	}
}
