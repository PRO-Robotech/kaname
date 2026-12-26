// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"testing"
	"time"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/migrations"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/stretchr/testify/require"
)

// Pause after the real claim has committed. No database connection is held
// during this pause. The consumer resumes with precisely the original token.
type pausedScopeClaim struct {
	*kanamepg.OrphanScopeAdapter
	entered chan *seed.OrphanScopeClaim
	resume  chan struct{}
}

func (q *pausedScopeClaim) ClaimOrphanScope(ctx context.Context) (*seed.OrphanScopeClaim, error) {
	c, err := q.OrphanScopeAdapter.ClaimOrphanScope(ctx)
	if err != nil || c == nil {
		return c, err
	}
	select {
	case q.entered <- c:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	select {
	case <-q.resume:
		return c, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func TestOrphanScopeDistributedRecovery(t *testing.T) {
	r := writerProtocolRig(t)
	f := map[string]orphanFixture{}
	for _, suffix := range []string{"aa-one", "aa-two", "aa-three"} {
		item := setupOrphanScope(t, r.ctx, r.admin, suffix)
		f[string(item.dead)] = item
	}
	require.NoError(t, lifecycleOwner(r).ActivateAuthorityBundle(r.ctx, r.bundle))
	one, two, three := identityLifecycleSingle(t, r), identityLifecycleSingle(t, r), identityLifecycleSingle(t, r)
	worker := func(r protocolRig) *kanamepg.OrphanScopeAdapter {
		return kanamepg.NewOrphanScopeAdapter(r.runtime).ForRelease("scope-distribution")
	}
	a, b, c := worker(one), worker(two), worker(three)
	planned, n, err := a.PlanOrphanScopes(r.ctx, 3)
	require.NoError(t, err)
	require.True(t, planned)
	require.Equal(t, 3, n)
	planned, n, err = b.PlanOrphanScopes(r.ctx, 3)
	require.NoError(t, err)
	require.False(t, planned)
	require.Zero(t, n)
	ctx, cancel := context.WithTimeout(r.ctx, 30*time.Second)
	defer cancel()
	frozen := &pausedScopeClaim{a, make(chan *seed.OrphanScopeClaim, 1), make(chan struct{})}
	done := make(chan error, 1)
	once := seed.OrphanScopeConfig{MaxScopesPerRun: 1}
	go func() {
		_, err := seed.NewOrphanScopeSweeper(one.repo, frozen, once).RunOnce(ctx)
		done <- err
	}()
	var late *seed.OrphanScopeClaim
	select {
	case late = <-frozen.entered:
	case err := <-done:
		t.Fatalf("first worker returned before the barrier: %v", err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	authorityWaitReleased(t, one.runtime)
	held, err := b.ClaimOrphanScope(ctx)
	require.NoError(t, err)
	require.NotNil(t, held)
	require.NotEqual(t, late.ResourceID, held.ResourceID)
	require.NoError(t, b.DeferOrphanScope(ctx, *held))
	res, err := seed.NewOrphanScopeSweeper(three.repo, c, once).RunOnce(ctx)
	require.NoError(t, err)
	require.Equal(t, 1, res.ScopesRevoked)
	require.Zero(t, res.ScopesSkipped)
	check := func(id string, remaining int) {
		t.Helper()
		item, ok := f[id]
		require.True(t, ok)
		require.Equal(t, remaining, bindingRowCount(t, ctx, r.admin, item.bDead))
		require.Equal(t, 2*remaining, ledgerTupleCount(t, ctx, r.admin, item.bDead))
		require.Equal(t, 1-remaining, countFGAOutbox(t, ctx, r.admin, "fga.tuple.delete", item.objDead))
		require.Equal(t, 1, bindingRowCount(t, ctx, r.admin, item.bLive))
		require.Equal(t, 1, ledgerTupleCount(t, ctx, r.admin, item.bLive))
		var audits int
		require.NoError(t, r.admin.QueryRow(ctx, `SELECT count(*) FROM kaname.audit_outbox
			WHERE event_type=$1 AND event_payload->>'resource_id'=$2`, seed.AuditEventOrphanScopeRevoked, id).Scan(&audits))
		require.Equal(t, 1-remaining, audits)
	}
	for id := range f {
		if id == held.ResourceID || id == late.ResourceID {
			check(id, 1)
		} else {
			check(id, 0)
		}
	}
	expire := func(id string) {
		t.Helper()
		tag, err := r.admin.Exec(ctx, `UPDATE kaname.orphan_scope_work SET available_at=clock_timestamp()-interval '1 second'
			WHERE resource_id=$1`, id)
		require.NoError(t, err)
		require.EqualValues(t, 1, tag.RowsAffected())
	}
	expire(late.ResourceID)
	next, err := c.ClaimOrphanScope(ctx)
	require.NoError(t, err)
	require.NotNil(t, next)
	require.Equal(t, late.OrphanScope, next.OrphanScope)
	require.Equal(t, late.Generation, next.Generation)
	require.NotEqual(t, late.Token, next.Token)
	close(frozen.resume)
	select {
	case err := <-done:
		require.ErrorIs(t, err, seed.ErrOrphanScopeClaimLost)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	check(late.ResourceID, 1)
	require.ErrorIs(t, a.DeferOrphanScope(ctx, *late), seed.ErrOrphanScopeClaimLost)
	require.NoError(t, c.DeferOrphanScope(ctx, *next))
	expire(held.ResourceID)
	expire(late.ResourceID)
	// No new census, notification or pod restart. Surviving consumers poll
	// independent work left by both an interrupted and a failed attempt.
	pending, stop := context.WithCancel(ctx)
	exited := make(chan struct{})
	go func() {
		defer close(exited)
		seed.NewOrphanScopeSweeper(two.repo, b, seed.OrphanScopeConfig{}).RunPending(pending)
	}()
	require.Eventually(t, func() bool {
		var empty bool
		return r.admin.QueryRow(ctx, `SELECT NOT EXISTS(SELECT FROM kaname.orphan_scope_work)`).Scan(&empty) == nil && empty
	}, 12*time.Second, 50*time.Millisecond)
	stop()
	select {
	case <-exited:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	require.ErrorIs(t, b.DeferOrphanScope(ctx, *held), seed.ErrOrphanScopeClaimLost)
	res, err = seed.NewOrphanScopeSweeper(one.repo, a, once).RunOnce(ctx)
	require.NoError(t, err)
	require.False(t, res.Executed)
	for id := range f {
		check(id, 0)
	}
	for _, p := range []*pgxpool.Pool{one.runtime, two.runtime, three.runtime} {
		authorityWaitReleased(t, p)
	}
}

func TestOrphanScopeBusyBindingYieldsAndResumesPages(t *testing.T) {
	r := writerProtocolRig(t)
	const size = shared.OrphanBindingBatchSize
	busy := setupOrphanScopeWithExtra(t, r.ctx, r.admin, "busy", 2*size)
	other := setupOrphanScope(t, r.ctx, r.admin, "free")
	require.NoError(t, lifecycleOwner(r).ActivateAuthorityBundle(r.ctx, r.bundle))
	one, two := identityLifecycleSingle(t, r), identityLifecycleSingle(t, r)
	queue := kanamepg.NewOrphanScopeAdapter(one.runtime).ForRelease("pages")
	peer := kanamepg.NewOrphanScopeAdapter(two.runtime).ForRelease("pages")
	once := seed.OrphanScopeConfig{MaxScopesPerRun: 1}
	first := seed.NewOrphanScopeSweeper(one.repo, queue, once)
	second := seed.NewOrphanScopeSweeper(two.repo, peer, once)
	ctx, cancel := context.WithTimeout(r.ctx, 25*time.Second)
	defer cancel()
	ran, n, err := queue.PlanOrphanScopes(ctx, 2)
	require.NoError(t, err)
	require.True(t, ran)
	require.Equal(t, 2, n)
	ready := func() {
		t.Helper()
		tag, err := r.admin.Exec(ctx, `UPDATE kaname.orphan_scope_work SET available_at=clock_timestamp()-interval '1 minute'
			WHERE resource_id=$1 AND lease_token IS NULL`, string(busy.dead))
		require.NoError(t, err)
		require.EqualValues(t, 1, tag.RowsAffected())
	}
	check := func(left, pages, completed int) {
		t.Helper()
		var remaining, batches, finals, bindings, distinctBatches, generations int
		require.NoError(t, r.admin.QueryRow(ctx, `SELECT
			(SELECT count(*) FROM kaname.access_bindings WHERE resource_type='project' AND resource_id=$1),
			count(*) FILTER (WHERE event_type='iam.access_binding.orphan_batch_revoked'),
			count(*) FILTER (WHERE event_type=$2), coalesce(sum((event_payload->>'bindings')::int),0),
			count(DISTINCT event_payload->>'batch'), count(DISTINCT event_payload->>'generation')
			FROM kaname.audit_outbox WHERE event_payload->>'resource_id'=$1
			AND event_type IN ('iam.access_binding.orphan_batch_revoked',$2)`, string(busy.dead), seed.AuditEventOrphanScopeRevoked).
			Scan(&remaining, &batches, &finals, &bindings, &distinctBatches, &generations))
		require.Equal(t, left, remaining)
		require.Equal(t, pages, batches)
		require.Equal(t, completed, finals)
		require.Equal(t, 2*size+1-left, bindings)
		require.Equal(t, pages+completed, distinctBatches)
		require.Equal(t, min(1, pages+completed), generations)
		require.Equal(t, 1, bindingRowCount(t, ctx, r.admin, busy.bLive))
	}
	for i, lock := range []string{
		`SELECT pg_advisory_xact_lock(hashtext($1))`,
		`SELECT id FROM kaname.access_bindings WHERE id=$1 FOR KEY SHARE`,
	} {
		ready()
		frozen, err := r.admin.Begin(ctx)
		require.NoError(t, err)
		defer frozen.Rollback(context.Background())
		tag, err := frozen.Exec(ctx, lock, string(busy.bDead))
		require.NoError(t, err)
		require.EqualValues(t, 1, tag.RowsAffected())
		// The blocked binding may sort after other members of this page.
		// No partial revocation, audit or outbox can escape its rollback.
		window, stop := context.WithTimeout(ctx, 1500*time.Millisecond)
		result, err := first.RunOnce(window)
		require.Error(t, err)
		require.NoError(t, window.Err())
		stop()
		require.Zero(t, result.BindingsRevoked)
		authorityWaitReleased(t, one.runtime)
		check(2*size+1, 0, 0)
		require.Zero(t, countFGAOutbox(t, ctx, r.admin, "fga.tuple.delete", busy.objDead))
		if i == 0 {
			// The key is still held. Another replica must commit an unrelated
			// real withdrawal through the same installation authority.
			result, err = second.RunOnce(ctx)
			require.NoError(t, err)
			require.Equal(t, 1, result.ScopesRevoked)
			require.Zero(t, bindingRowCount(t, ctx, r.admin, other.bDead))
			require.Equal(t, 1, countFGAOutbox(t, ctx, r.admin, "fga.tuple.delete", other.objDead))
		}
		require.NoError(t, frozen.Rollback(ctx))
	}
	// A further transient failure reduces the next attempt to one grant.
	// The subsequent worker must regain full batch size after progress.
	tag, err := r.admin.Exec(ctx, `UPDATE kaname.orphan_scope_work SET failures=failures+1
		WHERE resource_id=$1 AND failures=2`, string(busy.dead))
	require.NoError(t, err)
	require.EqualValues(t, 1, tag.RowsAffected())
	ready()
	for i, worker := range []*seed.OrphanScopeSweeper{second, first, second} {
		result, err := worker.RunOnce(ctx)
		require.NoError(t, err)
		require.Equal(t, []int{1, size, size}[i], result.BindingsRevoked)
		final := i / 2
		require.Equal(t, final, result.ScopesRevoked)
		check((2-i)*size, min(i+1, 2), final)
	}
	claim, err := queue.ClaimOrphanScope(ctx)
	require.NoError(t, err)
	require.Nil(t, claim)
	require.Equal(t, 1, countFGAOutbox(t, ctx, r.admin, "fga.tuple.delete", busy.objDead))
	for _, p := range []*pgxpool.Pool{one.runtime, two.runtime} {
		authorityWaitReleased(t, p)
	}
}

func TestStartupSweepUpgradeWithPendingWork(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL 16")
	}
	ctx, admin, _ := authorityTestDB(t, migrationStage{source: migrations.FS, version: 20261226190000})
	db := stdlib.OpenDB(*admin.Config().ConnConfig)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	provider := stagedMigrationProvider(t, db, migrations.FS)
	_, err := admin.Exec(ctx, `
		CREATE ROLE aa_startup_runtime LOGIN NOINHERIT;
		CREATE ROLE aa_startup_executor LOGIN NOINHERIT;
		SELECT kaname.authority_protocol_grant_runtime('aa_startup_runtime'::regrole);
		INSERT INTO kaname.authority_role_actor_login VALUES
			(true,'aa_startup_runtime'::regrole,'aa_startup_runtime','aa_startup_executor'::regrole,'aa_startup_executor');
		ALTER DEFAULT PRIVILEGES IN SCHEMA kaname GRANT ALL ON TABLES TO aa_startup_executor;`)
	require.NoError(t, err)
	t.Cleanup(func() {
		_, err := admin.Exec(context.WithoutCancel(ctx), `DELETE FROM kaname.authority_role_actor_login;
			DROP OWNED BY aa_startup_runtime,aa_startup_executor;
			DROP ROLE aa_startup_runtime,aa_startup_executor`)
		require.NoError(t, err)
	})
	cfg := admin.Config()
	cfg.ConnConfig.RuntimeParams["role"] = "aa_startup_runtime"
	cfg.MaxConns = 1
	runtime, err := pgxpool.NewWithConfig(ctx, cfg)
	require.NoError(t, err)
	defer runtime.Close()
	for range 2 {
		up, err := provider.UpByOne(ctx)
		require.NoError(t, err)
		require.EqualValues(t, 20261226200000, up.Source.Version)
		var correct bool
		require.NoError(t, runtime.QueryRow(ctx, `SELECT current_user='aa_startup_runtime'
			AND NOT has_table_privilege('aa_startup_executor','kaname.startup_sweep_schedule','SELECT,INSERT,UPDATE,DELETE')
			AND NOT has_table_privilege('aa_startup_executor','kaname.orphan_scope_work','SELECT,INSERT,UPDATE,DELETE')`).Scan(&correct))
		require.True(t, correct)
		queue := kanamepg.NewOrphanScopeAdapter(runtime).ForRelease("upgraded")
		ran, _, err := queue.PlanOrphanScopes(ctx, 5)
		require.NoError(t, err)
		require.True(t, ran)
		_, err = runtime.Exec(ctx, `INSERT INTO kaname.orphan_scope_work(resource_type,resource_id) VALUES ('project','pending')`)
		require.NoError(t, err)
		claim, err := queue.ClaimOrphanScope(ctx)
		require.NoError(t, err)
		require.NotNil(t, claim)
		_, err = provider.Down(ctx)
		require.ErrorContains(t, err, "drain pending scope withdrawals")
		require.NoError(t, queue.DeferOrphanScope(ctx, *claim))
		_, err = runtime.Exec(ctx, `UPDATE kaname.orphan_scope_work SET available_at=clock_timestamp()`)
		require.NoError(t, err)
		res, err := seed.NewOrphanScopeSweeper(kanamepg.New(runtime, nil), queue, seed.OrphanScopeConfig{}).RunOnce(ctx)
		require.NoError(t, err)
		require.Equal(t, 1, res.ScopesSkipped)
		down, err := provider.Down(ctx)
		require.NoError(t, err)
		require.EqualValues(t, 20261226200000, down.Source.Version)
	}
}
