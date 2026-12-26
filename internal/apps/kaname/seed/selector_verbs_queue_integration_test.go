// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package seed_test

import (
	"context"
	"io"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kanamerepo "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/testsupport/catalogfixture"
)

type selectorVerbsQueueProbe struct {
	kanamerepo.Repository
	beforeWriter func(context.Context, domain.RoleID) error
	beforeCommit func(context.Context) error
	afterCommit  func(context.Context) error
}

func (p selectorVerbsQueueProbe) InstallationAuthorityWriter(ctx context.Context, kind kanamerepo.AuthorityOperation) (kanamerepo.Writer, error) {
	if p.beforeWriter != nil {
		claim, _ := kanamerepo.SelectorVerbsClaimFromContext(ctx)
		if err := p.beforeWriter(ctx, claim.RoleID); err != nil {
			return nil, err
		}
	}
	writer, err := p.Repository.(kanamerepo.InstallationAuthorityWriterFactory).InstallationAuthorityWriter(ctx, kind)
	if err != nil {
		return nil, err
	}
	return selectorVerbsQueueWriter{Writer: writer, probe: p}, nil
}

type selectorVerbsQueueWriter struct {
	kanamerepo.Writer
	probe selectorVerbsQueueProbe
}

func (w selectorVerbsQueueWriter) Commit(ctx context.Context) error {
	if w.probe.beforeCommit != nil {
		if err := w.probe.beforeCommit(ctx); err != nil {
			return err
		}
	}
	if err := w.Writer.Commit(ctx); err != nil {
		return err
	}
	if w.probe.afterCommit != nil {
		return w.probe.afterCommit(ctx)
	}
	return nil
}

type selectorVerbsPass struct {
	census seed.SelectorVerbsCensus
	err    error
}

func startSelectorVerbsPass(ctx context.Context, pool *pgxpool.Pool, repo kanamerepo.Repository) <-chan selectorVerbsPass {
	result := make(chan selectorVerbsPass, 1)
	go func() {
		census, err := seed.RegrainQueuedSelectorVerbs(ctx, repo, pool, catalogfixture.Facts())
		result <- selectorVerbsPass{census: census, err: err}
	}()
	return result
}

func awaitSelectorVerbsBarrier[T any](t *testing.T, ctx context.Context, ch <-chan T) T {
	t.Helper()
	select {
	case result := <-ch:
		return result
	case <-ctx.Done():
		t.Fatalf("обработчик очереди не достиг контрольной точки: %v", ctx.Err())
		var unused T
		return unused
	}
}

func selectorVerbsWriterBarrier(entered chan<- domain.RoleID, release <-chan struct{}) func(context.Context, domain.RoleID) error {
	return func(ctx context.Context, id domain.RoleID) error {
		select {
		case entered <- id:
		case <-ctx.Done():
			return ctx.Err()
		}
		select {
		case <-release:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

func TestSelectorVerbsQueue_ReplicasClaimDistinctRolesAndRecover(t *testing.T) {
	if testing.Short() {
		t.Skip("нужен Postgres")
	}
	ctx, pool := newReseedPool(t)
	_, accID := seedProbeAccountWithoutOwnerBinding(t, ctx, pool, "dv1")
	clearQueue(t, ctx, pool)
	const first, second, third = "rol-dv1-lost", "rol-dv1-held", "rol-dv1-next"
	for _, id := range []string{first, second, third} {
		stageStaleTenantRole(t, ctx, pool, id, accID, drainRules())
	}

	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	firstCtx, stopFirst := context.WithCancel(ctx)
	defer stopFirst()
	firstRole, firstRelease := make(chan domain.RoleID, 1), make(chan struct{})
	firstWorker := selectorVerbsQueueProbe{
		Repository:   kanamepg.New(pool, nil),
		beforeWriter: selectorVerbsWriterBarrier(firstRole, firstRelease),
	}
	firstPass := startSelectorVerbsPass(firstCtx, pool, firstWorker)
	require.Equal(t, domain.RoleID(first), awaitSelectorVerbsBarrier(t, ctx, firstRole))

	secondRole, secondRelease := make(chan domain.RoleID, 1), make(chan struct{})
	secondWorker := selectorVerbsQueueProbe{
		Repository:   kanamepg.New(pool, nil),
		beforeWriter: selectorVerbsWriterBarrier(secondRole, secondRelease),
	}
	secondPass := startSelectorVerbsPass(ctx, pool, secondWorker)
	require.Equal(t, domain.RoleID(second), awaitSelectorVerbsBarrier(t, ctx, secondRole))

	repo := kanamepg.New(pool, nil)
	progress, err := seed.RegrainQueuedSelectorVerbs(ctx, repo, pool, catalogfixture.Facts())
	require.NoError(t, err)
	require.Equal(t, seed.SelectorVerbsCensus{Examined: 1, Regrained: 1, Pending: 2}, progress)
	require.Equal(t, exactMaps(drainRules()), storedMaps(t, ctx, pool, third))

	var oldToken string
	require.NoError(t, pool.QueryRow(ctx, `SELECT lease_token::text FROM kaname.role_selector_verbs_work WHERE role_id = $1`, first).Scan(&oldToken))
	stopFirst()
	require.ErrorIs(t, awaitSelectorVerbsBarrier(t, ctx, firstPass).err, context.Canceled)
	require.Equal(t, 2, queueLen(t, ctx, pool))
	_, err = pool.Exec(ctx, `UPDATE kaname.role_selector_verbs_work
	    SET available_at = clock_timestamp() - interval '1 second' WHERE role_id = $1`, first)
	require.NoError(t, err)

	recovered, err := seed.RegrainQueuedSelectorVerbs(ctx, repo, pool, catalogfixture.Facts())
	require.NoError(t, err)
	require.Equal(t, seed.SelectorVerbsCensus{Examined: 1, Regrained: 1, Pending: 1}, recovered)
	var completedToken string
	require.NoError(t, pool.QueryRow(ctx, `SELECT token::text FROM kaname.role_selector_verbs_completion
	    WHERE role_id = $1`, first).Scan(&completedToken))
	require.NotEqual(t, oldToken, completedToken)
	require.Equal(t, exactMaps(drainRules()), storedMaps(t, ctx, pool, first))

	close(secondRelease)
	other := awaitSelectorVerbsBarrier(t, ctx, secondPass)
	require.NoError(t, other.err)
	require.Equal(t, seed.SelectorVerbsCensus{Examined: 1, Regrained: 1}, other.census)
	require.Equal(t, exactMaps(drainRules()), storedMaps(t, ctx, pool, second))
}

func TestSelectorVerbsQueue_ReenqueueFencesOldAttempt(t *testing.T) {
	if testing.Short() {
		t.Skip("нужен Postgres")
	}
	ctx, pool := newReseedPool(t)
	_, accID := seedProbeAccountWithoutOwnerBinding(t, ctx, pool, "dv2")
	clearQueue(t, ctx, pool)
	const id = "rol-dv2-redo"
	stageStaleTenantRole(t, ctx, pool, id, accID, drainRules())
	staleMaps := storedMaps(t, ctx, pool, id)

	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	entered, release := make(chan domain.RoleID, 1), make(chan struct{})
	repo := kanamepg.New(pool, nil)
	result := startSelectorVerbsPass(ctx, pool, selectorVerbsQueueProbe{
		Repository: repo, beforeWriter: selectorVerbsWriterBarrier(entered, release),
	})
	require.Equal(t, domain.RoleID(id), awaitSelectorVerbsBarrier(t, ctx, entered))

	var oldGeneration, newGeneration string
	const generation = `SELECT requested::text FROM kaname.role_selector_verbs_work WHERE role_id = $1`
	require.NoError(t, pool.QueryRow(ctx, generation, id).Scan(&oldGeneration))
	tag, err := pool.Exec(ctx, `INSERT INTO kaname.role_selector_verbs_pending (role_id) VALUES ($1)
	    ON CONFLICT (role_id) DO NOTHING`, id)
	require.NoError(t, err)
	require.Zero(t, tag.RowsAffected())
	require.NoError(t, pool.QueryRow(ctx, generation, id).Scan(&newGeneration))
	require.NotEqual(t, oldGeneration, newGeneration)

	close(release)
	stale := awaitSelectorVerbsBarrier(t, ctx, result)
	require.NoError(t, stale.err)
	require.Equal(t, seed.SelectorVerbsCensus{Examined: 1, Pending: 1}, stale.census)
	require.Equal(t, staleMaps, storedMaps(t, ctx, pool, id), "прежняя попытка записала карты")

	fresh, err := seed.RegrainQueuedSelectorVerbs(ctx, repo, pool, catalogfixture.Facts())
	require.NoError(t, err)
	require.Equal(t, seed.SelectorVerbsCensus{Examined: 1, Regrained: 1}, fresh)
	require.Equal(t, exactMaps(drainRules()), storedMaps(t, ctx, pool, id))
}

func TestSelectorVerbsQueue_RecoversCommittedAttemptWithLostReply(t *testing.T) {
	if testing.Short() {
		t.Skip("нужен Postgres")
	}
	ctx, pool := newReseedPool(t)
	_, accID := seedProbeAccountWithoutOwnerBinding(t, ctx, pool, "dv3")
	clearQueue(t, ctx, pool)
	const id = "rol-dv3-ackd"
	stageStaleTenantRole(t, ctx, pool, id, accID, drainRules())
	repo := kanamepg.New(pool, nil)

	probe := selectorVerbsQueueProbe{
		Repository: repo,
		afterCommit: func(ctx context.Context) error {
			enqueueForRegrain(t, ctx, pool, id)
			newer, err := seed.RegrainQueuedSelectorVerbs(ctx, repo, pool, catalogfixture.Facts())
			require.NoError(t, err)
			require.Equal(t, seed.SelectorVerbsCensus{Examined: 1, Regrained: 1}, newer)
			return io.ErrUnexpectedEOF
		},
	}
	census, err := seed.RegrainQueuedSelectorVerbs(ctx, probe, pool, catalogfixture.Facts())
	require.NoError(t, err)
	require.Equal(t, seed.SelectorVerbsCensus{Examined: 1, Regrained: 1}, census)
	require.Equal(t, exactMaps(drainRules()), storedMaps(t, ctx, pool, id))
	census, err = seed.RegrainQueuedSelectorVerbs(ctx, repo, pool, catalogfixture.Facts())
	require.NoError(t, err)
	require.Empty(t, census)
}

func TestSelectorVerbsQueue_RechecksRoleAfterProjection(t *testing.T) {
	if testing.Short() {
		t.Skip("нужен Postgres")
	}
	ctx, pool := newReseedPool(t)
	_, accID := seedProbeAccountWithoutOwnerBinding(t, ctx, pool, "dv4")
	clearQueue(t, ctx, pool)
	const id = "rol-dv4-edit"
	stageStaleTenantRole(t, ctx, pool, id, accID, drainRules())

	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	entered, release := make(chan domain.RoleID, 1), make(chan struct{})
	repo := kanamepg.New(pool, nil)
	result := startSelectorVerbsPass(ctx, pool, selectorVerbsQueueProbe{
		Repository: repo, beforeWriter: selectorVerbsWriterBarrier(entered, release),
	})
	require.Equal(t, domain.RoleID(id), awaitSelectorVerbsBarrier(t, ctx, entered))

	edited := domain.Rules{{Module: "registry", Resources: []string{"registries"}, Verbs: []string{"get", "list"}}}
	require.NoError(t, editRoleRules(ctx, pool, id, edited))
	enqueueForRegrain(t, ctx, pool, id)
	close(release)
	stale := awaitSelectorVerbsBarrier(t, ctx, result)
	require.NoError(t, stale.err)
	require.Equal(t, seed.SelectorVerbsCensus{Examined: 1, Pending: 1}, stale.census)
	require.Equal(t, exactMaps(edited), storedMaps(t, ctx, pool, id))

	fresh, err := seed.RegrainQueuedSelectorVerbs(ctx, repo, pool, catalogfixture.Facts())
	require.NoError(t, err)
	require.Equal(t, seed.SelectorVerbsCensus{Examined: 1, Regrained: 1}, fresh)
	require.Equal(t, exactMaps(edited), storedMaps(t, ctx, pool, id))
}

func TestSelectorVerbsQueue_BusyRoleDoesNotHoldAdmission(t *testing.T) {
	if testing.Short() {
		t.Skip("нужен Postgres")
	}
	ctx, pool := newReseedPool(t)
	_, accID := seedProbeAccountWithoutOwnerBinding(t, ctx, pool, "dv5")
	clearQueue(t, ctx, pool)
	const locked, independent = "rol-dv5-lock", "rol-dv5-free"
	stageStaleTenantRole(t, ctx, pool, locked, accID, drainRules())
	stageStaleTenantRole(t, ctx, pool, independent, accID, drainRules())

	blocker, err := pool.Begin(ctx)
	require.NoError(t, err)
	defer func() { _ = blocker.Rollback(ctx) }()
	_, err = blocker.Exec(ctx, `SELECT 1 FROM kaname.roles WHERE id = $1 FOR NO KEY UPDATE`, locked)
	require.NoError(t, err)

	dctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	repo := kanamepg.New(pool, nil)
	census, err := seed.RegrainQueuedSelectorVerbs(dctx, repo, pool, catalogfixture.Facts())
	require.Error(t, err, "первая роль должна остаться в очереди")
	require.Equal(t, seed.SelectorVerbsCensus{Examined: 2, Regrained: 1, Failed: 1, Pending: 1}, census)
	require.Equal(t, exactMaps(drainRules()), storedMaps(t, ctx, pool, independent))
	require.NoError(t, blocker.Rollback(ctx))
	_, err = pool.Exec(ctx, `UPDATE kaname.role_selector_verbs_work
	    SET available_at = clock_timestamp() - interval '1 second' WHERE role_id = $1`, locked)
	require.NoError(t, err)
	recovered, err := seed.RegrainQueuedSelectorVerbs(ctx, repo, pool, catalogfixture.Facts())
	require.NoError(t, err)
	require.Equal(t, seed.SelectorVerbsCensus{Examined: 1, Regrained: 1}, recovered)
	require.Equal(t, exactMaps(drainRules()), storedMaps(t, ctx, pool, locked))
}

func TestSelectorVerbsQueue_LostBackendRollsBackProjectionAndReceipt(t *testing.T) {
	if testing.Short() {
		t.Skip("нужен Postgres")
	}
	ctx, pool := newReseedPool(t)
	_, accID := seedProbeAccountWithoutOwnerBinding(t, ctx, pool, "dv6")
	clearQueue(t, ctx, pool)
	const id = "rol-dv6-lost"
	stageStaleTenantRole(t, ctx, pool, id, accID, drainRules())
	staleMaps := storedMaps(t, ctx, pool, id)

	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	config := pool.Config()
	config.ConnConfig.RuntimeParams["application_name"] = "selector-verbs-before-commit"
	workerPool, err := pgxpool.NewWithConfig(ctx, config)
	require.NoError(t, err)
	t.Cleanup(workerPool.Close)
	workerCtx, stop := context.WithCancel(ctx)
	defer stop()
	staged := make(chan struct{})
	probe := selectorVerbsQueueProbe{
		Repository: kanamepg.New(workerPool, nil),
		beforeCommit: func(ctx context.Context) error {
			close(staged)
			<-ctx.Done()
			return ctx.Err()
		},
	}
	old := startSelectorVerbsPass(workerCtx, pool, probe)
	awaitSelectorVerbsBarrier(t, ctx, staged)

	var killed bool
	require.NoError(t, pool.QueryRow(ctx, `SELECT pg_terminate_backend(pid)
	    FROM pg_stat_activity WHERE datname = current_database()
	      AND application_name = 'selector-verbs-before-commit' AND state = 'idle in transaction'`).Scan(&killed))
	require.True(t, killed)
	stop()
	require.ErrorIs(t, awaitSelectorVerbsBarrier(t, ctx, old).err, context.Canceled)
	require.Equal(t, staleMaps, storedMaps(t, ctx, pool, id))
	require.Equal(t, 1, queueLen(t, ctx, pool))
	var receiptCount int
	require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM kaname.role_selector_verbs_completion WHERE role_id = $1`, id).Scan(&receiptCount))
	require.Zero(t, receiptCount)

	_, err = pool.Exec(ctx, `UPDATE kaname.role_selector_verbs_work
	    SET available_at = clock_timestamp() - interval '1 second' WHERE role_id = $1`, id)
	require.NoError(t, err)
	recovered, err := seed.RegrainQueuedSelectorVerbs(ctx, kanamepg.New(pool, nil), pool, catalogfixture.Facts())
	require.NoError(t, err)
	require.Equal(t, seed.SelectorVerbsCensus{Examined: 1, Regrained: 1}, recovered)
	require.Equal(t, exactMaps(drainRules()), storedMaps(t, ctx, pool, id))
}
