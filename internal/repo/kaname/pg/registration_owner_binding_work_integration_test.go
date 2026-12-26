// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"log/slog"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding/reconcile"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/humansession"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/registration"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type registrationBindingBarrier struct {
	*reconcile.Reconciler
	binding domain.AccessBindingID
	claimed chan seed.BindingClaim
	resume  chan struct{}
}

func (b *registrationBindingBarrier) SweepBinding(ctx context.Context, id domain.AccessBindingID) error {
	if id == b.binding {
		claim, _ := seed.BindingClaimFromContext(ctx)
		select {
		case b.claimed <- claim:
		case <-ctx.Done():
			return ctx.Err()
		}
		select {
		case <-b.resume:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return b.Reconciler.SweepBinding(ctx, id)
}

func TestRegistrationOwnerBindingWorkFollowsCommitAcrossWorkers(t *testing.T) {
	for _, profile := range []string{"gen1-enrolled", "full"} {
		t.Run(profile, func(t *testing.T) {
			r, store := registrationBindingWorkRig(t, profile)
			ctx := r.ctx
			initialWork := countRegistrationBindingWork(t, ctx, r.admin)
			email := "registration-work-" + ids.NewID("tst") + "@example.invalid"

			abortCtx, abort := context.WithCancel(ctx)
			defer abort()
			aborted, abortResult := startParallelAdmission(t, abortCtx, r, store, email)
			candidate := waitParallelAdmissionApplied(t, "aborted", aborted, abortResult)
			require.Equal(t, initialWork, countRegistrationBindingWork(t, ctx, r.admin), "uncommitted work is invisible to other sessions")
			abort()
			select {
			case stopped := <-abortResult:
				require.ErrorIs(t, stopped.storeErr, context.Canceled)
				require.ErrorIs(t, stopped.err, humansession.ErrStoreUnavailable)
				require.Equal(t, registration.Output{}, stopped.out)
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			require.Equal(t, initialWork, countRegistrationBindingWork(t, ctx, r.admin), "rollback removed the queue entry")
			var persisted int
			require.NoError(t, r.admin.QueryRow(ctx, `SELECT count(*) FROM kaname.users WHERE id=$1`, candidate.UserID).Scan(&persisted))
			require.Zero(t, persisted)

			requestCtx, endRequest := context.WithCancel(ctx)
			defer endRequest()
			admission, result := startParallelAdmission(t, requestCtx, r, store, email)
			waitParallelAdmissionApplied(t, "committing", admission, result)
			require.Equal(t, initialWork, countRegistrationBindingWork(t, ctx, r.admin))
			out := finishParallelAdmission(t, requestCtx, admission, result)
			endRequest()
			binding := ownerBindingFor(t, ctx, r.runtime, out.View.User.AccountID)
			require.Equal(t, initialWork+1, countRegistrationBindingWork(t, ctx, r.admin))

			peer := registrationBindingWorkPeer(t, r, profile)
			project := requireRegistrationCommitted(t, peer, out, binding)
			owner := "user:" + string(out.View.User.ID)
			barrier := &registrationBindingBarrier{
				Reconciler: bindingStageEngine(t, r, nil), binding: binding,
				claimed: make(chan seed.BindingClaim, 1), resume: make(chan struct{}),
			}
			startRegistrationBindingWorker(t, ctx, r.runtime, barrier, kanamepg.NewReconcileAdapter(r.runtime, rolePolicyCatalog(t, r)), "registration-first")
			select {
			case claim := <-barrier.claimed:
				require.Equal(t, binding, claim.ID)
				require.Equal(t, int64(1), claim.Generation)
				require.Empty(t, claim.Pass)
				require.Empty(t, claim.Applied)
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			require.False(t, ledgerHasTuple(t, ctx, peer.runtime, binding, owner, "v_get", "project:"+project))

			registrar, _, _ := admissionRegistrar(t, r, regStore{inner: store})
			again, err := registrar.Execute(ctx, registration.Input{Email: email, Password: "correct-horse-battery-staple-9"})
			require.ErrorIs(t, err, registration.ErrRefused)
			require.Equal(t, registration.Output{}, again)
			require.Equal(t, initialWork+1, countRegistrationBindingWork(t, ctx, r.admin))

			other, err := registrar.Execute(ctx, registration.Input{
				Email: "registration-work-" + ids.NewID("tst") + "@example.invalid", Password: "correct-horse-battery-staple-9",
			})
			require.NoError(t, err)
			otherBinding := ownerBindingFor(t, ctx, peer.runtime, other.View.User.AccountID)
			otherProject := requireRegistrationCommitted(t, peer, other, otherBinding)
			startRegistrationBindingWorker(t, ctx, peer.runtime, bindingStageEngine(t, peer, nil), kanamepg.NewReconcileAdapter(peer.runtime, rolePolicyCatalog(t, peer)), "registration-peer")
			waitForRegistrationBindingWork(t, ctx, r.runtime, otherBinding, "registration-peer")
			require.True(t, ledgerHasTuple(t, ctx, r.runtime, otherBinding, "user:"+string(other.View.User.ID), "v_get", "project:"+otherProject))
			require.False(t, ledgerHasTuple(t, ctx, r.runtime, binding, owner, "v_get", "project:"+project))

			close(barrier.resume)
			waitForRegistrationBindingWork(t, ctx, peer.runtime, binding, "registration-first")
			require.True(t, ledgerHasTuple(t, ctx, peer.runtime, binding, owner, "v_get", "project:"+project))
			require.True(t, ledgerHasTuple(t, ctx, peer.runtime, binding, owner, "admin", "project:"+project))
			require.False(t, ledgerHasTuple(t, ctx, peer.runtime, binding, owner, "v_get", "project:"+otherProject))
		})
	}
}

func registrationBindingWorkRig(t *testing.T, profile string) (protocolRig, *kanamepg.RegistrationStore) {
	t.Helper()
	if profile == "gen1-enrolled" {
		world, seat, _ := personalBootstrapTestRig(t, "active", false, nil)
		return world.r, personalBootstrapRegistrationStore(t, world.r, seat)
	}
	r := writerProtocolRig(t)
	r.repo, _ = fullContractActivate(t, r)
	participant, err := kanamepg.NewHumanAdmissionParticipant(r.ctx, r.repo, r.bundle)
	require.NoError(t, err)
	return r, kanamepg.NewRegistrationStore(r.runtime).WithHumanAdmissionParticipant(participant)
}

func registrationBindingWorkPeer(t *testing.T, r protocolRig, profile string) protocolRig {
	t.Helper()
	pool, err := pgxpool.NewWithConfig(r.ctx, r.runtime.Config())
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	r.runtime = pool
	r.repo = kanamepg.New(pool, nil)
	if profile == "full" {
		r.repo, _ = fullContractRepository(t, r)
	}
	return r
}

func countRegistrationBindingWork(t *testing.T, ctx context.Context, pool *pgxpool.Pool) int {
	t.Helper()
	var n int
	require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM kaname.binding_reconcile_work`).Scan(&n))
	return n
}

func requireRegistrationCommitted(t *testing.T, r protocolRig, out registration.Output, binding domain.AccessBindingID) string {
	t.Helper()
	sessions := kanamepg.NewHumanSessionRepo(r.runtime)
	resolved, reason, err := sessions.Resolve(r.ctx, out.Bearer.Digest(), time.Now())
	require.NoError(t, err)
	require.Equal(t, humansession.SessionFound, reason)
	require.Equal(t, out.View.User.ID, resolved.User.ID)
	var project string
	require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT id FROM kaname.projects WHERE account_id=$1 AND name='default'`, out.View.User.AccountID).Scan(&project))
	actor := "user:" + string(out.View.User.ID)
	w := sevenCRUDPublicWorld{r: r, ctx: r.ctx}
	sevenCRUDFact(t, w, actor, "owner", "account:"+string(out.View.User.AccountID), true)
	sevenCRUDFact(t, w, actor, "admin", "project:"+project, true)
	require.Equal(t, 1, sevenCRUDCount(t, w, `SELECT count(*) FROM kaname.audit_outbox
		WHERE event_type=$1 AND event_payload->>'user_id'=$2 AND event_payload->>'session_id'=$3`,
		registration.AuditUserRegistered, out.View.User.ID, out.View.Session.ID))
	require.Equal(t, 1, sevenCRUDCount(t, w, `SELECT count(*)
		FROM kaname.binding_reconcile_work w
		JOIN kaname.access_bindings b ON b.id=w.binding_id AND b.xmin=w.xmin
		JOIN kaname.human_sessions s ON s.id=$2 AND s.xmin=w.xmin
		WHERE w.binding_id=$1 AND w.requested=1 AND w.completed=0 AND w.applied_generation IS NULL`,
		binding, out.View.Session.ID), "the work, binding and session share their creating transaction")
	return project
}

func startRegistrationBindingWorker(t *testing.T, ctx context.Context, pool *pgxpool.Pool, engine seed.ReconcileEngine, adapter *kanamepg.ReconcileAdapter, identity string) {
	t.Helper()
	worker := seed.NewReconcileWorker(engine, adapter, seed.ReconcileWorkerConfig{
		Work: kanamepg.NewBindingWorkQueue(pool, identity), InitialSweepViaConvergence: true,
		DrainInterval: time.Hour, SweepInterval: time.Hour, Logger: slog.New(slog.DiscardHandler),
	})
	ctx, stop := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- worker.Run(ctx) }()
	t.Cleanup(func() {
		stop()
		assertWorkerStopped(t, done)
	})
}

func waitForRegistrationBindingWork(t *testing.T, ctx context.Context, pool *pgxpool.Pool, binding domain.AccessBindingID, worker string) {
	t.Helper()
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		var completed, requested, applied, successes int64
		var outcome, holder string
		err := pool.QueryRow(ctx, `SELECT completed,requested,coalesce(applied_generation,0),successes,
			coalesce(applied_result,''),coalesce(last_worker,'') FROM kaname.binding_reconcile_work WHERE binding_id=$1`, binding).
			Scan(&completed, &requested, &applied, &successes, &outcome, &holder)
		require.NoError(c, err)
		assert.Equal(c, int64(1), requested)
		assert.Equal(c, int64(1), applied)
		assert.Equal(c, int64(1), completed)
		assert.Equal(c, int64(1), successes)
		assert.Equal(c, seed.BindingConvergeOutcomeConverged, outcome)
		assert.Equal(c, worker, holder)
	}, 5*time.Second, 25*time.Millisecond)
}
