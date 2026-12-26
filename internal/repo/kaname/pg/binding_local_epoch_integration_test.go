// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"log/slog"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/corelib/operations"
	bindingapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/registration"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/PRO-Robotech/kaname/internal/authzcascade"
	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/migrations"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/personmarks"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/stretchr/testify/require"
)

type bindingLocalEpochFixture struct {
	sevenCRUDPublicWorld
	store        *kanamepg.RegistrationStore
	id           domain.AccessBindingID
	own, foreign string
	absent       domain.UserID
}

func newBindingLocalEpochFixture(t *testing.T, includeAbsent bool, seedSources ...func(protocolRig)) bindingLocalEpochFixture {
	t.Helper()
	return bindingLocalEpochFixtureAt(t, nil, includeAbsent, seedSources...)
}

func bindingLocalEpochFixtureAt(t *testing.T, stages []migrationStage, includeAbsent bool, seedSources ...func(protocolRig)) bindingLocalEpochFixture {
	t.Helper()
	var f bindingLocalEpochFixture
	world, seat, _ := personalBootstrapTestRig(t, "active", false, func(r protocolRig, _ *kanamepg.Repository) {
		f.own = stageSeedGroups(t, r, r.a, 1, "local-epoch-own")[0]
		f.foreign = stageSeedGroups(t, r, r.b, 1, "local-epoch-foreign")[0]
		f.id = stageBinding(t, r, r.a, false)
		for _, seedSource := range seedSources {
			seedSource(r)
		}
		if !includeAbsent {
			return
		}
		f.absent = domain.UserID(ids.NewID(domain.PrefixUser))
		tag, err := r.admin.Exec(r.ctx, `INSERT INTO kaname.access_binding_target_members
            (binding_id,object_type,object_id,verification_status,role_id,rule_fp)
            SELECT b.id,'iam.user',$2,'REJECTED',b.role_id,s.rule_fp
            FROM kaname.access_bindings b JOIN kaname.role_rule_selectors s ON s.role_id=b.role_id
            WHERE b.id=$1 ORDER BY s.rule_fp LIMIT 1`, f.id, f.absent)
		require.NoError(t, err)
		require.EqualValues(t, 1, tag.RowsAffected())
	}, stages...)
	world.r = bindingFunctionalRequestRig(t, world.r, context.WithoutCancel(world.r.ctx))
	world.ctx = world.r.ctx
	f.sevenCRUDPublicWorld = world
	f.store = personalBootstrapRegistrationStore(t, world.r, seat)
	return f
}

func (f bindingLocalEpochFixture) claim(t *testing.T) (*kanamepg.BindingWorkQueue, seed.BindingClaim) {
	t.Helper()
	queue := kanamepg.NewBindingWorkQueue(f.r.runtime, "binding-local-epoch-test")
	var requested int64
	require.NoError(t, f.r.runtime.QueryRow(f.r.ctx,
		`SELECT coalesce((SELECT requested FROM kaname.binding_reconcile_work WHERE binding_id=$1),0)`, f.id).Scan(&requested))
	require.NoError(t, queue.RequestBinding(f.r.ctx, f.id, requested+1))
	claim, err := queue.ClaimBinding(f.r.ctx, time.Minute)
	require.NoError(t, err)
	require.Equal(t, f.id, claim.ID)
	return queue, claim
}

func (f bindingLocalEpochFixture) pausedSweep(t *testing.T, ctx context.Context, marker string) (*stageQueryBarrier, <-chan error) {
	t.Helper()
	barrier := stageBarrier(t, marker)
	engine := bindingStageEngine(t, f.r, barrier)
	ctx, cancel := context.WithCancel(ctx)
	result := make(chan error, 1)
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		result <- engine.SweepBinding(ctx, f.id)
	}()
	t.Cleanup(func() {
		cancel()
		<-finished
	})
	select {
	case <-barrier.reached:
	case err := <-result:
		t.Fatalf("binding sweep ended before its barrier: %v", err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	return barrier, result
}

func (f bindingLocalEpochFixture) checkGroup(t *testing.T, group string, want bool) {
	t.Helper()
	var subject string
	require.NoError(t, f.r.runtime.QueryRow(f.r.ctx,
		`SELECT subject_id FROM kaname.access_bindings WHERE id=$1`, f.id).Scan(&subject))
	tx, err := f.r.runtime.BeginTx(f.r.ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	require.NoError(t, err)
	lifecycleRollback(t, tx)
	var at time.Time
	require.NoError(t, tx.QueryRow(f.r.ctx, `SELECT clock_timestamp()`).Scan(&at))
	got, err := relverdict.NewSemanticTransactionAsker(tx, f.r.bundle, at).Allowed(f.r.ctx, "user:"+subject, "iam_group", group, "v_get", nil)
	require.NoError(t, err)
	require.Equal(t, want, got)
	require.NoError(t, tx.Rollback(f.r.ctx))
}

func (f bindingLocalEpochFixture) revisions(t *testing.T) (shared, ordinary int64) {
	t.Helper()
	require.NoError(t, f.r.admin.QueryRow(f.r.ctx, `SELECT root.revision,ordinary.revision
        FROM ONLY kaname.authority_binding_epoch root CROSS JOIN ONLY kaname_reconcile.binding_ordinary_root_epoch ordinary
        WHERE root.scope='' AND ordinary.singleton`).Scan(&shared, &ordinary))
	return shared, ordinary
}

func TestBindingLocalEpochAllowsIndependentRegistrationBeforeApply(t *testing.T) {
	f := newBindingLocalEpochFixture(t, false)
	f.checkGroup(t, f.own, true)
	require.Zero(t, stageCount(t, f.r, f.id))
	queue, claim := f.claim(t)
	barrier, result := f.pausedSweep(t, seed.WithBindingClaim(f.r.ctx, claim), "FROM kaname.authority_binding_local_sequence_prepare_v1(")
	sharedBefore, ordinaryBefore := f.revisions(t)

	var pgErr *pgconn.PgError

	// An ordinary ROOT change cannot commit ahead of the verified apply.
	ordinaryCtx, stopOrdinary := context.WithTimeout(f.r.ctx, 2*time.Second)
	_, err := f.r.admin.Exec(ordinaryCtx, `UPDATE ONLY kaname.authority_binding_epoch SET revision=revision+1 WHERE scope=''`)
	stopOrdinary()
	require.ErrorAs(t, err, &pgErr)
	require.Equal(t, "40001", pgErr.Code)
	shared, ordinary := f.revisions(t)
	require.Equal(t, sharedBefore, shared)
	require.Equal(t, ordinaryBefore, ordinary)

	registrar, _, _ := admissionRegistrar(t, f.r, regStore{inner: f.store})
	call, cancel := context.WithTimeout(f.r.ctx, 8*time.Second)
	started := time.Now()
	out, err := registrar.Execute(call, registration.Input{Email: "guard-independent@example.invalid", Password: "correct-horse-battery-staple-9"})
	elapsed := time.Since(started)
	cancel()
	require.NoError(t, err, "independent registration must commit before the binding barrier opens")
	require.False(t, out.Invited)
	requirePersonalBootstrapRegistration(t, f.sevenCRUDPublicWorld, out)
	shared, ordinary = f.revisions(t)
	require.Greater(t, shared, sharedBefore, "legacy readers still see the registration revision")
	require.Equal(t, ordinaryBefore, ordinary, "sealed registration does not invalidate ordinary ROOT")
	t.Logf("independent registration to committed response while account application paused: %s", elapsed)

	close(barrier.release)
	require.NoError(t, <-result, "both owner prepare and final recheck must accept the held proof")
	require.Equal(t, 1, stageCount(t, f.r, f.id))
	f.checkGroup(t, f.own, true)
	f.checkGroup(t, f.foreign, false)
	ack, err := queue.FinishBinding(f.r.ctx, claim, seed.BindingConvergeOutcomeConverged)
	require.NoError(t, err)
	require.True(t, ack)

	_, err = f.r.admin.Exec(f.r.ctx, `UPDATE ONLY kaname.authority_binding_epoch SET revision=revision+1 WHERE scope=''`)
	require.NoError(t, err)
	afterOrdinaryShared, afterOrdinary := f.revisions(t)
	require.Greater(t, afterOrdinaryShared, shared)
	require.Equal(t, ordinaryBefore+1, afterOrdinary)
}

func TestBindingLocalEpochAcceptsRegistrationAtFirstLock(t *testing.T) {
	f := newBindingLocalEpochFixture(t, false)
	queue, claim := f.claim(t)
	barrier, result := f.pausedSweep(t, seed.WithBindingClaim(f.r.ctx, claim), "FROM kaname.authority_binding_local_epoch_lock_v")
	shared, ordinary := f.revisions(t)
	registrar, _, _ := admissionRegistrar(t, f.r, regStore{inner: f.store})
	call, cancel := context.WithTimeout(f.r.ctx, 8*time.Second)
	out, err := registrar.Execute(call, registration.Input{
		Email: "before-guard@example.invalid", Password: "correct-horse-battery-staple-9",
	})
	cancel()
	require.NoError(t, err)
	require.False(t, out.Invited)
	requirePersonalBootstrapRegistration(t, f.sevenCRUDPublicWorld, out)
	after, unchanged := f.revisions(t)
	require.Greater(t, after, shared)
	require.Equal(t, ordinary, unchanged)
	close(barrier.release)
	require.NoError(t, <-result)
	require.EqualValues(t, 1, barrier.stages.Load(), "a disjoint registration in the apply gap must not discard the snapshot")
	f.checkGroup(t, f.own, true)
	f.checkGroup(t, f.foreign, false)
	ack, err := queue.FinishBinding(f.r.ctx, claim, seed.BindingConvergeOutcomeConverged)
	require.NoError(t, err)
	require.True(t, ack)
}

func TestBindingLocalEpochProtectsAbsentRegistrationDependency(t *testing.T) {
	f := newBindingLocalEpochFixture(t, true)
	_, claim := f.claim(t)
	ctx, cancel := context.WithCancel(seed.WithBindingClaim(f.r.ctx, claim))
	defer cancel()
	_, result := f.pausedSweep(t, ctx, "FROM kaname.authority_binding_local_sequence_prepare_v1(")

	// A candidate that already appears in the owner's absent dependency set
	// cannot cross the account application. Only the test supplies its ID.
	matchingCtx := kaname.WithRegistrationCandidate(f.r.ctx, kaname.RegistrationCandidate{
		UserID: f.absent, Email: "guard-dependent@example.invalid", ExternalID: domain.NewOwnLaneSubject(),
	})
	dependent, err := f.store.Writer(matchingCtx)
	if dependent != nil {
		require.NoError(t, dependent.Rollback(f.r.ctx))
	}
	var pgErr *pgconn.PgError
	require.ErrorAs(t, err, &pgErr)
	require.Equal(t, "P1034", pgErr.Code)

	// Stop the deliberately retained negative fixture before member cleanup.
	// After release, the same reserved point can enter registration.
	cancel()
	require.ErrorIs(t, <-result, context.Canceled)
	control, err := f.store.Writer(matchingCtx)
	require.NoError(t, err)
	require.NoError(t, control.Rollback(f.r.ctx))
}

func TestBindingLocalEpochRestagesOrdinaryPermissionChange(t *testing.T) {
	var owner string
	f := newBindingLocalEpochFixture(t, false, func(r protocolRig) {
		owner = bindingPublicOwner(t, r)
		groupLifecycleBinding(t, r, r.a, owner, "local_epoch_revoke_method", domain.Rule{
			Module: "iam", Resources: []string{"accessBinding"}, Verbs: []string{"get", "delete"},
		})
	})
	f.checkGroup(t, f.own, true)
	queue, claim := f.claim(t)
	barrier, result := f.pausedSweep(t, seed.WithBindingClaim(f.r.ctx, claim), "SELECT kaname.authority_protocol_enter")
	stageAssertBeforeEntry(t, f.r, barrier)

	plans, err := authzmodel.New(f.r.bundle.ModelSource())
	require.NoError(t, err)
	native := authzcascade.WrapAdmitted(relverdict.NewPreparedAsker(f.r.runtime, plans), personmarks.New(f.r.runtime))
	ops := operations.NewRepo(f.r.runtime, "kaname")
	revoke := bindingapp.NewRevokeAccessBindingUseCase(f.r.repo, ops).WithRelationStore(native, slog.Default()).
		WithBindingWithdrawal(withdrawalParticipant(t, f.r, nil))
	op, err := revoke.Execute(declarerCtx(f.r.ctx, owner), f.id)
	require.NoError(t, err)
	require.Nil(t, awaitOperation(t, f.r.ctx, ops, op.ID).Error)
	require.Equal(t, domain.AccessBindingStatusRevoked, bindingRow(t, f.r, f.id).Status)
	f.checkGroup(t, f.own, false)

	close(barrier.release)
	require.NoError(t, <-result)
	require.GreaterOrEqual(t, barrier.stages.Load(), int32(2), "a revocation must discard the old account census")
	f.checkGroup(t, f.own, false)
	f.checkGroup(t, f.foreign, false)
	ack, err := queue.FinishBinding(f.r.ctx, claim, seed.BindingConvergeOutcomeConverged)
	require.NoError(t, err)
	require.True(t, ack)
}

func TestBindingLocalEpochPreservesLegacyApplyProtocol(t *testing.T) {
	f := newBindingLocalEpochFixture(t, false)
	// Ordinary ROOT updates remain compatible with KEY SHARE from the
	// existing statement guard for writes to a different account.
	legacy, err := f.r.admin.Begin(f.r.ctx)
	require.NoError(t, err)
	lifecycleRollback(t, legacy)
	_, err = legacy.Exec(f.r.ctx, `SELECT scope FROM ONLY kaname.authority_binding_epoch WHERE scope='' FOR KEY SHARE`)
	require.NoError(t, err)
	ordinaryCtx, cancel := context.WithTimeout(f.r.ctx, 2*time.Second)
	_, err = f.r.admin.Exec(ordinaryCtx, `UPDATE ONLY kaname.authority_binding_epoch SET revision=revision+1 WHERE scope=''`)
	cancel()
	require.NoError(t, err)
	require.NoError(t, legacy.Rollback(f.r.ctx))

	// The unqueued caller uses the original epoch and reservation entries.
	// The new registration works on the same schema through the older lock.
	barrier, result := f.pausedSweep(t, f.r.ctx, "FROM kaname.authority_binding_stage_sequence_prepare_v3(")
	admission, outcome := startParallelAdmission(t, f.r.ctx, f.r, f.store, "guard-legacy@example.invalid")
	waitParallelAdmissionApplied(t, "fresh client", admission, outcome)
	close(admission.resume)
	require.Eventually(t, func() bool {
		var blocked bool
		err := f.r.admin.QueryRow(f.r.ctx, `SELECT EXISTS(
            SELECT FROM pg_stat_activity a
            WHERE a.datname=current_database() AND a.wait_event_type='Lock'
              AND lower(a.query)='commit' AND $1::integer=ANY(pg_blocking_pids(a.pid))
        )`, int32(barrier.pid.Load())).Scan(&blocked)
		return err == nil && blocked
	}, 4*time.Second, 20*time.Millisecond)
	close(barrier.release)
	require.NoError(t, <-result)
	ended := <-outcome
	require.NoError(t, ended.err)
	require.NoError(t, ended.storeErr)
	requirePersonalBootstrapRegistration(t, f.sevenCRUDPublicWorld, ended.out)
	f.checkGroup(t, f.own, true)
	f.checkGroup(t, f.foreign, false)
}

func TestBindingLocalEpochDowngradeBetweenSnapshotAndApply(t *testing.T) {
	checkBindingEpochDowngrade(t, "_binding_local_epoch_guard.sql")
}

func TestBindingLocalEpochDowngradeRebaseBetweenSnapshotAndApply(t *testing.T) {
	checkBindingEpochDowngrade(t, "_binding_local_epoch_rebase.sql")
}

func checkBindingEpochDowngrade(t *testing.T, suffix string) {
	t.Helper()
	stage, _ := historicalMigrationStage(t, suffix)
	f := bindingLocalEpochFixtureAt(t, []migrationStage{stage}, false)
	queue, claim := f.claim(t)
	barrier, result := f.pausedSweep(t, seed.WithBindingClaim(f.r.ctx, claim), "SELECT kaname.authority_protocol_enter")
	stageAssertBeforeEntry(t, f.r, barrier)

	db := stdlib.OpenDB(*f.r.admin.Config().ConnConfig)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	provider := stagedMigrationProvider(t, db, migrations.FS)
	down, err := provider.Down(f.r.ctx)
	require.NoError(t, err)
	require.Equal(t, stage.version, down.Source.Version)
	close(barrier.release)
	require.NoError(t, <-result, "a verified scope must select the available entry after entering the RC fence")
	require.EqualValues(t, 1, barrier.stages.Load())
	f.checkGroup(t, f.own, true)
	f.checkGroup(t, f.foreign, false)
	ack, err := queue.FinishBinding(f.r.ctx, claim, seed.BindingConvergeOutcomeConverged)
	require.NoError(t, err)
	require.True(t, ack)
	up, err := provider.UpByOne(f.r.ctx)
	require.NoError(t, err)
	require.Equal(t, stage.version, up.Source.Version)
}
