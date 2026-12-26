// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding/reconcile"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/registration"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/migrations"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/stretchr/testify/require"
)

type bindingAccountDeltaRace struct {
	beforeEntry chan chan struct{}
	modes       []string
	epochErrors []*pgconn.PgError
}

func (trace *bindingAccountDeltaRace) TraceQueryStart(ctx context.Context, _ *pgx.Conn, q pgx.TraceQueryStartData) context.Context {
	if !strings.HasPrefix(q.SQL, "SELECT kaname.authority_protocol_enter_typed_v") &&
		!strings.HasPrefix(q.SQL, "SELECT kaname.authority_protocol_enter_full_v") {
		return ctx
	}
	trace.modes = append(trace.modes, fmt.Sprint(q.Args[0]))
	resume := make(chan struct{})
	select {
	case trace.beforeEntry <- resume:
	case <-ctx.Done():
		return ctx
	}
	select {
	case <-resume:
	case <-ctx.Done():
	}
	return ctx
}

func (trace *bindingAccountDeltaRace) TraceQueryEnd(_ context.Context, _ *pgx.Conn, q pgx.TraceQueryEndData) {
	var err *pgconn.PgError
	if errors.As(q.Err, &err) && err.Code == "40001" {
		trace.epochErrors = append(trace.epochErrors, err)
	}
}

func bindingAccountDeltaFullEngine(t *testing.T, r protocolRig, tracer pgx.QueryTracer) *reconcile.Reconciler {
	t.Helper()
	cfg := r.runtime.Config()
	cfg.ConnConfig.Tracer = tracer
	pool, err := pgxpool.NewWithConfig(r.ctx, cfg)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	r.runtime = pool
	r.repo = kanamepg.New(pool, nil)
	r.repo, _ = fullContractRepository(t, r)
	return bindingStageEngine(t, r, nil)
}

func TestBindingRegistrationDeltaKeepsAccountWorkIndependent(t *testing.T) {
	var id domain.AccessBindingID
	var ownGroup, foreignGroup string
	world, seat, _ := personalBootstrapTestRig(t, "active", false, func(r protocolRig, _ *kanamepg.Repository) {
		ownGroup = stageSeedGroups(t, r, r.a, 1, "account-delta-own")[0]
		foreignGroup = stageSeedGroups(t, r, r.b, 1, "account-delta-foreign")[0]
		id = stageBinding(t, r, r.a, false)
	})
	store := personalBootstrapRegistrationStore(t, world.r, seat)
	t.Run("independent registration", func(t *testing.T) {
		checkBindingAccountRegistrationDelta(t, world.r, store,
			id, "accounts", "v_get", "iam_group:"+ownGroup, "iam_group:"+foreignGroup, nil, bindingStageEngine)
	})
	t.Run("new matching group", func(t *testing.T) {
		addMatchingGroup := func(t *testing.T, r protocolRig) string {
			writer, err := r.repo.ParticipantAuthorityWriter(r.ctx, r.intent(r.a))
			require.NoError(t, err)
			lifecycleWriterCleanup(t, writer)
			group := domain.Group{ID: domain.GroupID(ids.NewID("grp")), AccountID: domain.AccountID(r.a), Name: "account-delta-actual-match"}
			_, err = writer.GroupsW().Insert(r.ctx, group)
			require.NoError(t, err)
			require.NoError(t, writer.Commit(r.ctx))
			return "iam_group:" + string(group.ID)
		}
		checkBindingAccountRegistrationDelta(t, world.r, store,
			id, "accounts", "v_get", "iam_group:"+ownGroup, "iam_group:"+foreignGroup, addMatchingGroup, bindingStageEngine)
	})
}

func TestBindingRegistrationDeltaKeepsGlobalAccountWorkIndependent(t *testing.T) {
	var id domain.AccessBindingID
	var ownRole, foreignRole domain.RoleID
	world, seat, _ := personalBootstrapTestRig(t, "active", false, func(r protocolRig, _ *kanamepg.Repository) {
		owner := seedMemberUser(t, r.ctx, r.admin, r.a, "account-delta-role-owner")
		foreign := seedMemberUser(t, r.ctx, r.admin, r.b, "account-delta-role-foreign")
		_, err := r.admin.Exec(r.ctx, `UPDATE kaname.users SET email_verified_at=clock_timestamp() WHERE id=ANY($1::text[])`, []string{owner, foreign})
		require.NoError(t, err)
		rule := domain.Rule{Module: "iam", Resources: []string{"role"}, Verbs: []string{"update"}}
		id = groupLifecycleBinding(t, r, r.a, owner, "account_delta_own_role", rule)
		other := groupLifecycleBinding(t, r, r.b, foreign, "account_delta_foreign_role", rule)
		require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT role_id FROM kaname.access_bindings WHERE id=$1`, id).Scan(&ownRole))
		require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT role_id FROM kaname.access_bindings WHERE id=$1`, other).Scan(&foreignRole))
	})
	checkBindingAccountRegistrationDelta(t, world.r, personalBootstrapRegistrationStore(t, world.r, seat),
		id, "global", "v_update", "iam_role:"+string(ownRole), "iam_role:"+string(foreignRole), nil, bindingStageEngine)
}

func TestBindingRegistrationDeltaKeepsAccountMirrorIndependent(t *testing.T) {
	r, id, network, _ := mirrorLocalityFixture(t)
	repo, _ := fullContractActivate(t, r)
	participant, err := kanamepg.NewHumanAdmissionParticipant(r.ctx, repo, r.bundle)
	require.NoError(t, err)
	store := kanamepg.NewRegistrationStore(r.runtime).WithHumanAdmissionParticipant(participant)
	checkBindingAccountRegistrationDelta(t, r, store,
		id, "accounts", "v_get", "vpc_network:"+network, "vpc_network:"+ids.NewID("net"), nil, bindingAccountDeltaFullEngine)
}

func checkBindingAccountRegistrationDelta(t *testing.T, r protocolRig, registrationStore *kanamepg.RegistrationStore,
	id domain.AccessBindingID, mode, relation, ownObject, foreignObject string, addMatching func(*testing.T, protocolRig) string,
	newEngine func(*testing.T, protocolRig, pgx.QueryTracer) *reconcile.Reconciler,
) {
	t.Helper()
	r = bindingFunctionalRequestRig(t, r, context.WithoutCancel(r.ctx))
	store := &personalBootstrapRegistrationObserver{regStore: regStore{inner: registrationStore}}
	registrar, _, _ := admissionRegistrar(t, r, store)
	queue := kanamepg.NewBindingWorkQueue(r.runtime, "account-registration-delta")
	var generation int64
	require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT coalesce((SELECT requested FROM kaname.binding_reconcile_work WHERE binding_id=$1),0)`, id).Scan(&generation))
	require.NoError(t, queue.RequestBinding(r.ctx, id, generation+1))
	claim, err := claimDeltaTarget(t, r, queue, id, time.Minute)
	require.NoError(t, err)
	require.Equal(t, id, claim.ID)
	trace := &bindingAccountDeltaRace{beforeEntry: make(chan chan struct{})}
	engine := newEngine(t, r, trace)
	ctx, cancel := context.WithCancel(seed.WithBindingClaim(r.ctx, claim))
	done := make(chan struct{})
	var result error
	go func() {
		defer close(done)
		result = engine.SweepBinding(ctx, id)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})

	var arrivals int
	var matchingObject string
wait:
	for {
		select {
		case resume := <-trace.beforeEntry:
			out, err := registrar.Execute(ctx, registration.Input{Email: fmt.Sprintf("delta-account-%d-%s@example.invalid", arrivals, ids.NewID("tst")), Password: "correct-horse-battery-staple-9"})
			require.NoError(t, store.err)
			require.NoError(t, err)
			require.False(t, out.Invited)
			require.NotContains(t, []string{r.a, r.b}, string(out.View.User.AccountID))
			if arrivals == 0 && addMatching != nil {
				matchingObject = addMatching(t, r)
			}
			arrivals++
			close(resume)
		case <-done:
			break wait
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	t.Logf("fresh registrations=%d, signed writer modes=%v, epoch conflicts=%d", arrivals, trace.modes, len(trace.epochErrors))
	require.NoError(t, result)
	if addMatching == nil {
		require.Equal(t, []string{mode}, trace.modes)
		require.Equal(t, 1, arrivals)
		require.Empty(t, trace.epochErrors)
	} else {
		require.Equal(t, []string{mode, mode}, trace.modes)
		require.Equal(t, 2, arrivals)
		require.Len(t, trace.epochErrors, 1)
		require.Equal(t, "binding stage changed", trace.epochErrors[0].Message)
	}
	var user string
	require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT subject_id FROM kaname.access_bindings WHERE id=$1`, id).Scan(&user))
	require.True(t, ledgerHasTuple(t, r.ctx, r.runtime, id, "user:"+user, relation, ownObject))
	require.False(t, ledgerHasTuple(t, r.ctx, r.runtime, id, "user:"+user, relation, foreignObject))
	if addMatching != nil {
		require.NotEmpty(t, matchingObject)
		require.True(t, ledgerHasTuple(t, r.ctx, r.runtime, id, "user:"+user, relation, matchingObject))
	}
	var requested, applied int64
	require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT requested,applied_generation FROM kaname.binding_reconcile_work WHERE binding_id=$1`, id).Scan(&requested, &applied))
	require.Equal(t, claim.Generation, applied)
	require.Equal(t, claim.Generation, requested, "a fresh foreign account contributes no candidates to an account census")
	ack, err := queue.FinishBinding(r.ctx, claim, seed.BindingConvergeOutcomeConverged)
	require.NoError(t, err)
	require.True(t, ack)
}

func TestBindingScopedRegistrationDeltaMigrationRoundTrip(t *testing.T) {
	stage, _ := historicalMigrationStage(t, "_binding_account_registration_delta.sql")
	ctx, admin, _ := authorityTestDB(t, stage)
	db := stdlib.OpenDB(*admin.Config().ConnConfig)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	provider := stagedMigrationProvider(t, db, migrations.FS)

	const capabilities = `SELECT
    to_regprocedure('kaname.authority_binding_stage_capture_scoped_delta_v1(jsonb,text[],jsonb,integer,integer)') IS NOT NULL
      AND to_regprocedure('kaname.authority_binding_stage_rebase_account_delta_v1(text,text[],jsonb,integer,integer)') IS NOT NULL,
    to_regprocedure('kaname.authority_binding_stage_capture_delta_v1(jsonb,text[],jsonb,integer,integer)') IS NOT NULL
      AND to_regclass('kaname_reconcile.binding_registration_delta') IS NOT NULL`
	var current, previous bool
	down, err := provider.Down(ctx)
	require.NoError(t, err)
	require.Equal(t, stage.version, down.Source.Version)
	require.NoError(t, admin.QueryRow(ctx, capabilities).Scan(&current, &previous))
	require.False(t, current)
	require.True(t, previous)
	up, err := provider.UpByOne(ctx)
	require.NoError(t, err)
	require.Equal(t, stage.version, up.Source.Version)
	require.NoError(t, admin.QueryRow(ctx, capabilities).Scan(&current, &previous))
	require.True(t, current)
	require.True(t, previous)
}
