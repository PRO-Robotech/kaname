// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/grpcsrv"
	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/moduleidentity"
	"github.com/PRO-Robotech/kaname/internal/outboxtypes"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	"github.com/PRO-Robotech/kaname/internal/testsupport/bindingset"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func TestGen1ResourceUnregisterSubtractsRegistrySurvivorClaims(t *testing.T) {
	testResourceUnregisterSubtractsRegistrySurvivorClaims(t, "gen1")
}

func TestFullResourceUnregisterSubtractsRegistrySurvivorClaims(t *testing.T) {
	for _, flavor := range []string{"static", "published"} {
		t.Run(flavor, func(t *testing.T) {
			testResourceUnregisterSubtractsRegistrySurvivorClaims(t, flavor)
		})
	}
}

func testResourceUnregisterSubtractsRegistrySurvivorClaims(t *testing.T, flavor string) {
	t.Helper()
	setupStarted := time.Now()
	f := newResourceParticipantFixture(t, false)
	r := f.r
	pool := r.admin
	const removed, kept, parent = "maxrules_removed", "maxrules_kept", "maxrules_other_parent"
	const held = "concurrent_object_write"
	const registry, typ = "registry.registries", "registry.repositories"
	const registryModel, repoModel = "registry_registry", "registry_repository"

	setup := publicReadFixtureOver(pool)
	version := time.Now().UTC().Truncate(time.Microsecond)
	registerRegistry := func(id string) {
		t.Helper()
		require.NoError(t, setup.Register(r.ctx, &iamv1.RegisterResourceRequest{
			SubjectId: "project:" + f.scene.Project, Relation: "project", Object: registryModel + ":" + id,
			ParentProjectId: f.scene.Project, ParentAccountId: f.scene.Account, ParentChain: f.scene.ProjectChain(), SourceVersion: timestamppb.New(version),
		}))
	}
	for _, id := range []string{removed, kept, parent} {
		registerRegistry(id)
	}
	// The same-ID repositories belong to a different registry in the same project.
	// Project-scoped reconciliation uses the project stored in each mirror row.
	registryParent := registryModel + ":" + parent
	repositoryChain := append([]string{registryParent}, f.scene.ProjectChain()...)
	for _, id := range []string{removed, kept} {
		require.NoError(t, setup.Register(r.ctx, &iamv1.RegisterResourceRequest{
			SubjectId: registryParent, Relation: "parent", Object: publicReadObject(id),
			ParentProjectId: f.scene.Project, ParentAccountId: f.scene.Account,
			ParentChain: repositoryChain, SourceVersion: timestamppb.New(version),
		}))
	}

	roster, err := moduleidentity.Parse([]string{"modules/kacho-registry=module-writer"})
	require.NoError(t, err)
	owner := lifecycleOwner(r)
	writer, err := owner.Writer(r.ctx)
	require.NoError(t, err)
	t.Cleanup(func() { policyFixtureRollback(writer) })
	_, err = writer.ServiceAccountsW().Insert(r.ctx, domain.ServiceAccount{
		ID: domain.ServiceAccountID(authzguard.ServiceAccountIDForService("registry")), AccountID: domain.AccountID(r.a),
		Name: "kacho-registry", Description: "Registry withdrawal module identity",
	})
	require.NoError(t, err)
	require.NoError(t, writer.Commit(r.ctx))
	require.NoError(t, seed.ApplyRegistrationAccountWriters(r.ctx, kanamepg.NewRegistrationAccountWriterStore(pool), roster,
		seed.RegistrationWriterPlan{Assignments: []domain.RegistrationAccountWriter{{AssignmentID: "registry-withdrawal", AccountID: f.scene.Account, Module: "registry"}}}))

	facts := f.source.Facts()
	type fixture struct {
		name       string
		count      int
		alternate  bool
		losesGrant bool
	}
	cases := []fixture{
		{name: "max_without_alternative", count: domain.MaxRules, losesGrant: true},
		{name: "under_limit", count: 1},
		{name: "max_with_alternative", count: domain.MaxRules, alternate: true},
	}
	type coordinate struct {
		rows         int
		claims       []string
		materialized *time.Time
	}
	read := func(t *testing.T, ctx context.Context, binding domain.AccessBindingID, objectType, id string) coordinate {
		t.Helper()
		var result coordinate
		require.NoError(t, pool.QueryRow(ctx, `
SELECT
 (SELECT count(*) FROM kaname.access_binding_target_members
  WHERE binding_id=$1 AND object_type=$2 AND object_id=$3 AND verification_status='ACTIVE'),
 ARRAY(SELECT relation FROM kaname.access_binding_emitted_tuples
  WHERE binding_id=$1 AND member_object_type=$2 AND member_object_id=$3 AND source='member' ORDER BY relation),
 (SELECT max(updated_at) FROM kaname.access_binding_target_members
  WHERE binding_id=$1 AND object_type=$2 AND object_id=$3 AND verification_status='ACTIVE')`,
			binding, objectType, id).Scan(&result.rows, &result.claims, &result.materialized))
		return result
	}
	type materializedCase struct {
		fixture
		binding           domain.AccessBindingID
		role              domain.RoleID
		subject           string
		keptRegistry      coordinate
		removedRepository coordinate
		keptRepository    coordinate
	}
	// Each flavor gets its own database and role ID namespace. The last
	// digit keeps the withdrawal plan in fixture case order.
	roleIDSuffix := domain.DerivedIDSuffix("registry-withdrawal-survivor/" + flavor)
	roleIDPrefix := domain.PrefixRole + roleIDSuffix[:len(roleIDSuffix)-1]
	rec, _ := newReconciler(pool)
	seedBinding := func(roleID domain.RoleID, name string, rules domain.Rules) (domain.AccessBindingID, string) {
		t.Helper()
		subject := seedMemberUser(t, r.ctx, pool, f.scene.Account, name)
		_, err := pool.Exec(r.ctx, `UPDATE kaname.users SET email_verified_at=clock_timestamp() WHERE id=$1`, subject)
		require.NoError(t, err)
		projection, err := facts.ProjectGrantRules(rules, domain.TenantPolicy())
		require.NoError(t, err)
		w, err := owner.Writer(r.ctx)
		require.NoError(t, err)
		t.Cleanup(func() { policyFixtureRollback(w) })
		role, err := w.RolesW().Insert(r.ctx, domain.Role{
			ID: roleID, ProjectID: domain.ProjectID(f.scene.Project),
			Name: domain.RoleName(name), Rules: rules, Permissions: projection.Permissions,
		})
		require.NoError(t, err)
		require.NoError(t, w.RolesW().ReplaceRuleSelectors(r.ctx, role.ID, projection.Selectors))
		require.NoError(t, w.RolesW().ReplaceRoleVerbs(r.ctx, role.ID, projection.Verbs))
		require.NoError(t, w.RolesW().ReplaceRuleRefs(r.ctx, role.ID, domain.RuleRefsOf(rules)))
		binding := domain.AccessBindingID(ids.NewID("acb"))
		_, err = bindingset.Insert(r.ctx, w.AccessBindingsW(), domain.AccessBinding{
			ID: binding, RoleID: role.ID, SubjectType: domain.SubjectTypeUser, SubjectID: domain.SubjectID(subject),
			ResourceType: "project", ResourceID: f.scene.Project, Scope: domain.ScopeProject,
			Status: domain.AccessBindingStatusActive, Target: domain.AccessTarget{AllInScope: true},
		})
		require.NoError(t, err)
		require.NoError(t, w.Commit(r.ctx))
		return binding, "user:" + subject
	}
	var checks []materializedCase
	for i, c := range cases {
		rules := domain.Rules{{Module: "registry", Resources: []string{"registries", "repositories"}, Verbs: []string{"get"}, ResourceNames: []string{removed, kept}}}
		if c.alternate {
			rules = append(rules, domain.Rule{Module: "registry", Resources: []string{"repositories"}, Verbs: []string{"get"}, ResourceNames: []string{removed}})
		}
		for len(rules) < c.count {
			rules = append(rules, domain.Rule{Module: "iam", Resources: []string{"account"}, Verbs: []string{"get"}})
		}
		roleID := domain.RoleID(fmt.Sprintf("%s%d", roleIDPrefix, i))
		binding, subject := seedBinding(roleID, c.name, rules)
		require.NoError(t, rec.ReconcileBinding(r.ctx, binding))
		removedRegistry, keptRegistry := read(t, r.ctx, binding, registry, removed), read(t, r.ctx, binding, registry, kept)
		removedRepository, keptRepository := read(t, r.ctx, binding, typ, removed), read(t, r.ctx, binding, typ, kept)
		for _, before := range []coordinate{removedRegistry, keptRegistry, removedRepository, keptRepository} {
			require.Positive(t, before.rows, c.name)
			require.Contains(t, before.claims, "v_get", c.name)
		}
		checks = append(checks, materializedCase{c, binding, roleID, subject, keptRegistry, removedRepository, keptRepository})
	}

	// The held pass uses its own registry and a one-rule role. Its binding
	// starts with no materialized claims, so the pass must write one.
	var heldBinding domain.AccessBindingID
	var heldSubject string
	var trace *registryObjectWriteHold
	if flavor == "static" {
		registerRegistry(held)
		heldBinding, heldSubject = seedBinding(domain.RoleID(ids.NewID("rol")), "registry_held_object_reader", domain.Rules{{
			Module: "registry", Resources: []string{"registries"}, Verbs: []string{"get"}, ResourceNames: []string{held, kept},
		}})
		before := read(t, r.ctx, heldBinding, registry, held)
		require.Zero(t, before.rows)
		require.Empty(t, before.claims)
		require.Zero(t, factsOn(t, r.ctx, pool, heldSubject, registryModel, held))

		trace = &registryObjectWriteHold{reached: make(chan uint32, 1), release: make(chan struct{})}
		config := r.runtime.Config()
		config.ConnConfig.Tracer = trace
		runtime, err := pgxpool.NewWithConfig(r.ctx, config)
		require.NoError(t, err)
		t.Cleanup(runtime.Close)
		r.runtime, r.repo = runtime, kanamepg.New(runtime, nil)
	}

	gate := authzguard.NewRelationWriteGate(delegationNativeDoor{r}).WithModuleRoster(roster)
	ctx := grpcsrv.WithCertIdentityIn(r.ctx, grpcsrv.NewTrustDomain("kacho.cloud"), "spiffe://kacho.cloud/ns/modules/sa/kacho-registry", true)
	repo, bundle := r.repo, r.bundle
	if flavor == "gen1" {
		require.NoError(t, owner.ActivateAuthorityBundle(r.ctx, r.bundle))
		installGen1ResourceRoleReceipts(t, r)
	} else {
		ctx, repo, bundle = fullRegistryResourceContract(t, r, ctx, flavor == "published")
	}
	require.NoError(t, gate.AuthorizeAccount(ctx, f.scene.Account))
	runner, err := kanamepg.NewResourceDecisionRunner(ctx, repo, bundle, gate)
	require.NoError(t, err)
	readRig := r
	readRig.bundle = bundle
	native := func(t *testing.T, ctx context.Context, subject, model, id string, want bool) {
		t.Helper()
		allowed, err := (delegationNativeDoor{readRig}).Check(ctx, subject, "v_get", model+":"+id)
		require.NoError(t, err)
		require.Equal(t, want, allowed, "%s %s:%s", subject, model, id)
	}
	list := func(t *testing.T, ctx context.Context, subject, model string, want ...string) {
		t.Helper()
		tx, err := r.runtime.BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
		require.NoError(t, err)
		defer policyFixtureRollback(tx)
		ids, cursor, err := relverdict.List(ctx, tx, relverdict.ListQuery{
			PreparedPlans: bundle, Subject: subject, ObjectType: model, Relation: "v_get", Limit: 25,
		})
		require.NoError(t, err)
		require.Empty(t, cursor)
		require.ElementsMatch(t, want, ids, "%s %s", subject, model)
	}
	for _, c := range checks {
		native(t, ctx, c.subject, registryModel, removed, true)
		native(t, ctx, c.subject, registryModel, kept, true)
		native(t, ctx, c.subject, repoModel, removed, true)
		native(t, ctx, c.subject, repoModel, kept, true)
		list(t, ctx, c.subject, registryModel, removed, kept)
		list(t, ctx, c.subject, repoModel, removed, kept)
	}
	if trace != nil {
		native(t, ctx, heldSubject, registryModel, held, true)
		list(t, ctx, heldSubject, registryModel, held, kept)
	}
	mirrorExists := func(ctx context.Context, typ, id string) bool {
		t.Helper()
		var live bool
		require.NoError(t, pool.QueryRow(ctx, `SELECT EXISTS(SELECT FROM kaname.resource_mirror WHERE object_type=$1 AND object_id=$2)`,
			typ, id).Scan(&live))
		return live
	}
	require.True(t, mirrorExists(ctx, registry, removed))
	var journalBefore, fgaBefore int64
	require.NoError(t, pool.QueryRow(ctx, `SELECT
 (SELECT coalesce(max(sequence_no),0) FROM kaname.resource_journal),
 (SELECT coalesce(max(id),0) FROM kaname.fga_outbox)`).Scan(&journalBefore, &fgaBefore))

	setupDeadline, _ := ctx.Deadline()
	t.Logf("REGISTRY_WITHDRAWAL_SETUP elapsed=%s inherited_remaining=%s",
		time.Since(setupStarted), time.Until(setupDeadline))

	// Preserve the staged identity and FULL/publication pin across phase deadlines.
	callCtx, cancelCall := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancelCall()
	callStarted := time.Now()
	intent := func(id string) kaname.ResourceDecisionIntent {
		return kaname.ResourceDecisionIntent{
			Action: kaname.ResourceDecisionUnregister,
			Tuple:  outboxtypes.RelationTuple{User: "project:" + f.scene.Project, Relation: "project", Object: registryModel + ":" + id},
			Mirror: outboxtypes.ResourceMirrorRow{ObjectType: registryModel, ObjectID: id, SourceVersion: version.Add(time.Second)},
		}
	}
	result, err := runner.RunResourceDecision(callCtx, intent(removed))
	callElapsed, callDeadline := time.Since(callStarted), callCtx.Err() == context.DeadlineExceeded
	cancelCall()
	t.Logf("REGISTRY_WITHDRAWAL_CALL elapsed=%s deadline_exceeded=%t", callElapsed, callDeadline)
	resourcePublicRequireNoError(t, err)
	require.True(t, result.Changed)

	checkCtx, cancelChecks := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancelChecks()
	require.False(t, mirrorExists(checkCtx, registry, removed))
	require.True(t, mirrorExists(checkCtx, registry, kept))
	require.True(t, mirrorExists(checkCtx, registry, parent))
	require.True(t, mirrorExists(checkCtx, typ, removed))
	require.True(t, mirrorExists(checkCtx, typ, kept))
	assertRetired := func(t *testing.T, ctx context.Context, binding domain.AccessBindingID, subject, objectType, model, id string) {
		t.Helper()
		after := read(t, ctx, binding, objectType, id)
		require.Zero(t, after.rows)
		require.Empty(t, after.claims)
		require.Nil(t, after.materialized)
		require.Zero(t, factsOn(t, ctx, pool, subject, model, id))
		native(t, ctx, subject, model, id, false)
	}

	var deletedSubject string
	for _, c := range checks {
		if c.losesGrant {
			deletedSubject = c.subject
		}
		t.Run(c.name, func(t *testing.T) {
			assertRetired(t, checkCtx, c.binding, c.subject, registry, registryModel, removed)
			require.Equal(t, c.keptRegistry, read(t, checkCtx, c.binding, registry, kept))
			native(t, checkCtx, c.subject, registryModel, kept, true)
			list(t, checkCtx, c.subject, registryModel, kept)
			require.Equal(t, c.keptRepository, read(t, checkCtx, c.binding, typ, kept),
				"FP changes preserve existing member visibility and materialization time")
			native(t, checkCtx, c.subject, repoModel, kept, true)
			var roleHeld, bindingHeld bool
			var roleUpdates, exactRoleUpdates int
			require.NoError(t, pool.QueryRow(checkCtx, `SELECT
 EXISTS(SELECT FROM kaname.roles WHERE id=$1 AND live),
 EXISTS(SELECT FROM kaname.access_bindings WHERE id=$2 AND role_id=$1 AND status='ACTIVE' AND revoked_at IS NULL),
 count(*),
 count(*) FILTER (WHERE event_type='UPDATED' AND project_id=$4
  AND scope=jsonb_build_array(jsonb_build_object('type','project','id',project_id))
  AND payload=jsonb_build_object('id',resource_id))
FROM kaname.resource_journal
WHERE resource_kind='iam_role' AND resource_id=$1 AND sequence_no>$3`,
				c.role, c.binding, journalBefore, f.scene.Project).Scan(&roleHeld, &bindingHeld, &roleUpdates, &exactRoleUpdates))
			require.True(t, roleHeld)
			require.True(t, bindingHeld)
			require.Equal(t, 1, roleUpdates)
			require.Equal(t, 1, exactRoleUpdates)
			if c.losesGrant {
				assertRetired(t, checkCtx, c.binding, c.subject, typ, repoModel, removed)
				list(t, checkCtx, c.subject, repoModel, kept)
			} else {
				require.Equal(t, c.removedRepository, read(t, checkCtx, c.binding, typ, removed))
				native(t, checkCtx, c.subject, repoModel, removed, true)
				list(t, checkCtx, c.subject, repoModel, removed, kept)
			}
		})
	}
	require.NotEmpty(t, deletedSubject)
	var repoEvents, exactDeletes int
	require.NoError(t, pool.QueryRow(checkCtx, `SELECT count(*),count(*) FILTER (
 WHERE event_type='fga.tuple.delete'
 AND payload=jsonb_build_object('object',$2::text,'user',$4::text,'relations',jsonb_build_array('v_get','viewer')))
FROM kaname.fga_outbox WHERE id>$1 AND payload->>'object' IN ($2,$3)`,
		fgaBefore, publicReadObject(removed), publicReadObject(kept), deletedSubject).Scan(&repoEvents, &exactDeletes))
	require.Equal(t, 1, repoEvents)
	require.Equal(t, 1, exactDeletes)

	if trace != nil {
		t.Run("held_object_pass", func(t *testing.T) {
			raceCtx, cancelRace := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
			defer cancelRace()
			result, err := withdrawWhileRegistryObjectWrites(t, raceCtx, r, runner, trace, registry, held, intent(held))
			resourcePublicRequireNoError(t, err)
			require.True(t, result.Changed)

			readCtx, cancelRead := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
			defer cancelRead()
			require.False(t, mirrorExists(readCtx, registry, held))
			assertRetired(t, readCtx, heldBinding, heldSubject, registry, registryModel, held)
			list(t, readCtx, heldSubject, registryModel, kept)
			var wroteClaim, deletedClaim int64
			require.NoError(t, pool.QueryRow(readCtx, `SELECT
 coalesce(min(id) FILTER (WHERE event_type='fga.tuple.write'),0),
 coalesce(min(id) FILTER (WHERE event_type='fga.tuple.delete'),0)
FROM kaname.fga_outbox WHERE id>$1 AND payload->>'object'=$2 AND payload->>'user'=$3
AND (payload->>'relation'='v_get' OR payload->'relations' ? 'v_get')`,
				fgaBefore, registryModel+":"+held, heldSubject).Scan(&wroteClaim, &deletedClaim))
			require.Positive(t, wroteClaim, "the held object pass committed the binding's claim")
			require.Greater(t, deletedClaim, wroteClaim, "the signed withdrawal then retired the binding's claim")
		})
	}
}

type registryObjectWriteContextKey struct{}

type registryObjectWriteHold struct {
	reached  chan uint32
	release  chan struct{}
	once     sync.Once
	deadlock atomic.Bool
}

func (h *registryObjectWriteHold) TraceQueryStart(ctx context.Context, conn *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	if ctx.Value(registryObjectWriteContextKey{}) == true && strings.HasPrefix(data.SQL, "INSERT INTO kaname.access_binding_target_members") {
		h.once.Do(func() {
			h.reached <- conn.PgConn().PID()
			select {
			case <-h.release:
			case <-ctx.Done():
			}
		})
	}
	return ctx
}

func (h *registryObjectWriteHold) TraceQueryEnd(_ context.Context, _ *pgx.Conn, data pgx.TraceQueryEndData) {
	var pgErr *pgconn.PgError
	if errors.As(data.Err, &pgErr) && pgErr.Code == "40P01" {
		h.deadlock.Store(true)
	}
}

func withdrawWhileRegistryObjectWrites(t *testing.T, ctx context.Context, r protocolRig, runner *kanamepg.ResourceDecisionRunner, hold *registryObjectWriteHold, typ, id string, intent kaname.ResourceDecisionIntent) (kaname.ResourceDecisionResult, error) {
	t.Helper()
	release := sync.OnceFunc(func() { close(hold.release) })
	defer release()
	engine, err := runner.NewObjectReconciler(nil)
	require.NoError(t, err)
	pass := make(chan error, 1)
	go func() {
		pass <- engine.ReconcileObject(context.WithValue(ctx, registryObjectWriteContextKey{}, true), typ, id)
	}()
	var blocker uint32
	select {
	case blocker = <-hold.reached:
	case err := <-pass:
		t.Fatalf("signed object pass ended before its first member write: %v", err)
	case <-ctx.Done():
		t.Fatalf("signed object pass failed to reach its first member write: %v", ctx.Err())
	}
	// The object pass has its write transaction and locks. The retirement
	// must wait for that exact backend before computing the committed effect.
	type withdrawalResult struct {
		result kaname.ResourceDecisionResult
		err    error
	}
	done := make(chan withdrawalResult, 1)
	go func() {
		result, err := runner.RunResourceDecision(ctx, intent)
		done <- withdrawalResult{result, err}
	}()
	r.ctx = ctx
	resourcePublicWaitBlocked(t, r, blocker, r.role, "authority_resource_")
	release()
	resourcePublicRequireNoError(t, <-pass)
	withdrawal := <-done
	require.False(t, hold.deadlock.Load(), "neither signed transaction hit a PostgreSQL deadlock, including attempts retried by the runner")
	return withdrawal.result, withdrawal.err
}
