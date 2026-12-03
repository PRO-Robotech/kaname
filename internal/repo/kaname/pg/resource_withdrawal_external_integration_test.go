// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/grpcsrv"
	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding/reconcile"
	internaliam "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/internal_iam"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/modulecatalog"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/catalog"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/moduleidentity"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	"github.com/PRO-Robotech/kaname/internal/testsupport/bindingset"
	"github.com/PRO-Robotech/kaname/internal/testsupport/registrationscene"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func TestSignedExternalMirrorWithdrawalIsAtomicAndSubtractive(t *testing.T) {
	for _, flavor := range []string{"gen1", "full", "published"} {
		t.Run(flavor, func(t *testing.T) { testSignedExternalMirrorWithdrawal(t, flavor) })
	}
}

func testSignedExternalMirrorWithdrawal(t *testing.T, flavor string) {
	t.Helper()
	setupStarted := time.Now()
	const removed, other = "withdrawal_container", "independent_container"
	const removedChild, kept, newChild = "withdrawal_child", "independent_child", "unseen_child"
	const container, child = "childstage.container", "childstage.child"
	const containerModel, childModel = "childstage_container", "childstage_child"
	policy := catalog.ChildRegistrationRule{Verb: "registerchild", ParentSegments: 1, MaxChildren: 24, MaxCreates: 4, WindowSeconds: 60}
	r, owner, scene, _ := childStageFixtureWithPolicy(t, policy, removed, other)
	fixtureElapsed := time.Since(setupStarted)
	trace := &finalDecisionTrace{}
	runtime := finalDecisionTracePool(t, r.ctx, r.runtime, trace)
	r.runtime.Close()
	r.runtime, r.repo = runtime, kanamepg.New(runtime, nil)
	roster, err := moduleidentity.Parse([]string{"modules/kacho-childstage=module-writer"})
	require.NoError(t, err)
	w, err := owner.Writer(r.ctx)
	require.NoError(t, err)
	t.Cleanup(func() { policyFixtureRollback(w) })
	_, err = w.ServiceAccountsW().Insert(r.ctx, domain.ServiceAccount{
		ID: domain.ServiceAccountID(authzguard.ServiceAccountIDForService("childstage")), AccountID: domain.AccountID(r.a),
		Name: "kacho-childstage", Description: "External withdrawal module identity",
	})
	require.NoError(t, err)
	require.NoError(t, w.Commit(r.ctx))
	require.NoError(t, seed.ApplyRegistrationAccountWriters(r.ctx, kanamepg.NewRegistrationAccountWriterStore(r.admin), roster,
		seed.RegistrationWriterPlan{Assignments: []domain.RegistrationAccountWriter{{AssignmentID: "external-withdrawal", AccountID: scene.Account, Module: "childstage"}}}))
	gate := authzguard.NewRelationWriteGate(delegationNativeDoor{r}).WithModuleRoster(roster)
	ctx := grpcsrv.WithCertIdentityIn(r.ctx, grpcsrv.NewTrustDomain("kacho.cloud"), "spiffe://kacho.cloud/ns/modules/sa/kacho-childstage", true)
	require.NoError(t, gate.AuthorizeAccount(ctx, scene.Account))

	var halves catalog.Halves
	require.NoError(t, json.Unmarshal(r.bundle.CanonicalCatalog(), &halves))
	facts, err := catalog.NewFacts(halves)
	require.NoError(t, err)
	source := catalog.Fixed{F: facts}
	// Re-registering the new incarnation expands existing recipient effects.
	// Give the certified module the same real destination-account Grant as
	// the ordinary signed registration fixture.
	seedResourceParticipantGrant(t, r, scene, source, "childstage", domain.ScopeAccount)
	rec := reconcile.New(kanamepg.NewReconcileAdapter(r.admin, source), nil, source)
	setup := internaliam.NewRegisterResourceUseCase(kanamepg.NewFGAOutboxEmitter(), kanamepg.NewResourceMirrorEmitter(),
		kanamepg.NewRegistrationTxBeginner(r.admin), kanamepg.NewCatalogTypeReader(), kanamepg.NewPublicReadPublisher(),
		nil, kanamepg.NewRegistrationAudit(), kanamepg.NewRegistrationScopeReader()).WithRegistrationAuthority(gate)
	version := time.Now().UTC().Truncate(time.Microsecond)
	registerChild := func(id, parent string) error {
		parentRef := containerModel + ":" + parent
		return setup.Register(ctx, &iamv1.RegisterResourceRequest{
			SubjectId: parentRef, Relation: "parent", Object: childModel + ":" + id,
			ParentAccountId: scene.Account, ParentProjectId: scene.Project,
			ParentChain: append([]string{parentRef}, scene.ProjectChain()...), SourceVersion: timestamppb.New(version),
		})
	}
	require.NoError(t, registerChild(removedChild, removed))
	require.NoError(t, registerChild(removed, other))
	require.NoError(t, registerChild(kept, other))

	seedBinding := func(scope registrationscene.Scene, name string, rules domain.Rules, status domain.AccessBindingStatus) (domain.AccessBindingID, string) {
		t.Helper()
		projection, err := facts.ProjectGrantRules(rules, domain.TenantPolicy())
		require.NoError(t, err)
		user := seedMemberUser(t, r.ctx, r.admin, scope.Account, name)
		_, err = r.admin.Exec(r.ctx, `UPDATE kaname.users SET email_verified_at=clock_timestamp() WHERE id=$1`, user)
		require.NoError(t, err)
		w, err := owner.Writer(r.ctx)
		require.NoError(t, err)
		t.Cleanup(func() { policyFixtureRollback(w) })
		role, err := w.RolesW().Insert(r.ctx, domain.Role{
			ID: domain.RoleID(ids.NewID("rol")), ProjectID: domain.ProjectID(scope.Project),
			Name: domain.RoleName(name), Rules: rules, Permissions: projection.Permissions,
		})
		require.NoError(t, err)
		require.NoError(t, w.RolesW().ReplaceRuleSelectors(r.ctx, role.ID, projection.Selectors))
		require.NoError(t, w.RolesW().ReplaceRoleVerbs(r.ctx, role.ID, projection.Verbs))
		require.NoError(t, w.RolesW().ReplaceRuleRefs(r.ctx, role.ID, domain.RuleRefsOf(rules)))
		id := domain.AccessBindingID(ids.NewID("acb"))
		_, err = bindingset.Insert(r.ctx, w.AccessBindingsW(), domain.AccessBinding{
			ID: id, RoleID: role.ID, SubjectType: domain.SubjectTypeUser, SubjectID: domain.SubjectID(user),
			ResourceType: "project", ResourceID: scope.Project, Scope: domain.ScopeProject,
			Status: status, Target: domain.AccessTarget{AllInScope: true},
		})
		require.NoError(t, err)
		require.NoError(t, w.Commit(r.ctx))
		if status == domain.AccessBindingStatusActive {
			require.NoError(t, rec.ReconcileBinding(r.ctx, id))
		}
		return id, "user:" + user
	}
	// At MaxRules the mixed rule cannot split. Its same-ID child loses the
	// materialized contribution even though that child's parent survives.
	rules := domain.Rules{{Module: "childstage", Resources: []string{"container", "child"}, Verbs: []string{"get"}, ResourceNames: []string{removed, kept}}}
	for len(rules) < domain.MaxRules {
		rules = append(rules, domain.Rule{Module: "iam", Resources: []string{"account"}, Verbs: []string{"get"}})
	}
	named, namedSubject := seedBinding(scene, "external_named_reader", rules, domain.AccessBindingStatusActive)
	nestedRules := domain.Rules{{
		Module: "childstage", Resources: []string{"container"}, Verbs: []string{"get"},
		Children: []domain.Rule{{Resources: []string{"child"}, Verbs: []string{"get"}}},
	}}
	nested, nestedSubject := seedBinding(scene, "external_nested_reader", nestedRules, domain.AccessBindingStatusActive)
	foreign := registrationscene.Seed(t, r.ctx, r.admin)
	pending, _ := seedBinding(foreign, "external_pending_reader", nestedRules, domain.AccessBindingStatusPending)
	// Existing REJECTED rows are selected by the normal object diff. Leave one
	// on the active nested binding to make a delayed upsert exercise that path.
	_, err = r.admin.Exec(r.ctx, `INSERT INTO kaname.access_binding_target_members
(binding_id,role_id,rule_fp,object_type,object_id,verification_status)
SELECT id,role_id,'retained-probe',$3,$4,CASE WHEN id=$1 THEN 'REJECTED' ELSE 'PENDING_VERIFICATION' END
FROM kaname.access_bindings WHERE id IN ($1,$2)`, nested, pending, container, removed)
	require.NoError(t, err)
	require.NoError(t, registerChild(newChild, other))

	claimCount := func(binding domain.AccessBindingID, typ, id string) int {
		t.Helper()
		var count int
		require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT count(*) FROM kaname.access_binding_emitted_tuples
WHERE binding_id=$1 AND source='member' AND member_object_type=$2 AND member_object_id=$3`, binding, typ, id).Scan(&count))
		return count
	}
	require.Positive(t, claimCount(nested, container, removed))
	require.Positive(t, claimCount(nested, child, removedChild))
	require.Positive(t, claimCount(named, child, removed))
	independent := claimCount(nested, child, removed)
	require.Positive(t, independent)
	require.Zero(t, claimCount(nested, child, newChild))

	repo, bundle := r.repo, r.bundle
	var grantSeat *pgxpool.Pool
	if flavor == "gen1" {
		require.NoError(t, owner.PrepareAuthorityBundle(r.ctx, r.bundle))
		require.NoError(t, owner.ActivateAuthorityBundle(r.ctx, r.bundle))
		grantSeat = installGen1ResourceRoleReceipts(t, r)
	} else {
		grantSeat, _, _ = roleActorFiniteLogin(t, r)
		part, err := modulecatalog.NewBaselinePublishedPart("childstage", childStageManifest(policy))
		require.NoError(t, err)
		ctx, repo, bundle = fullRegistryResourceContract(t, r, ctx, flavor == "published", part)
	}
	first, err := kanamepg.NewResourceDecisionRunner(ctx, repo, bundle, gate)
	require.NoError(t, err)
	second, err := kanamepg.NewResourceDecisionRunner(ctx, repo, bundle, gate)
	require.NoError(t, err)
	secondEngine, err := second.NewObjectReconciler(nil)
	require.NoError(t, err)
	staleUpsertEngine := secondEngine
	if flavor == "gen1" {
		// Gen1's background object callback uses the participant's global TX.
		participant, err := kanamepg.NewResourceObjectParticipant(ctx, repo, bundle)
		require.NoError(t, err)
		staleUpsertEngine, err = participant.NewObjectReconciler(nil)
		require.NoError(t, err)
	}
	// Exercise the public unregister dispatch through a separate object worker.
	uc := setup.WithObjectReconciler(secondEngine, nil)
	require.NoError(t, uc.WithResourceWithdrawalDecisionRunner(first))

	check := func(subject, typ, id string, want bool) {
		t.Helper()
		allowed, err := (delegationNativeDoor{r}).Check(r.ctx, subject, "v_get", typ+":"+id)
		require.NoError(t, err)
		require.Equal(t, want, allowed, "%s %s:%s", subject, typ, id)
	}
	list := func(subject string, want ...string) {
		t.Helper()
		tx, err := r.runtime.BeginTx(r.ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
		require.NoError(t, err)
		defer func() { _ = tx.Rollback(r.ctx) }()
		ids, cursor, err := relverdict.List(r.ctx, tx, relverdict.ListQuery{
			PreparedPlans: bundle, Subject: subject, ObjectType: childModel, Relation: "v_get", Limit: 25,
		})
		require.NoError(t, err)
		require.Empty(t, cursor)
		require.ElementsMatch(t, want, ids)
	}
	payload := &iamv1.UnregisterResourceRequest{
		SubjectId: "project:" + scene.Project, Relation: "project", Object: containerModel + ":" + removed,
		SourceVersion: timestamppb.New(version.Add(time.Second)),
	}
	check(namedSubject, childModel, removed, true)
	check(nestedSubject, childModel, removedChild, true)
	list(namedSubject, removed, kept)
	setupDeadline, _ := ctx.Deadline()
	t.Logf("EXTERNAL_WITHDRAWAL_SETUP fixture=%s total=%s inherited_remaining=%s",
		fixtureElapsed, time.Since(setupStarted), time.Until(setupDeadline))
	callCtx, cancelCall := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	err = observedExternalWithdrawal(t, callCtx, r, trace, func() error { return uc.Unregister(callCtx, payload) })
	cancelCall()
	require.NoError(t, err)

	// Keep the certificate identity and FULL/publication pin for the later
	// operations. Their assertions have a budget independent of the first call.
	ctx, cancelFollowup := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancelFollowup()
	r.ctx = ctx

	// The worker has never run. Read from a new transaction before claiming the
	// durable event to establish post-commit freshness.
	var queued int
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT count(*) FROM kaname.resource_reconcile_outbox
WHERE event_type='mirror.delete' AND sent_at IS NULL AND (object_type,object_id) IN (($1,$2),($3,$4))`,
		container, removed, child, removedChild).Scan(&queued))
	require.Equal(t, 2, queued)
	check(namedSubject, childModel, removed, false)
	check(nestedSubject, containerModel, removed, false)
	check(nestedSubject, childModel, removedChild, false)
	check(nestedSubject, childModel, removed, true)
	list(namedSubject, kept)
	list(nestedSubject, removed, kept, newChild)
	require.Zero(t, claimCount(nested, container, removed))
	require.Zero(t, claimCount(nested, child, removedChild))
	require.Zero(t, claimCount(named, child, removed))
	require.Equal(t, independent, claimCount(nested, child, removed))
	require.Zero(t, claimCount(nested, child, newChild), "unregister must not backfill the other branch")
	for _, target := range []struct{ typ, id string }{{container, removed}, {child, removedChild}} {
		require.NoError(t, secondEngine.ReconcileExternalRemoval(ctx, target.typ, target.id))
	}
	require.Zero(t, claimCount(nested, child, newChild), "durable cleanup must not backfill the other branch")
	require.NoError(t, staleUpsertEngine.ReconcileObject(ctx, container, removed))
	require.Zero(t, claimCount(nested, child, newChild), "stale upsert must not widen the live binding")
	require.NoError(t, staleUpsertEngine.ReconcileObjectForward(ctx, container, removed))
	require.Zero(t, claimCount(nested, child, newChild), "guarded forward from an older registration must stay subtractive")
	var rejected, pendingMembers int
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT
count(*) FILTER (WHERE binding_id=$1 AND verification_status='REJECTED'),
count(*) FILTER (WHERE binding_id=$2 AND verification_status='PENDING_VERIFICATION')
FROM kaname.access_binding_target_members WHERE object_type=$3 AND object_id=$4 AND rule_fp='retained-probe'`,
		nested, pending, container, removed).Scan(&rejected, &pendingMembers))
	require.Equal(t, 1, rejected)
	require.Equal(t, 1, pendingMembers)

	// A later registration supersedes the withdrawal only when its own
	// signed decision commits. Capture the exact prior withdrawal first.
	assertRetired := func() {
		t.Helper()
		var liveMirror, retired, savedScope bool
		require.NoError(t, r.admin.QueryRow(ctx, `SELECT
 EXISTS(SELECT FROM ONLY kaname.resource_mirror WHERE (object_type,object_id)=($1,$2)),
 EXISTS(SELECT FROM ONLY kaname.resource_registration_retirement
        WHERE (object_type,object_id,relation,subject)=($3,$2,'project',$4) AND delete_through=$5),
 EXISTS(SELECT FROM ONLY kaname.resource_registration_scope
        WHERE (object_type,object_id,project_id,account_id)=($3,$2,$6,$7))`,
			container, removed, containerModel, payload.GetSubjectId(), payload.GetSourceVersion().AsTime(),
			scene.Project, scene.Account).Scan(&liveMirror, &retired, &savedScope))
		require.False(t, liveMirror, "withdrawn mirror must remain absent")
		require.True(t, retired, "withdrawal keeps its exact tuple and version")
		require.True(t, savedScope, "withdrawal keeps the canonical project and account")
	}
	assertRetired()
	request := &iamv1.RegisterResourceRequest{
		SubjectId: "project:" + scene.Project, Relation: "project", Object: containerModel + ":" + removed,
		ParentProjectId: scene.Project, ParentAccountId: scene.Account, ParentChain: scene.ProjectChain(),
		SourceVersion: timestamppb.New(version.Add(2 * time.Second)),
	}
	if flavor == "published" {
		request.ParentProjectId = ""
	}
	registration := first
	seat := kanamepg.New(grantSeat, nil)
	if flavor == "gen1" {
		registration, err = first.WithGen1PublicationExecutor(ctx, seat)
		require.NoError(t, err)
	} else {
		var contract *kanamepg.FullWriterContract
		if flavor == "published" {
			publication, err := owner.LoadPublicationAuthorityBundle(ctx)
			require.NoError(t, err)
			require.Equal(t, bundle.Identity(), publication.Bundle.Identity())
			contract, err = kanamepg.NewPublishedFullWriterContract(ctx, seat, publication)
			require.NoError(t, err)
		} else {
			contract, err = kanamepg.NewFullWriterContract(ctx, seat, bundle)
			require.NoError(t, err)
		}
		seat, err = seat.WithFullWriterContract(contract)
		require.NoError(t, err)
		policy, err := kanamepg.NewRolePolicyWriters(ctx, repo, seat, bundle)
		require.NoError(t, err)
		registration, err = first.WithInstalledFirstRegistration(ctx, policy)
		require.NoError(t, err)
		require.True(t, registration.CanRegisterInitialAccessLabels())
		require.NoError(t, setup.WithResourceDecisionRunner(registration))
		err = setup.Register(ctx, request)
		require.ErrorIs(t, err, iamerr.ErrFailedPrecondition)
		require.ErrorContains(t, err, "Registration Grant writer unavailable")
		assertRetired()
		check(nestedSubject, containerModel, removed, false)

		registration, err = registration.WithFullPublicationExecutor(ctx, policy)
		require.NoError(t, err)
	}
	require.NoError(t, setup.WithResourceDecisionRunner(registration))
	require.NoError(t, setup.Register(ctx, request))
	if flavor == "published" {
		var restored bool
		require.NoError(t, r.admin.QueryRow(ctx, `SELECT EXISTS(
 SELECT FROM ONLY kaname.resource_mirror m
 JOIN ONLY kaname.resource_registration_scope s ON s.object_type=$2 AND s.object_id=m.object_id
 JOIN ONLY kaname.relation_fact f ON (f.object_type,f.object_id)=(s.object_type,s.object_id)
 WHERE (m.object_type,m.object_id)=($1,$3) AND m.parent_project_id='' AND m.parent_account_id=$4
   AND (s.project_id,s.account_id)=($5,$4) AND (f.relation,f.subject)=('project',$6)
   AND m.source_version=$7 AND f.source_version=$7)`,
			container, containerModel, removed, scene.Account, scene.Project,
			request.GetSubjectId(), request.GetSourceVersion().AsTime()).Scan(&restored))
		require.True(t, restored, "the tuple and chain derive scope without an explicit project claim")
		// Project-scoped reconciliation uses the project advertised by
		// the mirror. Supply that metadata for the standing-claim checks.
		request.ParentProjectId = scene.Project
		request.SourceVersion = timestamppb.New(version.Add(3 * time.Second))
		require.NoError(t, setup.Register(ctx, request))
	}
	require.NoError(t, staleUpsertEngine.ReconcileObject(ctx, container, removed))
	current := claimCount(nested, container, removed)
	require.Positive(t, current)
	require.NoError(t, uc.Unregister(ctx, payload))
	require.NoError(t, secondEngine.ReconcileExternalRemoval(ctx, container, removed))
	require.Equal(t, current, claimCount(nested, container, removed))
	check(nestedSubject, containerModel, removed, true)
}

func observedExternalWithdrawal(t *testing.T, ctx context.Context, r protocolRig, trace *finalDecisionTrace, call func() error) error {
	t.Helper()
	trace.pid.Store(0)
	started := time.Now()
	done := make(chan error, 1)
	go func() { done <- call() }()
	timer := time.NewTimer(2 * time.Second)
	defer timer.Stop()
	var err error
	select {
	case err = <-done:
	case <-timer.C:
		sampleExternalWithdrawalWait(t, ctx, r.admin, r.runtime, trace.pid.Load())
		err = <-done
	}
	var SQLState string
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		SQLState = pgErr.Code
	}
	t.Logf("EXTERNAL_WITHDRAWAL_CALL elapsed=%s reached_runtime=%t call_deadline=%t error_type=%T sqlstate=%s",
		time.Since(started), trace.pid.Load() != 0, errors.Is(ctx.Err(), context.DeadlineExceeded), err, SQLState)
	return err
}

func sampleExternalWithdrawalWait(t *testing.T, base context.Context, owner, runtime *pgxpool.Pool, pid uint32) {
	t.Helper()
	if pid == 0 {
		stats := runtime.Stat()
		t.Logf("EXTERNAL_WITHDRAWAL_WAIT backend_observed=false pool_acquired=%d pool_total=%d", stats.AcquiredConns(), stats.TotalConns())
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(base), 2*time.Second)
	defer cancel()
	var waitType, waitEvent, phase string
	var blockers int
	err := owner.QueryRow(ctx, `SELECT coalesce(wait_event_type,''),coalesce(wait_event,''),
 cardinality(pg_catalog.pg_blocking_pids(pid)),
 CASE
 WHEN position('authority_resource_finalize_v2(' in query)>0 THEN 'clock'
 WHEN position('authority_resource_prewait_v2(' in query)>0 THEN 'prewait'
 WHEN position('authority_resource_enter_v' in query)>0 OR position('authority_resource_source_enter_v' in query)>0 THEN 'entry'
 WHEN position('authority_resource_registration_step_v2(' in query)>0 THEN 'body'
 ELSE 'other'
 END
 FROM pg_catalog.pg_stat_activity WHERE datname=current_database() AND pid=$1`, int32(pid)).Scan(&waitType, &waitEvent, &blockers, &phase)
	if err != nil {
		t.Logf("EXTERNAL_WITHDRAWAL_WAIT backend_observed=true sample_error_type=%T", err)
		return
	}
	t.Logf("EXTERNAL_WITHDRAWAL_WAIT backend_observed=true wait_type=%q wait_event=%q blocker_count=%d phase=%s",
		waitType, waitEvent, blockers, phase)
}
