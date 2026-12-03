// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later
package pg_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	coredb "github.com/PRO-Robotech/corelib/db"
	"github.com/PRO-Robotech/corelib/grpcsrv"
	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/corelib/pgtest"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding/reconcile"
	internaliam "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/internal_iam"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/catalog"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/migrations"
	"github.com/PRO-Robotech/kaname/internal/moduleidentity"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/service"
	"github.com/PRO-Robotech/kaname/internal/testsupport/bindingset"
	"github.com/PRO-Robotech/kaname/internal/testsupport/registrationscene"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/multitracer"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/pressly/goose/v3"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"
)

type resourceParticipantFixture struct {
	r              protocolRig
	p              *kanamepg.ResourceObjectParticipant
	beginner       service.TxBeginner
	engine         *reconcile.Reconciler
	source         catalog.Source
	scene, foreign registrationscene.Scene
	member         string
	binding        domain.AccessBindingID
	gate           *authzguard.RelationWriteGate
	ctx            context.Context
}

func newResourceParticipantFixture(t *testing.T, strict bool) resourceParticipantFixture {
	return newResourceParticipantFixtureWithGrant(t, strict, false)
}

func newResourceParticipantFixtureWithGrant(t *testing.T, strict, grant bool) resourceParticipantFixture {
	t.Helper()
	r := writerProtocolRig(t)
	scene, foreign := registrationscene.Seed(t, r.ctx, r.admin), registrationscene.Seed(t, r.ctx, r.admin)
	member := seedMemberUser(t, r.ctx, r.admin, scene.Account, "resource-object-reader")
	_, err := r.admin.Exec(r.ctx, `UPDATE kaname.users SET email_verified_at=clock_timestamp() WHERE id=$1`, member)
	require.NoError(t, err)
	// Настоящее account-scoped назначение установки и его штатная материализация.
	// Проверяемый модуль не получает ни owner, ни administrator bypass.
	roster, err := moduleidentity.Parse([]string{"modules/kacho-vpc=module-writer"})
	require.NoError(t, err)
	// Миграции оставляют platform module SA за пределами baseline; roster
	// только распознаёт сертификат. Создаём настоящую identity до installer.
	// Её аккаунт отличается от обеих сцен: право появится лишь из assignment.
	moduleWriter, err := lifecycleOwner(r).Writer(r.ctx)
	if moduleWriter != nil {
		t.Cleanup(func() { policyFixtureRollback(moduleWriter) })
	}
	require.NoError(t, err)
	_, err = moduleWriter.ServiceAccountsW().Insert(r.ctx, domain.ServiceAccount{
		ID:          domain.ServiceAccountID(authzguard.ServiceAccountIDForService("vpc")),
		AccountID:   domain.AccountID(r.a),
		Name:        domain.SvcAccountName("kacho-vpc"),
		Description: domain.Description("resource participant module identity"),
	})
	require.NoError(t, err)
	require.NoError(t, moduleWriter.Commit(r.ctx))
	require.NoError(t, seed.ApplyRegistrationAccountWriters(r.ctx, kanamepg.NewRegistrationAccountWriterStore(r.admin), roster, seed.RegistrationWriterPlan{
		Assignments: []domain.RegistrationAccountWriter{{AssignmentID: "resource-participant-vpc", AccountID: scene.Account, Module: "vpc"}},
	}))
	var halves catalog.Halves
	require.NoError(t, json.Unmarshal(r.bundle.CanonicalCatalog(), &halves))
	facts, err := catalog.NewFacts(halves)
	require.NoError(t, err)
	source := catalog.Fixed{F: facts}
	// Роль/holder готовы до activation, самого будущего объекта ещё нет.
	rules := domain.Rules{{Module: "vpc", Resources: []string{"network"}, Verbs: []string{"get"}, MatchLabels: map[string]string{"visible": "yes"}}}
	projection, err := facts.ProjectGrantRules(rules, domain.TenantPolicy())
	require.NoError(t, err)
	owner := lifecycleOwner(r)
	w, err := owner.Writer(r.ctx)
	if w != nil {
		t.Cleanup(func() {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = w.Rollback(ctx)
		})
	}
	require.NoError(t, err)
	role, err := w.RolesW().Insert(r.ctx, domain.Role{ID: domain.RoleID(ids.NewID("rol")), ProjectID: domain.ProjectID(scene.Project), Name: "resource_participant_reader", Rules: rules, Permissions: projection.Permissions})
	require.NoError(t, err)
	require.NoError(t, w.RolesW().ReplaceRuleSelectors(r.ctx, role.ID, projection.Selectors))
	require.NoError(t, w.RolesW().ReplaceRoleVerbs(r.ctx, role.ID, projection.Verbs))
	require.NoError(t, w.RolesW().ReplaceRuleRefs(r.ctx, role.ID, domain.RuleRefsOf(rules)))
	bid := domain.AccessBindingID(ids.NewID("acb"))
	_, err = bindingset.Insert(r.ctx, w.AccessBindingsW(), domain.AccessBinding{ID: bid, RoleID: role.ID, SubjectType: domain.SubjectTypeUser, SubjectID: domain.SubjectID(member), ResourceType: "project", ResourceID: scene.Project, Scope: domain.ScopeProject, Status: domain.AccessBindingStatusActive, Target: domain.AccessTarget{AllInScope: true}})
	require.NoError(t, err)
	if grant {
		// First registration captures the account owner's inherited rights before
		// the final authority check. Both destinations need canonical owner facts.
		seedResourceParticipantStructuralFacts(t, r.ctx, w, foreign)
	}
	require.NoError(t, w.Commit(r.ctx))
	if grant {
		seedResourceParticipantGrant(t, r, scene, source, "vpc", domain.ScopeAccount)
	}
	if strict {
		require.NoError(t, owner.ActivateAuthorityBundle(r.ctx, r.bundle))
	}
	p, err := kanamepg.NewResourceObjectParticipant(r.ctx, r.repo, r.bundle)
	require.NoError(t, err)
	beginner, err := p.RegistrationTxBeginner(r.runtime)
	require.NoError(t, err)
	engine, err := p.NewObjectReconciler(nil)
	require.NoError(t, err)
	checker := delegationNativeDoor{r}
	gate := authzguard.NewRelationWriteGate(checker).WithModuleRoster(roster)
	ctx := grpcsrv.WithCertIdentityIn(r.ctx, grpcsrv.NewTrustDomain("kacho.cloud"), "spiffe://kacho.cloud/ns/modules/sa/kacho-vpc", true)
	require.NoError(t, gate.AuthorizeAccount(ctx, scene.Account), "positive из настоящего источника account writer")
	require.Equal(t, codes.PermissionDenied, status.Code(gate.AuthorizeAccount(ctx, foreign.Account)))
	if grant {
		allowed, err := checker.Check(ctx, "service_account:"+authzguard.ServiceAccountIDForService("vpc"), "admin", "account:"+foreign.Account)
		require.NoError(t, err)
		require.False(t, allowed, "the module Grant is confined to the destination account")
	}
	return resourceParticipantFixture{r, p, beginner, engine, source, scene, foreign, member, bid, gate, ctx}
}

func seedResourceParticipantStructuralFacts(t *testing.T, ctx context.Context, w kaname.Writer, scene registrationscene.Scene) {
	t.Helper()
	account, err := w.Accounts().Get(ctx, domain.AccountID(scene.Account))
	require.NoError(t, err)
	project := domain.Project{ID: domain.ProjectID(scene.Project), AccountID: account.ID}
	for _, fact := range append(project.StructuralFacts(), account.StructuralFacts()...) {
		require.NoError(t, w.EmitFGARelationWrite(ctx, []service.RelationTuple{{User: fact.User, Relation: fact.Relation, Object: fact.Object}}))
	}
}

// A new project pointer also extends the account owner's inherited rights.
// Give the verified module a permanent Grant on the destination account for
// that permanent effect. Project scope is useful as the negative control.
func seedResourceParticipantGrant(t *testing.T, r protocolRig, scene registrationscene.Scene, source catalog.Source, module string, scope domain.Scope) {
	t.Helper()
	ctx := r.ctx
	role := domain.Role{ID: domain.RoleID(ids.NewID(domain.PrefixRole)), Name: "resource_participant_grant"}
	var scopeType domain.ResourceType
	var scopeID string
	switch scope {
	case domain.ScopeAccount:
		scopeType, scopeID = "account", scene.Account
		role.AccountID = domain.AccountID(scopeID)
	case domain.ScopeProject:
		scopeType, scopeID = "project", scene.Project
		role.ProjectID = domain.ProjectID(scopeID)
	default:
		t.Fatalf("unsupported registration Grant scope %v", scope)
	}
	role.Rules = domain.Rules{{Module: "iam", Resources: []string{string(scopeType)}, Verbs: []string{"*"}}}
	projection, err := source.Facts().ProjectGrantRules(role.Rules, domain.TenantPolicy())
	require.NoError(t, err)
	role.Permissions = projection.Permissions

	w, err := lifecycleOwner(r).Writer(ctx)
	require.NoError(t, err)
	defer policyFixtureRollback(w)
	_, err = w.RolesW().Insert(ctx, role)
	require.NoError(t, err)
	require.NoError(t, w.RolesW().ReplaceRuleSelectors(ctx, role.ID, projection.Selectors))
	require.NoError(t, w.RolesW().ReplaceRoleVerbs(ctx, role.ID, projection.Verbs))
	require.NoError(t, w.RolesW().ReplaceRuleRefs(ctx, role.ID, domain.RuleRefsOf(role.Rules)))
	seedResourceParticipantStructuralFacts(t, ctx, w, scene)
	actor := domain.Subject{Type: domain.SubjectTypeServiceAccount, ID: domain.SubjectID(authzguard.ServiceAccountIDForService(module))}
	binding, err := bindingset.Insert(ctx, w.AccessBindingsW(), domain.AccessBinding{
		ID: domain.AccessBindingID(ids.NewID(domain.PrefixAccessBinding)), RoleID: role.ID,
		SubjectType: actor.Type, SubjectID: actor.ID, Subjects: []domain.Subject{actor},
		ResourceType: scopeType, ResourceID: scopeID, Scope: scope,
		Status: domain.AccessBindingStatusActive, Target: domain.AccessTarget{AllInScope: true},
	})
	require.NoError(t, err)
	require.NoError(t, w.Commit(ctx))
	reconciler := reconcile.New(kanamepg.NewReconcileAdapter(r.admin, source), nil, source)
	require.NoError(t, reconciler.ReconcileBinding(ctx, binding.ID))
	canGrant, err := (delegationNativeDoor{r}).Check(ctx, "service_account:"+string(actor.ID), "admin", string(scopeType)+":"+scopeID)
	require.NoError(t, err)
	require.True(t, canGrant)
}

func (f *resourceParticipantFixture) signedUC(t *testing.T, tracer pgx.QueryTracer) (*internaliam.RegisterResourceUseCase, *pgxpool.Pool) {
	t.Helper()
	executor, _, _ := roleActorFiniteLogin(t, f.r)
	if tracer != nil {
		cfg := executor.Config()
		cfg.ConnConfig.Tracer = multitracer.New(cfg.ConnConfig.Tracer, tracer)
		var err error
		executor, err = pgxpool.NewWithConfig(f.r.ctx, cfg)
		require.NoError(t, err)
		t.Cleanup(executor.Close)
	}
	runner, err := kanamepg.NewResourceDecisionRunner(f.r.ctx, f.r.repo, f.r.bundle, f.gate)
	require.NoError(t, err)
	runner, err = runner.WithGen1PublicationExecutor(f.r.ctx, kanamepg.New(executor, nil))
	require.NoError(t, err)
	f.engine, err = runner.NewObjectReconciler(nil)
	require.NoError(t, err)
	uc := newRegisterUCWired(f.r.runtime).WithRegistrationAuthority(f.gate).WithObjectReconciler(f.engine, nil).RequireSignedResourceDecisions()
	require.NoError(t, uc.WithResourceDecisionRunner(runner))
	return uc, executor
}
func (f resourceParticipantFixture) request(id string, version time.Time, visible bool) *iamv1.RegisterResourceRequest {
	labels := map[string]string{}
	if visible {
		labels["visible"] = "yes"
	}
	return &iamv1.RegisterResourceRequest{SubjectId: "project:" + f.scene.Project, Relation: "project", Object: "vpc_network:" + id, ParentProjectId: f.scene.Project, ParentAccountId: f.scene.Account, ParentChain: f.scene.ProjectChain(), Labels: labels, SourceVersion: timestamppb.New(version)}
}
func (f resourceParticipantFixture) native(t *testing.T, id string, want bool) {
	t.Helper()
	allow, err := (delegationNativeDoor{f.r}).Check(f.ctx, "user:"+f.member, "v_get", "vpc_network:"+id)
	require.NoError(t, err)
	require.Equal(t, want, allow)
}
func TestResourceParticipantActualRegisterUpdateUnregister(t *testing.T) {
	for _, strict := range []bool{false, true} {
		t.Run(fmt.Sprintf("strict=%t", strict), func(t *testing.T) {
			f := newResourceParticipantFixtureWithGrant(t, strict, true)
			uc, executor := f.signedUC(t, nil)
			const id = "participant-future-network"
			version := time.Now().UTC()
			f.native(t, id, false)
			// Будущий объект регистрируется после activation и подготовленной выдачи.
			require.NoError(t, uc.Register(f.ctx, f.request(id, version, true)))
			f.native(t, id, true)
			f.assertRegistrationProjection(t, id, version)
			var members, ledger int
			require.NoError(t, f.r.admin.QueryRow(f.ctx, `SELECT (SELECT count(*) FROM kaname.access_binding_target_members WHERE binding_id=$1 AND object_id=$2),(SELECT count(*) FROM kaname.access_binding_emitted_tuples WHERE binding_id=$1 AND member_object_id=$2)`, f.binding, id).Scan(&members, &ledger))
			require.Positive(t, members)
			require.Positive(t, ledger)
			// Повторная доставка и все три реальные single-object двери.
			require.NoError(t, uc.Register(f.ctx, f.request(id, version, true)))
			require.NoError(t, f.engine.ReconcileObjectForwardNoStale(f.ctx, "vpc.network", id))
			require.NoError(t, f.engine.ReconcileObject(f.ctx, "vpc.network", id))
			f.native(t, id, true)
			require.NoError(t, uc.Register(f.ctx, f.request(id, version.Add(time.Second), false)))
			f.native(t, id, false)
			require.NoError(t, uc.Register(f.ctx, f.request(id, version.Add(2*time.Second), true)))
			f.native(t, id, true)
			require.NoError(t, uc.Unregister(f.ctx, &iamv1.UnregisterResourceRequest{SubjectId: "project:" + f.scene.Project, Relation: "project", Object: "vpc_network:" + id, SourceVersion: timestamppb.New(version.Add(3 * time.Second))}))
			f.native(t, id, false)
			var mirrors int
			require.NoError(t, f.r.admin.QueryRow(f.ctx, `SELECT count(*) FROM kaname.resource_mirror WHERE object_type='vpc.network' AND object_id=$1`, id).Scan(&mirrors))
			require.Zero(t, mirrors)
			denied := f.request("participant-denied", version, true)
			denied.SubjectId = "project:" + f.foreign.Project
			denied.ParentProjectId = f.foreign.Project
			denied.ParentAccountId = f.foreign.Account
			denied.ParentChain = f.foreign.ProjectChain()
			before := resourceOutcomeCounts(t, f)
			require.Equal(t, codes.PermissionDenied, status.Code(uc.Register(f.ctx, denied)))
			require.Equal(t, before, resourceOutcomeCounts(t, f), "foreign registration left resource outcomes unchanged")
			require.Equal(t, codes.PermissionDenied, status.Code(uc.Register(f.r.ctx, f.request("participant-unverified", version, true))))
			require.Equal(t, before, resourceOutcomeCounts(t, f), "unverified registration left resource outcomes unchanged")
			authorityWaitReleased(t, f.r.runtime)
			authorityWaitReleased(t, executor)
		})
	}
}

// Read committed state through the independent admin pool. The test fixture
// must supply the mirror row and parent edges through the signed command.
func (f resourceParticipantFixture) assertRegistrationProjection(t *testing.T, id string, version time.Time) {
	t.Helper()
	var mirror bool
	var chain []string
	require.NoError(t, f.r.admin.QueryRow(f.ctx, `SELECT
	    EXISTS (SELECT FROM kaname.resource_mirror WHERE object_type='vpc.network' AND object_id=$1
	        AND source_version=$2 AND parent_project_id=$3 AND parent_account_id=$4 AND labels->>'visible'='yes'),
	    ARRAY(SELECT parent_type || ':' || parent_id FROM kaname.resource_parent_edge
	        WHERE object_type='vpc_network' AND object_id=$1 AND source_version=$2 ORDER BY depth)`,
		id, version, f.scene.Project, f.scene.Account).Scan(&mirror, &chain))
	require.True(t, mirror)
	require.Equal(t, f.scene.ProjectChain(), chain)
}

func TestResourceParticipantRejectsProjectOnlyGrant(t *testing.T) {
	f := newResourceParticipantFixture(t, false)
	seedResourceParticipantGrant(t, f.r, f.scene, f.source, "vpc", domain.ScopeProject)
	require.NoError(t, lifecycleOwner(f.r).ActivateAuthorityBundle(f.r.ctx, f.r.bundle))
	actor := "service_account:" + authzguard.ServiceAccountIDForService("vpc")
	allowed, err := (delegationNativeDoor{f.r}).Check(f.ctx, actor, "admin", "account:"+f.scene.Account)
	require.NoError(t, err)
	require.False(t, allowed)

	uc, executor := f.signedUC(t, nil)
	const id = "participant-future-network"
	f.native(t, id, false)
	before := resourceOutcomeCounts(t, f)
	err = uc.Register(f.ctx, f.request(id, time.Now().UTC(), true))
	require.ErrorIs(t, err, iamerr.ErrPermissionDenied)
	require.Contains(t, resourcePublicErrorDetails(err), "Grant authority denied")
	require.Equal(t, before, resourceOutcomeCounts(t, f))
	f.native(t, id, false)
	authorityWaitReleased(t, f.r.runtime)
	authorityWaitReleased(t, executor)
}

type resourceApplyQuery struct{}

type resourceApplyCancellation struct {
	cancel  context.CancelFunc
	reached bool
}

func (tr *resourceApplyCancellation) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	if strings.Contains(data.SQL, "authority_resource_ordinary_registration_apply_v1(") {
		return context.WithValue(ctx, resourceApplyQuery{}, true)
	}
	return ctx
}

func (tr *resourceApplyCancellation) TraceQueryEnd(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryEndData) {
	if ctx.Value(resourceApplyQuery{}) != true || data.Err != nil || tr.cancel == nil {
		return
	}
	tr.reached = true
	tr.cancel()
	tr.cancel = nil
}

func TestResourceParticipantActualMutationRollbackAndCancellation(t *testing.T) {
	for _, cancelled := range []bool{false, true} {
		t.Run(fmt.Sprintf("cancel=%t", cancelled), func(t *testing.T) {
			f := newResourceParticipantFixtureWithGrant(t, true, true)
			ctx, cancel := context.WithCancel(f.ctx)
			defer cancel()
			trace := &resourceApplyCancellation{}
			uc, executor := f.signedUC(t, trace)
			const id = "participant-rollback"
			const reject = "test_participant_role_audit_failure"
			if cancelled {
				trace.cancel = cancel
			} else {
				// Reject the actual audit row after the signed body has applied
				// the mirror, scope and journal steps in the same transaction.
				_, err := f.r.admin.Exec(f.ctx, `ALTER TABLE kaname.audit_outbox ADD CONSTRAINT `+reject+`
 CHECK (event_payload#>>'{object,id}' IS DISTINCT FROM 'participant-rollback')`)
				require.NoError(t, err)
			}
			before := resourceOutcomeCounts(t, f)
			err := uc.Register(ctx, f.request(id, time.Now(), true))
			require.Error(t, err)
			if cancelled {
				require.True(t, trace.reached, "cancel after signed SQL apply and before COMMIT")
			} else {
				require.Contains(t, resourcePublicErrorDetails(err), reject)
				_, err = f.r.admin.Exec(f.ctx, `ALTER TABLE kaname.audit_outbox DROP CONSTRAINT `+reject)
				require.NoError(t, err)
			}
			require.Equal(t, before, resourceOutcomeCounts(t, f), "mirror, pointers, fact, outbox and audit")
			f.native(t, id, false)
			authorityWaitReleased(t, f.r.runtime)
			authorityWaitReleased(t, executor)
			resourcePublicRequireNoError(t, uc.Register(f.ctx, f.request(id, time.Now().Add(time.Second), true)))
			f.native(t, id, true)
		})
	}
}
func resourceOutcomeCounts(t *testing.T, f resourceParticipantFixture) []int64 {
	t.Helper()
	out := []int64{}
	for _, table := range []string{"resource_mirror", "resource_parent_edge", "resource_registration_scope", "resource_registration_pointer", "producer_source_receipt", "relation_fact", "fga_outbox", "audit_outbox", "resource_reconcile_outbox"} {
		var n int64
		require.NoError(t, f.r.admin.QueryRow(f.r.ctx, "SELECT count(*) FROM kaname."+table).Scan(&n))
		out = append(out, n)
	}
	return out
}

func TestResourceParticipantGlobalWaitOneConnectionAndClosedIdentity(t *testing.T) {
	r := writerProtocolRig(t)
	require.NoError(t, lifecycleOwner(r).ActivateAuthorityBundle(r.ctx, r.bundle))
	cfg := r.runtime.Config()
	cfg.MaxConns = 1
	pool, err := pgxpool.NewWithConfig(r.ctx, cfg)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	repo := kanamepg.New(pool, nil)
	p, err := kanamepg.NewResourceObjectParticipant(r.ctx, repo, r.bundle)
	require.NoError(t, err)
	beginner, err := p.RegistrationTxBeginner(pool)
	require.NoError(t, err)
	_, err = p.RegistrationTxBeginner(r.runtime)
	require.Error(t, err, "foreign pool не заменяет intended pool")
	held, err := r.repo.ParticipantAuthorityWriter(r.ctx, r.intent(r.a))
	if held != nil {
		t.Cleanup(func() {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = held.Rollback(ctx)
		})
	}
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(r.ctx)
	defer cancel()
	result := make(chan error, 1)
	go func() {
		tx, e := beginner.Begin(ctx)
		if tx != nil {
			policyFixtureRollback(tx)
		}
		result <- e
	}()
	// Проверяется настоящее ожидание GLOBAL advisory lock, не ошибка entry.
	require.Eventually(t, func() bool {
		var n int
		err := r.admin.QueryRow(r.ctx, `SELECT count(*) FROM pg_locks l JOIN pg_stat_activity a ON a.pid=l.pid WHERE a.usename=$1 AND l.locktype='advisory' AND l.classid=1262569283::oid AND l.objid=0::oid AND NOT l.granted`, r.role).Scan(&n)
		return err == nil && n > 0
	}, 2*time.Second, 10*time.Millisecond)
	cancel()
	select {
	case err = <-result:
		require.ErrorIs(t, err, context.Canceled)
	case <-time.After(5 * time.Second):
		t.Fatal("GLOBAL entry не завершился после отмены")
	}
	authorityWaitReleased(t, pool)
	require.NoError(t, held.Rollback(r.ctx))
	tx, err := beginner.Begin(r.ctx)
	if tx != nil {
		opened := tx
		t.Cleanup(func() { policyFixtureRollback(opened) })
	}
	require.NoError(t, err)
	native, ok := tx.(pgx.Tx)
	require.True(t, ok)
	var isolation string
	require.NoError(t, native.QueryRow(r.ctx, `SHOW transaction_isolation`).Scan(&isolation))
	require.Equal(t, "read committed", isolation)
	_, err = native.Exec(r.ctx, `UPDATE kaname.accounts SET description='participant same tx' WHERE id=$1`, r.a)
	require.NoError(t, err)
	require.NoError(t, tx.Rollback(r.ctx))
	authorityWaitReleased(t, pool)
	engine, err := p.NewObjectReconciler(nil)
	require.NoError(t, err)
	require.NoError(t, engine.ReconcileObject(r.ctx, "vpc.network", "absent-object"))
	require.ErrorContains(t, engine.ReconcileBinding(r.ctx, domain.AccessBindingID("acb-not-a-sweep-----")), "single object intent")
	authorityWaitReleased(t, pool)
	_, err = pool.Exec(r.ctx, `UPDATE kaname.accounts SET description='raw forbidden' WHERE id=$1`, r.a)
	var pe *pgconn.PgError
	require.ErrorAs(t, err, &pe)
	require.Equal(t, "42501", pe.Code)
	require.Error(t, repo.ActivateAuthorityBundle(r.ctx, r.bundle), "runtime не активирует identity")
	// Только owner fault injection: готовый participant обязан повторно сверить
	// identity на каждом входе; восстановленный positive остаётся настоящим.
	_, err = r.admin.Exec(r.ctx, `UPDATE kaname.authority_semantic_identity SET model_id=repeat('f',64)`)
	require.NoError(t, err)
	resourceRequireRejectedBegin(t, r.ctx, beginner)
	require.Error(t, engine.ReconcileObject(r.ctx, "vpc.network", "absent-object"))
	_, err = r.admin.Exec(r.ctx, `UPDATE kaname.authority_semantic_identity SET model_id=$1`, r.bundle.Identity().ModelID)
	require.NoError(t, err)
	require.NoError(t, engine.ReconcileObject(r.ctx, "vpc.network", "absent-object"))
	require.NoError(t, lifecycleOwner(r).CloseAuthorityBundle(r.ctx))
	resourceRequireRejectedBegin(t, r.ctx, beginner)
	require.Error(t, engine.ReconcileObjectForward(r.ctx, "vpc.network", "absent-object"))
	authorityWaitReleased(t, pool)
}

func resourceRequireRejectedBegin(t *testing.T, ctx context.Context, b service.TxBeginner) {
	t.Helper()
	tx, err := b.Begin(ctx)
	if tx != nil {
		policyFixtureRollback(tx)
	}
	require.Error(t, err)
	require.Nil(t, tx)
}

// INSERT на command VIEW разрешает только вызов штатной команды. Без entry
// её SECURITY INVOKER trigger доходит до настоящего strict guard и получает отказ.
func TestResourceParticipantCommandViewRequiresEntry(t *testing.T) {
	f := newResourceParticipantFixtureWithGrant(t, true, true)
	var insert, privateWrite, definer bool
	require.NoError(t, f.r.runtime.QueryRow(f.ctx, `SELECT has_table_privilege(current_user,'kaname.resource_registration_command','INSERT'),has_table_privilege(current_user,'kaname.authority_writer_protocol','INSERT'),(SELECT prosecdef FROM pg_catalog.pg_proc WHERE oid='kaname.resource_registration_command_apply()'::regprocedure)`).Scan(&insert, &privateWrite, &definer))
	require.True(t, insert)
	require.False(t, privateWrite)
	require.False(t, definer)
	tx, err := f.r.runtime.Begin(f.ctx)
	if tx != nil {
		defer policyFixtureRollback(tx)
	}
	require.NoError(t, err)
	_, _, err = kanamepg.NewResourceMirrorEmitter().UpsertTx(f.ctx, tx, service.ResourceMirrorRow{
		ObjectType: "vpc.network", ObjectID: "command-entry-required", ParentProjectID: f.scene.Project,
		ParentAccountID: f.scene.Account, ParentChain: []string{"project:" + f.scene.Project, "account:" + f.scene.Account},
		Labels: map[string]string{"visible": "yes"}, SourceVersion: time.Now().UTC(),
	})
	var pe *pgconn.PgError
	require.ErrorAs(t, err, &pe)
	require.Equal(t, "42501", pe.Code)
	require.Equal(t, "authority transaction attestation required", pe.Message, "отказ guard, а не отсутствие INSERT на VIEW")
	policyFixtureRollback(tx)
	var n int
	require.NoError(t, f.r.admin.QueryRow(f.ctx, `SELECT count(*) FROM kaname.resource_mirror WHERE object_id='command-entry-required'`).Scan(&n))
	require.Zero(t, n)
	f.native(t, "command-entry-required", false)
	uc, executor := f.signedUC(t, nil)
	resourcePublicRequireNoError(t, uc.Register(f.ctx, f.request("command-entry-required", time.Now().UTC(), true)))
	authorityWaitReleased(t, executor)
	f.native(t, "command-entry-required", true)
	authorityWaitReleased(t, f.r.runtime)
}

// Реальные SQL sections проверяют существующий runtime, будущий вызов installer,
// посторонний custom ACL и точное сохранение OID/owner/ACL функции. Goose journal не меняется.
func TestResourceParticipantCommandViewMigrationACL(t *testing.T) {
	// Проверяется исторический шаг 1000 на его собственной схеме. Latest rig
	// уже содержит замену installer в 1300: старый Up не обязан её воспроизводить.
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	dsn := pgtest.NewEmptyDB(t)
	db, err := sql.Open("pgx", dsn)
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	provider, err := goose.NewProvider(goose.DialectPostgres, db, migrations.FS,
		goose.WithTableName("public.goose_db_version"))
	require.NoError(t, err)
	const baseline int64 = 20261114100000
	_, err = provider.UpTo(ctx, baseline)
	require.NoError(t, err)
	version, err := provider.GetDBVersion(ctx)
	require.NoError(t, err)
	require.Equal(t, baseline, version)
	admin, err := coredb.NewPool(ctx, pgtest.WithSearchPath(dsn, "kaname,public"))
	require.NoError(t, err)
	pgtest.ClosePoolAtEnd(t, admin)
	var laterAbsent bool
	require.NoError(t, admin.QueryRow(ctx, `SELECT
	 NOT EXISTS(SELECT 1 FROM public.goose_db_version WHERE version_id > 20261114100000 AND is_applied)
	 AND to_regprocedure('kaname.authority_resource_prewait_v2(jsonb,integer,integer)') IS NULL`).Scan(&laterAbsent))
	require.True(t, laterAbsent, "поздний Resource cutover не входит в исторический baseline")
	r := protocolRig{ctx: ctx, admin: admin, role: "registration_runtime_" + strings.ReplaceAll(ids.NewID("rol"), "-", "_")}
	runtimeQuoted := pgx.Identifier{r.role}.Sanitize()
	password := ids.NewID("pwd")
	_, err = admin.Exec(ctx, "CREATE ROLE "+runtimeQuoted+" LOGIN PASSWORD '"+strings.ReplaceAll(password, "'", "''")+"' NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT")
	require.NoError(t, err)
	t.Cleanup(func() {
		cleanup, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		_, cleanupErr := admin.Exec(cleanup, "DROP OWNED BY "+runtimeQuoted)
		require.NoError(t, cleanupErr)
		_, cleanupErr = admin.Exec(cleanup, "DROP ROLE "+runtimeQuoted)
		require.NoError(t, cleanupErr)
	})
	// Runtime получает только профиль исторического production installer.
	_, err = admin.Exec(ctx, `SELECT kaname.authority_protocol_grant_runtime($1::regrole)`, r.role)
	require.NoError(t, err)
	config := admin.Config()
	config.ConnConfig.User, config.ConnConfig.Password = r.role, password
	config.AfterConnect = nil
	r.runtime, err = pgxpool.NewWithConfig(ctx, config)
	require.NoError(t, err)
	t.Cleanup(r.runtime.Close)
	var effective, session string
	require.NoError(t, r.runtime.QueryRow(ctx, `SELECT current_user,session_user`).Scan(&effective, &session))
	require.Equal(t, r.role, effective)
	require.Equal(t, r.role, session, "настоящий LOGIN, не SET ROLE поверх owner")
	var elevated bool
	require.NoError(t, r.runtime.QueryRow(ctx, `SELECT rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls OR rolinherit OR has_schema_privilege(current_user,'kaname','CREATE') OR has_table_privilege(current_user,'kaname.groups','TRIGGER') FROM pg_catalog.pg_roles WHERE rolname=current_user`).Scan(&elevated))
	require.False(t, elevated)
	raw, err := migrations.FS.ReadFile("20261114100000_authority_runtime_can_submit_registration_commands.sql")
	require.NoError(t, err)
	parts := strings.Split(string(raw), "-- +goose Down")
	require.Len(t, parts, 2)
	custom := "registration_custom_" + strings.ReplaceAll(ids.NewID("rol"), "-", "_")
	quoted := pgx.Identifier{custom}.Sanitize()
	_, err = r.admin.Exec(r.ctx, "CREATE ROLE "+quoted+" LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT")
	require.NoError(t, err)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, _ = r.admin.Exec(ctx, "DROP OWNED BY "+quoted)
		_, _ = r.admin.Exec(ctx, "DROP ROLE "+quoted)
	})
	_, err = r.admin.Exec(r.ctx, "GRANT USAGE ON SCHEMA kaname TO "+quoted+"; GRANT SELECT,INSERT ON kaname.resource_registration_command TO "+quoted)
	require.NoError(t, err)
	var original, identity string
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT prosrc,concat(oid,':',proowner,':',prosecdef,':',coalesce(proacl::text,''),':',proconfig::text) FROM pg_catalog.pg_proc WHERE oid='kaname.authority_protocol_grant_runtime(regrole)'::regprocedure`).Scan(&original, &identity))
	for _, up := range []bool{false, true} {
		section := parts[1]
		if up {
			section = parts[0]
		}
		tx, e := r.admin.Begin(r.ctx)
		if tx != nil {
			defer policyFixtureRollback(tx)
		}
		require.NoError(t, e)
		_, e = tx.Exec(r.ctx, section)
		require.NoError(t, e)
		require.NoError(t, tx.Commit(r.ctx))
		var body, actualIdentity string
		require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT prosrc,concat(oid,':',proowner,':',prosecdef,':',coalesce(proacl::text,''),':',proconfig::text) FROM pg_catalog.pg_proc WHERE oid='kaname.authority_protocol_grant_runtime(regrole)'::regprocedure`).Scan(&body, &actualIdentity))
		require.Equal(t, identity, actualIdentity)
		if up {
			require.Equal(t, original, body)
		} else {
			require.NotContains(t, body, "resource_registration_command")
		}
		var runtimeInsert, runtimeSelect, customInsert, customSelect, privateWrite bool
		require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT has_table_privilege($1,'kaname.resource_registration_command','INSERT'),has_table_privilege($1,'kaname.resource_registration_command','SELECT'),has_table_privilege($2,'kaname.resource_registration_command','INSERT'),has_table_privilege($2,'kaname.resource_registration_command','SELECT'),has_table_privilege($1,'kaname.authority_writer_protocol','INSERT')`, r.role, custom).Scan(&runtimeInsert, &runtimeSelect, &customInsert, &customSelect, &privateWrite))
		require.Equal(t, up, runtimeInsert)
		require.True(t, runtimeSelect)
		require.True(t, customInsert)
		require.True(t, customSelect)
		require.False(t, privateWrite)
	}
	// Проверяем и installer для нового вызова, независимо от backfill существующего ACL.
	_, err = r.admin.Exec(r.ctx, "REVOKE INSERT ON kaname.resource_registration_command FROM "+pgx.Identifier{r.role}.Sanitize())
	require.NoError(t, err)
	_, err = r.admin.Exec(r.ctx, `SELECT kaname.authority_protocol_grant_runtime($1::regrole)`, r.role)
	require.NoError(t, err)
	var granted bool
	require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT has_table_privilege(current_user,'kaname.resource_registration_command','INSERT')`).Scan(&granted))
	require.True(t, granted)
	// Публичная видимость функции не даёт runtime право вызвать owner-only installer.
	_, err = r.runtime.Exec(r.ctx, `SELECT kaname.authority_protocol_grant_runtime($1::regrole)`, r.role)
	var pe *pgconn.PgError
	require.ErrorAs(t, err, &pe)
	require.Equal(t, "42501", pe.Code)
	authorityWaitReleased(t, r.runtime)
}
