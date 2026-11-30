// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/grpcsrv"
	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding/reconcile"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/clients"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/moduleidentity"
	"github.com/PRO-Robotech/kaname/internal/outboxtypes"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/fga_outbox"
	"github.com/PRO-Robotech/kaname/internal/testsupport/bindingset"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/multitracer"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func TestReconcileRegistryRemovalGen1UsesExactActiveClaims(t *testing.T) {
	f := newResourceParticipantFixture(t, false)
	ctx, pool := f.ctx, f.r.admin
	const typ = "registry.repositories"
	const model = "registry_repository"
	const registryID = "reg53eeeg3578y4ah0q9"
	const id = registryID + "/team/app"
	const ledgerOnlyID = registryID + "/team/ledger-only"
	const raceID = registryID + "/team/re-registration"
	const parent = "registry_registry:" + registryID
	const object, ledgerOnlyObject, raceObject = model + ":" + id, model + ":" + ledgerOnlyID, model + ":" + raceID
	subject := "user:" + f.member
	revoked := domain.AccessBindingID(ids.NewID("acb"))
	version := time.Now().UTC().Truncate(time.Microsecond)

	setup := publicReadFixtureOver(pool)
	require.NoError(t, setup.Register(ctx, &iamv1.RegisterResourceRequest{
		SubjectId: "project:" + f.scene.Project, Relation: "project", Object: parent,
		ParentProjectId: f.scene.Project, ParentAccountId: f.scene.Account,
		ParentChain: f.scene.ProjectChain(), SourceVersion: timestamppb.New(version),
	}))
	repositoryChain := append([]string{parent}, f.scene.ProjectChain()...)
	require.NoError(t, setup.Register(ctx, &iamv1.RegisterResourceRequest{
		SubjectId: parent, Relation: "parent", Object: object,
		ParentProjectId: f.scene.Project, ParentAccountId: f.scene.Account,
		ParentChain: repositoryChain, SourceVersion: timestamppb.New(version),
	}))
	owner := lifecycleOwner(f.r)
	roster, err := moduleidentity.Parse([]string{"modules/kacho-registry=module-writer"})
	require.NoError(t, err)
	moduleWriter, err := owner.Writer(ctx)
	require.NoError(t, err)
	defer policyFixtureRollback(moduleWriter)
	_, err = moduleWriter.ServiceAccountsW().Insert(ctx, domain.ServiceAccount{
		ID: domain.ServiceAccountID(authzguard.ServiceAccountIDForService("registry")), AccountID: domain.AccountID(f.r.a),
		Name: "kacho-registry", Description: "Registry removal module identity",
	})
	require.NoError(t, err)
	require.NoError(t, moduleWriter.Commit(ctx))
	require.NoError(t, seed.ApplyRegistrationAccountWriters(ctx, kanamepg.NewRegistrationAccountWriterStore(pool), roster,
		seed.RegistrationWriterPlan{Assignments: []domain.RegistrationAccountWriter{
			{AssignmentID: "registry-removal", AccountID: f.scene.Account, Module: "registry"},
		}}))
	seedResourceParticipantGrant(t, f.r, f.scene, f.source, "registry", domain.ScopeAccount)

	tx, err := pool.Begin(ctx)
	require.NoError(t, err)
	t.Cleanup(func() { policyFixtureRollback(tx) })
	_, err = tx.Exec(ctx, bindingset.With(`
		INSERT INTO kaname.access_bindings
			(id, subject_type, subject_id, role_id, resource_type, resource_id, scope, status, revoked_at, revocation_reason)
		SELECT $2, subject_type, subject_id, role_id, resource_type, resource_id, scope, 'REVOKED', now(), 'REVOKE'
		FROM kaname.access_bindings WHERE id=$1`), f.binding, revoked)
	require.NoError(t, err)
	_, err = tx.Exec(ctx, `
		INSERT INTO kaname.access_binding_target_members (binding_id, role_id, rule_fp, object_type, object_id, verification_status)
		SELECT b.id, b.role_id, x.rule_fp, x.typ, $4, x.status
		FROM (VALUES ($1::text,'first',$3::text,'ACTIVE'), ($1,'second',$3,'ACTIVE'),
			($1,'pending',$3,'PENDING_VERIFICATION'), ($1,'other-type','registry.registries','ACTIVE'),
			($2::text,'history',$3,'ACTIVE')) AS x(binding_id, rule_fp, typ, status)
		JOIN kaname.access_bindings b ON b.id=x.binding_id`, f.binding, revoked, typ, id)
	require.NoError(t, err)
	_, err = tx.Exec(ctx, `
		INSERT INTO kaname.access_binding_emitted_tuples
			(binding_id, source, member_object_type, member_object_id, fga_user, relation, object)
		VALUES ($1,'member',$3,$4,$5,'viewer',$6), ($1,'member',$3,$4,$5,'editor',$6),
			($1,'member',$3,$4,$5,'admin',$6), ($1,'member','registry.registries',$4,$5,'viewer',$6),
			($1,'binding','','',$5,'editor',$6), ($2,'member',$3,$4,$5,'admin',$6),
			($1,'member',$3,$7,$5,'viewer',$8)`, f.binding, revoked, typ, id, subject, object, ledgerOnlyID, ledgerOnlyObject)
	require.NoError(t, err)
	require.NoError(t, fga_outbox.EmitWriteTx(ctx, tx, []clients.RelationTuple{
		{User: subject, Relation: "viewer", Object: object},
		{User: subject, Relation: "editor", Object: object},
		{User: subject, Relation: "admin", Object: object},
		{User: subject, Relation: "viewer", Object: ledgerOnlyObject},
	}))
	require.NoError(t, tx.Commit(ctx))
	seedMirrorRow(t, ctx, pool, "registry.registries", id, f.scene.Project, f.scene.Account, nil, time.Now())
	require.NoError(t, owner.ActivateAuthorityBundle(ctx, f.r.bundle))

	engine := reconcile.New(kanamepg.NewReconcileAdapter(f.r.runtime, f.source), nil, f.source)
	require.NoError(t, engine.WithObjectReconciler(f.engine))

	commitHold := &registryRemovalRegistrationCommitHold{
		reached: make(chan uint32, 1), release: make(chan struct{}), committed: make(chan error, 1),
	}
	executor, _, _ := roleActorFiniteLogin(t, f.r)
	cfg := executor.Config()
	cfg.ConnConfig.Tracer = multitracer.New(cfg.ConnConfig.Tracer, commitHold)
	writerPool, err := pgxpool.NewWithConfig(ctx, cfg)
	require.NoError(t, err)
	t.Cleanup(writerPool.Close)
	registryCtx := grpcsrv.WithCertIdentityIn(ctx, grpcsrv.NewTrustDomain("kacho.cloud"), "spiffe://kacho.cloud/ns/modules/sa/kacho-registry", true)
	gate := authzguard.NewRelationWriteGate(delegationNativeDoor{f.r}).WithModuleRoster(roster)
	require.NoError(t, gate.AuthorizeAccount(registryCtx, f.scene.Account))
	runner, err := kanamepg.NewResourceDecisionRunner(registryCtx, f.r.repo, f.r.bundle, gate)
	require.NoError(t, err)
	runner, err = runner.WithGen1PublicationExecutor(registryCtx, kanamepg.New(writerPool, nil))
	require.NoError(t, err)

	count := func(query string, args ...any) int {
		t.Helper()
		var n int
		require.NoError(t, pool.QueryRow(ctx, query, args...).Scan(&n))
		return n
	}
	removedMemberCount := func() int {
		return count(`SELECT count(*) FROM kaname.access_binding_target_members
			WHERE binding_id=$1 AND object_type=$2 AND object_id=$3 AND verification_status='ACTIVE'`, f.binding, typ, id)
	}
	removedClaimCount := func() int {
		return count(`SELECT count(*) FROM kaname.access_binding_emitted_tuples
			WHERE binding_id=$1 AND member_object_type=$2 AND member_object_id=$3`, f.binding, typ, id)
	}
	journalCount := func(eventType string) int {
		return count(`SELECT count(*) FROM kaname.fga_outbox
			WHERE event_type=$1 AND payload->>'object'=ANY($2)`, eventType, []string{object, ledgerOnlyObject})
	}
	parentJournalCount := func(eventType, object string) int {
		return count(`SELECT count(*) FROM kaname.fga_outbox
			WHERE event_type=$1 AND payload->>'object'=$2 AND payload->>'user'=$3
			  AND COALESCE(payload->'relations', jsonb_build_array(payload->>'relation'))='["parent"]'::jsonb`, eventType, object, parent)
	}
	mirrorCount := func(id string) int {
		return count(`SELECT count(*) FROM kaname.resource_mirror WHERE object_type=$1 AND object_id=$2`, typ, id)
	}
	assertClaimsHeld := func() {
		t.Helper()
		require.Equal(t, 2, removedMemberCount())
		require.Equal(t, 3, removedClaimCount())
		require.Equal(t, 3, factsOn(t, ctx, pool, subject, model, id))
	}
	assertClaimsHeld()
	writes, deletes := journalCount(fga_outbox.EventTypeWrite), journalCount(fga_outbox.EventTypeDelete)
	require.Equal(t, 1, mirrorCount(id))
	resourcePublicRequireNoError(t, engine.ReconcileRegistryRemoval(ctx, typ, id))
	assertClaimsHeld()
	require.Equal(t, writes, journalCount(fga_outbox.EventTypeWrite))
	require.Equal(t, deletes, journalCount(fga_outbox.EventTypeDelete))

	// Exercise the absent-to-live race on a repository with a canonical
	// registration proof. The compatibility claims above predate activation.
	require.Zero(t, mirrorCount(raceID))
	registerCtx, stopRegister := context.WithTimeout(registryCtx, 30*time.Second)
	defer stopRegister()
	type registrationResult struct {
		decision kaname.ResourceDecisionResult
		err      error
	}
	registered := make(chan registrationResult, 1)
	go func() {
		result, err := runner.RunResourceDecision(context.WithValue(registerCtx, registryRemovalRegistrationCommitKey{}, true), kaname.ResourceDecisionIntent{
			Action: kaname.ResourceDecisionRegister,
			Tuple:  outboxtypes.RelationTuple{User: parent, Relation: "parent", Object: raceObject},
			Mirror: outboxtypes.ResourceMirrorRow{
				ObjectType: model, ObjectID: raceID, SourceVersion: version,
				ParentProjectID: f.scene.Project, ParentAccountID: f.scene.Account,
				ParentChain: repositoryChain,
			},
		})
		registered <- registrationResult{result, err}
	}()
	var blocker uint32
	select {
	case blocker = <-commitHold.reached:
	case result := <-registered:
		resourcePublicRequireNoError(t, result.err)
		t.Fatal("Registry registration finished before reaching its commit barrier")
	case <-registerCtx.Done():
		t.Fatal(registerCtx.Err())
	}
	require.Zero(t, mirrorCount(raceID))

	waitCtx, stopWait := context.WithTimeout(ctx, 10*time.Second)
	defer stopWait()
	outcome := make(chan error, 1)
	go func() {
		outcome <- engine.ReconcileRegistryRemoval(waitCtx, typ, raceID)
	}()
	require.Eventually(t, func() bool {
		var waiting bool
		err := pool.QueryRow(ctx, `SELECT EXISTS(
			SELECT 1 FROM pg_locks l JOIN pg_stat_activity a ON a.pid=l.pid
			WHERE a.usename=$1 AND l.locktype='advisory' AND l.classid=1262569283::oid
			  AND l.objid=0::oid AND NOT l.granted
			  AND $2::integer=ANY(pg_blocking_pids(l.pid)))`, f.r.role, blocker).Scan(&waiting)
		return err == nil && waiting
	}, 5*time.Second, 10*time.Millisecond)
	close(commitHold.release)
	select {
	case err := <-commitHold.committed:
		resourcePublicRequireNoError(t, err)
	case <-waitCtx.Done():
		t.Fatal(waitCtx.Err())
	}
	select {
	case result := <-registered:
		resourcePublicRequireNoError(t, result.err)
		require.True(t, result.decision.Changed)
	case <-waitCtx.Done():
		t.Fatal(waitCtx.Err())
	}
	select {
	case err := <-outcome:
		resourcePublicRequireNoError(t, err)
	case <-waitCtx.Done():
		t.Fatal(waitCtx.Err())
	}
	require.Equal(t, 1, mirrorCount(raceID))
	require.Equal(t, 1, parentJournalCount(fga_outbox.EventTypeWrite, raceObject))
	require.Zero(t, count(`SELECT count(*) FROM kaname.fga_outbox WHERE event_type=$1 AND payload->>'object'=$2`,
		fga_outbox.EventTypeDelete, raceObject))
	assertClaimsHeld()
	require.Equal(t, writes, journalCount(fga_outbox.EventTypeWrite))
	require.Equal(t, deletes, journalCount(fga_outbox.EventTypeDelete))

	withdrawal, err := runner.RunResourceDecision(registryCtx, kaname.ResourceDecisionIntent{
		Action: kaname.ResourceDecisionUnregister,
		Tuple:  outboxtypes.RelationTuple{User: parent, Relation: "parent", Object: object},
		Mirror: outboxtypes.ResourceMirrorRow{ObjectType: model, ObjectID: id, SourceVersion: version.Add(time.Second)},
	})
	resourcePublicRequireNoError(t, err)
	require.True(t, withdrawal.Changed)
	require.Zero(t, mirrorCount(id))
	require.Equal(t, 1, parentJournalCount(fga_outbox.EventTypeDelete, object))
	deletesAfterWithdrawal := journalCount(fga_outbox.EventTypeDelete)
	require.Equal(t, deletes+1, deletesAfterWithdrawal)
	assertClaimsHeld()

	resourcePublicRequireNoError(t, engine.ReconcileRegistryRemoval(ctx, typ, id))
	require.Zero(t, removedMemberCount())
	require.Zero(t, removedClaimCount())
	require.Equal(t, 2, factsOn(t, ctx, pool, subject, model, id), "the sibling and structural claim still hold their facts")
	require.Zero(t, count(`SELECT count(*) FROM kaname.relation_fact
		WHERE object_type='registry_repository' AND object_id=$1 AND subject=$2 AND relation='admin'`, id, subject))
	require.Equal(t, 2, count(`SELECT count(*) FROM kaname.access_binding_target_members WHERE binding_id=$1 AND object_id=$2`, f.binding, id), "pending and sibling members remain")
	require.Equal(t, 1, count(`SELECT count(*) FROM kaname.access_binding_target_members WHERE binding_id=$1 AND object_id=$2`, revoked, id))
	require.Equal(t, 1, ledgerRowsOn(t, ctx, pool, revoked, object), "historical claims remain")

	resourcePublicRequireNoError(t, engine.ReconcileRegistryRemoval(ctx, typ, ledgerOnlyID))
	require.Zero(t, ledgerRowsOn(t, ctx, pool, f.binding, ledgerOnlyObject))
	require.Zero(t, factsOn(t, ctx, pool, subject, model, ledgerOnlyID))
	require.Equal(t, writes, journalCount(fga_outbox.EventTypeWrite))
	require.Equal(t, deletesAfterWithdrawal+2, journalCount(fga_outbox.EventTypeDelete))

	resourcePublicRequireNoError(t, engine.ReconcileRegistryRemoval(ctx, typ, id))
	resourcePublicRequireNoError(t, engine.ReconcileRegistryRemoval(ctx, typ, ledgerOnlyID))
	require.Equal(t, deletesAfterWithdrawal+2, journalCount(fga_outbox.EventTypeDelete), "duplicate delivery has no effects")
}

type registryRemovalRegistrationCommitKey struct{}
type registryRemovalHeldCommitKey struct{}

type registryRemovalRegistrationCommitHold struct {
	reached   chan uint32
	release   chan struct{}
	committed chan error
	once      sync.Once
}

func (h *registryRemovalRegistrationCommitHold) TraceQueryStart(ctx context.Context, conn *pgx.Conn, query pgx.TraceQueryStartData) context.Context {
	if ctx.Value(registryRemovalRegistrationCommitKey{}) == true && strings.EqualFold(strings.TrimSpace(query.SQL), "commit") {
		h.once.Do(func() {
			ctx = context.WithValue(ctx, registryRemovalHeldCommitKey{}, true)
			h.reached <- conn.PgConn().PID()
			select {
			case <-h.release:
			case <-ctx.Done():
			}
		})
	}
	return ctx
}

func (h *registryRemovalRegistrationCommitHold) TraceQueryEnd(ctx context.Context, _ *pgx.Conn, query pgx.TraceQueryEndData) {
	if ctx.Value(registryRemovalHeldCommitKey{}) == true {
		h.committed <- query.Err
	}
}
