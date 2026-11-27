// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/config"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/catalog"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/moduleidentity"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	"github.com/PRO-Robotech/kaname/internal/service"
	"github.com/PRO-Robotech/kaname/internal/testsupport/registrationscene"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func TestGen1RegistryUnregisterThroughMTLS(t *testing.T) {
	ctx, owner, _, logger := bootRolesOnLiveBase(t)
	scene := registrationscene.Seed(t, ctx, owner)
	seedRegistryUnregisterStructure(t, ctx, owner, scene)
	cfg := fullStartupCompositionConfig(t)
	cfg.AuthN.TrustDomainName = "kacho.cloud"
	cfg.AuthorityProtocol = config.AuthorityProtocolConfig{Participation: "participant"}
	roster := seedStartupRegistryWriter(t, ctx, owner, scene.Account)
	privileged := kanamepg.New(owner, nil)
	model, bundle := fullStartupTestBundle(t, ctx, owner)
	halves, err := kanamepg.NewCatalogRepo(owner).ReadCatalogHalves(ctx)
	require.NoError(t, err)
	facts, err := catalog.NewFacts(halves)
	require.NoError(t, err)
	// Register adds the inherited topology of the live account owner. Its
	// materialized Grant is checked at the account, even for a project target.
	seedRegistryFixtureGrant(t, ctx, owner, scene, bundle, facts, logger, domain.ScopeAccount)
	require.NoError(t, privileged.PrepareAuthorityBundle(ctx, bundle))
	require.NoError(t, privileged.ActivateAuthorityBundle(ctx, bundle))
	ctx, runtime, svcs, trace := wireGen1RegistryPublication(t, ctx, cfg, owner, roster, model, logger)
	client := startupModuleRegistrationClient(t, cfg, svcs, runtime, nil, roster, "kacho-registry", trace.observeResourceRPC)
	asker := relverdict.NewAsker(runtime)
	actor := "service_account:" + authzguard.ServiceAccountIDForService("registry")
	for _, scope := range []struct {
		typ, id, relation string
		allowed           bool
	}{{"account", scene.Account, "admin", true}, {"cluster", domain.ClusterSingletonID, "system_admin", false}} {
		allowed, err := asker.Allowed(ctx, actor, scope.typ, scope.id, scope.relation, nil)
		require.NoError(t, err)
		require.Equal(t, scope.allowed, allowed)
	}

	registry := ids.NewID("reg")
	repo := registry + "/team/app"
	rootObject, childObject := "registry_registry:"+registry, "registry_repository:"+repo
	base := time.Now().UTC().Truncate(time.Microsecond)
	at := func(offset time.Duration) *timestamppb.Timestamp { return timestamppb.New(base.Add(offset)) }
	parent := "project:" + scene.Project
	rootChain := []string{parent}
	childChain := []string{rootObject, parent}
	register := func(subject, relation, object string, chain []string, version *timestamppb.Timestamp) {
		t.Helper()
		request := &iamv1.RegisterResourceRequest{SubjectId: subject, Relation: relation, Object: object,
			ParentProjectId: scene.Project, ParentChain: chain, SourceVersion: version}
		response, err := client.RegisterResource(ctx, request)
		if err != nil {
			trace.report(t)
			reportRegistryRegistrationPremise(t, ctx, owner, scene)
		}
		require.NoError(t, err)
		require.NotNil(t, response)
	}
	remove := func(subject, relation, object string, version *timestamppb.Timestamp) {
		t.Helper()
		before := trace.signedCalls()
		response, err := client.UnregisterResource(ctx, &iamv1.UnregisterResourceRequest{
			SubjectId: subject, Relation: relation, Object: object, ParentProjectId: scene.Project, SourceVersion: version,
		})
		if err != nil {
			trace.report(t)
		}
		require.NoError(t, err)
		require.NotNil(t, response)
		after := trace.signedCalls()
		require.Greater(t, after.enterV2, before.enterV2)
		require.Greater(t, after.finalize, before.finalize)
	}
	state := func(wantRoot, wantChild, wantPublic bool) {
		t.Helper()
		var foundRoot, foundChild, foundPublic bool
		require.NoError(t, owner.QueryRow(ctx, `SELECT
 EXISTS(SELECT FROM kaname.resource_mirror WHERE (object_type,object_id)=('registry.registries',$1)),
 EXISTS(SELECT FROM kaname.resource_mirror WHERE (object_type,object_id)=('registry.repositories',$2)),
 EXISTS(SELECT FROM kaname.public_read_publication WHERE (object_type,object_id)=
  ('registry_repository',$2) AND published)`, registry, repo).Scan(&foundRoot, &foundChild, &foundPublic))
		require.Equal(t, [3]bool{wantRoot, wantChild, wantPublic}, [3]bool{foundRoot, foundChild, foundPublic})
		allowed, err := asker.Allowed(ctx, domain.PublicationSubject, "registry_repository", repo, domain.PublicationRelation, nil)
		require.NoError(t, err)
		require.Equal(t, wantPublic, allowed, "native publication decision")
	}

	register(parent, "project", rootObject, rootChain, at(0))
	register(rootObject, "parent", childObject, childChain, at(time.Microsecond))
	publication, err := client.RegisterResource(ctx, &iamv1.RegisterResourceRequest{
		SubjectId: "user:*", Relation: "v_get", Object: childObject, SourceVersion: at(2 * time.Microsecond),
	})
	require.NoError(t, err)
	require.NotNil(t, publication)
	state(true, true, true)
	remove("user:*", "v_get", childObject, at(3*time.Microsecond))
	state(true, true, false)
	remove(rootObject, "parent", childObject, at(0))
	state(true, true, false)
	remove(rootObject, "parent", childObject, at(4*time.Microsecond))
	state(true, false, false)
	register(rootObject, "parent", childObject, childChain, at(5*time.Microsecond))
	remove(rootObject, "parent", childObject, at(4*time.Microsecond))
	state(true, true, false)
	remove(parent, "project", rootObject, at(6*time.Microsecond))
	state(false, false, false)
	remove(parent, "project", rootObject, at(6*time.Microsecond))
	state(false, false, false)
}

func reportRegistryRegistrationPremise(t *testing.T, ctx context.Context, owner *pgxpool.Pool, scene registrationscene.Scene) {
	t.Helper()
	var accountOwner, accountCluster, projectAccount, projectCluster bool
	err := owner.QueryRow(ctx, `SELECT
 count(*) FILTER (WHERE f.object_type='account' AND f.relation='owner' AND f.subject='user:'||a.owner_user_id)=1,
 count(*) FILTER (WHERE f.object_type='account' AND f.relation='cluster' AND f.subject='cluster:'||$3)=1,
 count(*) FILTER (WHERE f.object_type='project' AND f.relation='account' AND f.subject='account:'||a.id)=1,
 count(*) FILTER (WHERE f.object_type='project' AND f.relation='cluster' AND f.subject='cluster:'||$3)=1
 FROM ONLY kaname.accounts a JOIN ONLY kaname.relation_fact f
 ON (f.object_type,f.object_id) IN (('account',a.id),('project',$2))
 WHERE a.id=$1 AND f.condition_name='' AND f.condition_params='{}'::jsonb`,
		scene.Account, scene.Project, domain.ClusterSingletonID).Scan(&accountOwner, &accountCluster, &projectAccount, &projectCluster)
	if err != nil {
		t.Logf("REGISTRY_REGISTRATION_PREMISE read_error_type=%T", err)
		return
	}
	t.Logf("REGISTRY_REGISTRATION_PREMISE account_owner=%t account_cluster=%t project_account=%t project_cluster=%t",
		accountOwner, accountCluster, projectAccount, projectCluster)
}

func seedRegistryUnregisterStructure(t *testing.T, ctx context.Context, pool *pgxpool.Pool, scene registrationscene.Scene) {
	t.Helper()
	var ownerID string
	require.NoError(t, pool.QueryRow(ctx, `SELECT owner_user_id FROM ONLY kaname.accounts WHERE id=$1`, scene.Account).Scan(&ownerID))
	project := domain.Project{ID: domain.ProjectID(scene.Project), AccountID: domain.AccountID(scene.Account)}
	account := domain.Account{ID: project.AccountID, OwnerUserID: domain.UserID(ownerID)}
	facts := append(project.StructuralFacts(), account.StructuralFacts()...)
	require.Len(t, facts, 4)
	tuples := make([]service.RelationTuple, 0, len(facts))
	for _, f := range facts {
		tuples = append(tuples, service.RelationTuple{User: f.User, Relation: f.Relation, Object: f.Object})
	}
	// The raw scene inserts only native rows. Fold the same owner and hierarchy
	// writes as Account.Create and Project.Create before enrolling the writer.
	writer, err := kanamepg.New(pool, nil).Writer(ctx)
	require.NoError(t, err)
	defer func() { _ = writer.Rollback(context.WithoutCancel(ctx)) }()
	require.NoError(t, writer.EmitFGARelationWrite(ctx, tuples))
	require.NoError(t, writer.Commit(ctx))

	for _, f := range facts {
		typ, id, ok := strings.Cut(f.Object, ":")
		require.True(t, ok)
		var folded bool
		require.NoError(t, pool.QueryRow(ctx, `SELECT count(*)=1 FROM ONLY kaname.relation_fact
 WHERE (object_type,object_id,relation,subject)=($1,$2,$3,$4) AND condition_name='' AND condition_params='{}'::jsonb`,
			typ, id, f.Relation, f.User).Scan(&folded))
		require.True(t, folded, "canonical %s %s fact required by signed registration", typ, f.Relation)
	}
}

func seedStartupRegistryWriter(t *testing.T, ctx context.Context, owner *pgxpool.Pool, account string, otherAccounts ...string) moduleidentity.Roster {
	t.Helper()
	roster, err := moduleidentity.Parse([]string{"kacho/kacho-registry=module-writer"})
	require.NoError(t, err)
	writer, err := kanamepg.New(owner, nil).Writer(ctx)
	require.NoError(t, err)
	defer func() { _ = writer.Rollback(ctx) }()
	_, err = writer.ServiceAccountsW().Insert(ctx, domain.ServiceAccount{
		ID:        domain.ServiceAccountID(authzguard.ServiceAccountIDForService("registry")),
		AccountID: domain.AccountID(account), Name: "kacho-registry",
	})
	require.NoError(t, err)
	require.NoError(t, writer.Commit(ctx))
	assignments := []domain.RegistrationAccountWriter{{
		AssignmentID: "startup-resource-registry", AccountID: account, Module: "registry",
	}}
	for _, other := range otherAccounts {
		assignments = append(assignments, domain.RegistrationAccountWriter{
			AssignmentID: "startup-resource-registry-" + other, AccountID: other, Module: "registry",
		})
	}
	require.NoError(t, seed.ApplyRegistrationAccountWriters(ctx, kanamepg.NewRegistrationAccountWriterStore(owner), roster,
		seed.RegistrationWriterPlan{Assignments: assignments}))
	return roster
}

func (q *resourceStartupQueryTrace) observeResourceRPC(ctx context.Context, req any, _ *grpc.UnaryServerInfo, call grpc.UnaryHandler) (any, error) {
	ctx = context.WithValue(ctx, resourceStartupTraceScope{}, q)
	ctx = context.WithValue(ctx, resourceStartupTraceSeatScope{}, q)
	out, err := call(ctx, req)
	q.mu.Lock()
	q.RPCStatus = status.Code(err).String()
	q.mu.Unlock()
	return out, err
}
