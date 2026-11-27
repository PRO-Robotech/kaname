// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/config"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	"github.com/PRO-Robotech/kaname/internal/testsupport/registrationscene"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func TestFullRegistryPB06ReregistrationThroughMTLS(t *testing.T) {
	for _, mode := range []string{"static", "published"} {
		t.Run(mode, func(t *testing.T) {
			testRegistryPB06Reregistration(t, mode == "published")
		})
	}
}

func testRegistryPB06Reregistration(t *testing.T, published bool) {
	t.Helper()
	ctx, owner, _, logger := bootRolesOnLiveBase(t)
	a, b := registrationscene.Seed(t, ctx, owner), registrationscene.Seed(t, ctx, owner)
	require.NotEqual(t, a.Account, b.Account)
	require.NotEqual(t, a.Project, b.Project)
	seedRegistryUnregisterStructure(t, ctx, owner, a)
	seedRegistryUnregisterStructure(t, ctx, owner, b)
	roster := seedStartupRegistryWriter(t, ctx, owner, a.Account, b.Account)
	var permanent bool
	require.NoError(t, owner.QueryRow(ctx, `SELECT permanent_project FROM ONLY kaname.catalog_resource
 WHERE dotted='registry.registries' AND object_type='registry_registry' AND live`).Scan(&permanent))
	require.False(t, permanent, "PB-06 requires the Registry type without a permanent project")

	_, bundle := fullStartupTestBundle(t, ctx, owner)
	repo := kanamepg.New(owner, nil)
	if published {
		_, err := repo.BootstrapCatalogPublication(ctx, bundle, nil)
		require.NoError(t, err)
	} else {
		require.NoError(t, repo.StageFullAuthorityBundle(ctx, bundle))
		require.NoError(t, repo.ActivateFullAuthorityBundle(ctx, bundle))
	}
	cfg := fullStartupCompositionConfig(t)
	cfg.AuthN.TrustDomainName = "kacho.cloud"
	cfg.Repository.Postgres.ReplicaBudget = 1
	cfg.AuthorityProtocol = config.AuthorityProtocolConfig{Participation: "participant", FullSemantics: true}
	ctx, runtime, profile, svcs, ops, trace := wireStartupRegistrationForRoster(t, ctx, cfg, owner, logger, roster)
	t.Cleanup(func() {
		if t.Failed() {
			trace.report(t)
		}
	})
	require.Equal(t, published, profile.publication != nil)
	client := startupModuleRegistrationClient(t, cfg, svcs, runtime, profile, roster, "kacho-registry", trace.observeResourceRPC)
	moduleID := authzguard.ServiceAccountIDForService("registry")
	module := "service_account:" + moduleID
	var installed int
	require.NoError(t, owner.QueryRow(ctx, `SELECT count(*) FROM ONLY kaname.registration_account_writer_assignment a
 JOIN ONLY kaname.access_bindings b ON b.id=a.binding_id AND b.resource_type='account' AND b.resource_id=a.account_id
 JOIN ONLY kaname.relation_fact f ON (f.object_type,f.object_id,f.relation,f.subject)=('account',a.account_id,$3,$4)
 WHERE a.module='registry' AND a.removed_at IS NULL AND a.account_id IN ($1,$2)
 AND b.status='ACTIVE' AND b.granted_relation=$3 AND b.revoked_at IS NULL
 AND f.condition_name='' AND f.condition_params='{}'::jsonb`,
		a.Account, b.Account, authzguard.RelationWriteRelation, module).Scan(&installed))
	require.Equal(t, 2, installed, "the Registry certificate must resolve to its two installed tenant writers")
	asker := relverdict.NewAsker(runtime)
	native := func(relation, typ, id string, want bool) {
		t.Helper()
		got, err := asker.Allowed(ctx, module, typ, id, relation, nil)
		require.NoError(t, err)
		require.Equal(t, want, got, "%s %s on %s:%s", module, relation, typ, id)
	}
	assertGrantScope := func(destinationGrant bool) {
		t.Helper()
		for _, scene := range []registrationscene.Scene{a, b} {
			native(authzguard.RelationWriteRelation, "account", scene.Account, true)
		}
		native("system_admin", "cluster", domain.ClusterSingletonID, false)
		native("admin", "account", a.Account, true)
		native("admin", "account", b.Account, destinationGrant)
	}
	grantRegistryPB06Account(t, ctx, owner, svcs, ops, a.Account, moduleID)
	assertGrantScope(false)

	id := ids.NewID("reg")
	object := "registry_registry:" + id
	base := time.Now().UTC().Truncate(time.Microsecond)
	withdrawAt, registerBAt := base.Add(time.Microsecond), base.Add(2*time.Microsecond)
	readers := make([]string, 2)
	for index, scene := range []registrationscene.Scene{a, b} {
		var ownerID string
		require.NoError(t, owner.QueryRow(ctx, `SELECT owner_user_id FROM ONLY kaname.accounts WHERE id=$1`, scene.Account).Scan(&ownerID))
		readers[index] = "user:" + ownerID
	}
	require.NotEqual(t, readers[0], readers[1])
	for index, subject := range readers {
		allowed, err := asker.Allowed(ctx, subject, "cluster", domain.ClusterSingletonID, "system_admin", nil)
		require.NoError(t, err)
		require.False(t, allowed)
		for tenant, scene := range []registrationscene.Scene{a, b} {
			allowed, err := asker.Allowed(ctx, subject, "project", scene.Project, "super_admin", nil)
			require.NoError(t, err)
			require.Equal(t, index == tenant, allowed, "reader %d project %d", index, tenant)
		}
	}
	assertReaders := func(oldProject, newProject bool) {
		t.Helper()
		for index, want := range []bool{oldProject, newProject} {
			// Each Allowed opens its own read-only transaction after the write.
			got, err := asker.Allowed(ctx, readers[index], "registry_registry", id, "v_get", nil)
			require.NoError(t, err)
			require.Equal(t, want, got, "reader %d registry v_get", index)
		}
	}
	register := func(s registrationscene.Scene, version time.Time, want codes.Code) {
		t.Helper()
		before := trace.signedCalls()
		request := &iamv1.RegisterResourceRequest{
			SubjectId: "project:" + s.Project, Relation: "project", Object: object,
			ParentProjectId: s.Project, ParentAccountId: s.Account, ParentChain: s.ProjectChain(),
			SourceVersion: timestamppb.New(version),
		}
		if published && s.Project == b.Project {
			// The canonical hierarchy comes from the project subject even when
			// the caller omits both optional mirror coordinates.
			request.ParentProjectId, request.ParentAccountId = "", ""
		}
		response, err := client.RegisterResource(ctx, request)
		after := trace.signedCalls()
		require.Equal(t, want, status.Code(err), "%v", err)
		if s.Project == b.Project {
			require.Greater(t, after.ordinaryPrepared, before.ordinaryPrepared, "transfer must prepare the named ordinary registration")
			require.Greater(t, after.ordinaryClocked, before.ordinaryClocked, "transfer must reach the final ordinary decision clock")
		}
		if want == codes.PermissionDenied {
			require.Nil(t, response)
			require.Equal(t, before.ordinaryApply, after.ordinaryApply, "denied transfer must never enter the signed body")
			return
		}
		require.NotNil(t, response)
		if s.Project == b.Project {
			require.Greater(t, after.ordinaryApply, before.ordinaryApply, "granted transfer must enter the same signed body")
		} else {
			require.Greater(t, after.enterV3, before.enterV3)
			require.Greater(t, after.finalize, before.finalize)
		}
	}
	unregisterA := &iamv1.UnregisterResourceRequest{
		SubjectId: "project:" + a.Project, Relation: "project", Object: object, ParentProjectId: a.Project,
		SourceVersion: timestamppb.New(withdrawAt),
	}
	register(a, base, codes.OK)
	registeredA := readRegistryPB06State(t, ctx, owner, id)
	requireRegistryPB06Hierarchy(t, registeredA, a, base, false)
	require.Empty(t, registeredA.CustodyScope)
	require.Empty(t, registeredA.RetiredProjects)
	assertReaders(true, false)
	before := trace.signedCalls()
	removed, err := client.UnregisterResource(ctx, unregisterA)
	if err != nil {
		trace.report(t)
	}
	require.NoError(t, err)
	require.NotNil(t, removed)
	after := trace.signedCalls()
	require.Greater(t, after.enterV3, before.enterV3)
	require.Greater(t, after.finalize, before.finalize)
	withdrawn := readRegistryPB06State(t, ctx, owner, id)
	require.Nil(t, withdrawn.Version)
	require.Empty(t, withdrawn.Edges)
	require.Empty(t, withdrawn.ProjectSubjects)
	require.Equal(t, []string{a.Account + "/" + a.Project}, withdrawn.Scopes)
	require.Equal(t, a.Account+"/"+a.Project, withdrawn.CustodyScope)
	require.NotNil(t, withdrawn.CustodyRemoved)
	require.True(t, withdrawn.CustodyRemoved.Equal(base))
	require.NotNil(t, withdrawn.CustodyCutoff)
	require.True(t, withdrawn.CustodyCutoff.Equal(withdrawAt))
	requireRegistryPB06Retirement(t, withdrawn, a.Project, withdrawAt)
	assertReaders(false, false)

	assertGrantScope(false)
	register(b, registerBAt, codes.PermissionDenied)
	require.Equal(t, withdrawn, readRegistryPB06State(t, ctx, owner, id))
	assertReaders(false, false)
	grantRegistryPB06Account(t, ctx, owner, svcs, ops, b.Account, moduleID)
	assertGrantScope(true)
	register(b, registerBAt, codes.OK)
	current := readRegistryPB06State(t, ctx, owner, id)
	requireRegistryPB06Hierarchy(t, current, b, registerBAt, published)
	require.Empty(t, current.CustodyScope)
	require.Nil(t, current.CustodyRemoved)
	require.Nil(t, current.CustodyCutoff)
	requireRegistryPB06Retirement(t, current, a.Project, withdrawAt)
	assertReaders(false, true)

	// A retry of A's already delivered tombstone can be acknowledged as stale
	// or refused by the current owner guard. Both preserve B's exact hierarchy.
	replayed, err := client.UnregisterResource(ctx, unregisterA)
	if code := status.Code(err); code != codes.OK && code != codes.PermissionDenied {
		trace.report(t)
		t.Fatalf("late A withdrawal returned %v", err)
	}
	require.Equal(t, err == nil, replayed != nil)
	require.Equal(t, current, readRegistryPB06State(t, ctx, owner, id))
	assertReaders(false, true)
}

func grantRegistryPB06Account(t *testing.T, ctx context.Context, pool *pgxpool.Pool, svcs *services,
	ops operations.Repo, account, recipient string,
) {
	t.Helper()
	var ownerID string
	require.NoError(t, pool.QueryRow(ctx, `SELECT owner_user_id FROM ONLY kaname.accounts WHERE id=$1`, account).Scan(&ownerID))
	actor := operations.WithPrincipal(ctx, operations.Principal{Type: "user", ID: ownerID})
	role, err := svcs.roleHandler.Create(actor, &iamv1.CreateRoleRequest{
		Name: "registry_pb06_account_grant", DefinitionTier: &iamv1.DefinitionTier{TierType: "iam.account", TierId: account},
		Rules: []*iamv1.Rule{{Module: "iam", Resources: []string{"account"}, Verbs: []string{"*"}}},
	})
	require.NoError(t, err)
	fullStartupAwait(t, ctx, ops, role.GetId())
	var roleMetadata iamv1.CreateRoleMetadata
	require.NoError(t, role.GetMetadata().UnmarshalTo(&roleMetadata))
	require.NotEmpty(t, roleMetadata.GetRoleId())
	binding, err := svcs.accessBindingHandler.Create(actor, &iamv1.CreateAccessBindingRequest{
		RoleId: roleMetadata.GetRoleId(), ScopeType: "iam.account", ScopeId: account,
		Subjects: []*iamv1.Subject{{Type: iamv1.SubjectType_SUBJECT_TYPE_SERVICE_ACCOUNT, Id: recipient}},
		Target:   &iamv1.AccessTarget{Target: &iamv1.AccessTarget_AllInScope{AllInScope: &iamv1.AccessTargetAllInScope{}}},
	})
	require.NoError(t, err)
	fullStartupAwait(t, ctx, ops, binding.GetId())
	var bindingMetadata iamv1.CreateAccessBindingMetadata
	require.NoError(t, binding.GetMetadata().UnmarshalTo(&bindingMetadata))
	bindingID := bindingMetadata.GetAccessBindingId()
	require.NotEmpty(t, bindingID)
	require.NoError(t, svcs.bindingReconciler.ReconcileBinding(ctx, domain.AccessBindingID(bindingID)))
	var folded bool
	require.NoError(t, pool.QueryRow(ctx, `SELECT EXISTS(
 SELECT FROM ONLY kaname.access_bindings b
 JOIN ONLY kaname.access_binding_emitted_tuples e ON e.binding_id=b.id
 JOIN ONLY kaname.relation_fact f ON (f.object_type,f.object_id,f.relation,f.subject)=('account',b.resource_id,e.relation,e.fga_user)
 WHERE b.id=$1 AND b.resource_type='account' AND b.resource_id=$2 AND b.status='ACTIVE' AND b.revoked_at IS NULL AND b.role_id=$4
 AND e.object='account:'||$2 AND e.relation='admin' AND e.fga_user='service_account:'||$3
 AND f.condition_name='' AND f.condition_params='{}'::jsonb)`, bindingID, account, recipient, roleMetadata.GetRoleId()).Scan(&folded))
	require.True(t, folded, "the signed binding must fold its own admin Grant in the selected tenant")
}

type registryPB06State struct {
	Project, Account               string
	Version                        *time.Time
	Edges, Scopes, ProjectSubjects []string
	CanonicalVersion, Permanent    bool
	CustodyScope                   string
	CustodyRemoved, CustodyCutoff  *time.Time
	RetiredProjects                []string
	RetirementCutoffs              []time.Time
}

func readRegistryPB06State(t *testing.T, ctx context.Context, pool *pgxpool.Pool, id string) registryPB06State {
	t.Helper()
	var state registryPB06State
	require.NoError(t, pool.QueryRow(ctx, `SELECT coalesce(m.parent_project_id,''),coalesce(m.parent_account_id,''),m.source_version,
 ARRAY(SELECT p.parent_type||':'||p.parent_id FROM ONLY kaname.resource_parent_edge p
  WHERE (p.object_type,p.object_id)=('registry_registry',$1) ORDER BY p.depth,p.parent_type,p.parent_id),
 ARRAY(SELECT s.account_id||'/'||s.project_id FROM ONLY kaname.resource_registration_scope s
  WHERE (s.object_type,s.object_id)=('registry_registry',$1) ORDER BY s.account_id,s.project_id),
 ARRAY(SELECT f.subject FROM ONLY kaname.relation_fact f
  WHERE (f.object_type,f.object_id,f.relation)=('registry_registry',$1,'project') ORDER BY f.subject),
 EXISTS(SELECT FROM ONLY kaname.relation_fact f
  WHERE (f.object_type,f.object_id,f.relation,f.subject)=('registry_registry',$1,'project','project:'||(SELECT s.project_id FROM ONLY kaname.resource_registration_scope s
   WHERE (s.object_type,s.object_id)=('registry_registry',$1) AND s.project_id<>''))
  AND f.source_version=m.source_version AND f.condition_name='' AND f.condition_params='{}'::jsonb)
 AND NOT EXISTS(SELECT FROM ONLY kaname.resource_parent_edge e
  WHERE (e.object_type,e.object_id)=('registry_registry',$1) AND e.source_version<>m.source_version),
 EXISTS(SELECT FROM ONLY kaname.object_project_binding WHERE (object_type,object_id)=('registry_registry',$1)),
 coalesce(w.account_id||'/'||w.project_id,''),w.removed_version,w.delete_through,
 ARRAY(SELECT r.subject FROM ONLY kaname.resource_registration_retirement r
  WHERE (r.object_type,r.object_id,r.relation)=('registry_registry',$1,'project') ORDER BY r.subject),
 ARRAY(SELECT r.delete_through FROM ONLY kaname.resource_registration_retirement r
  WHERE (r.object_type,r.object_id,r.relation)=('registry_registry',$1,'project') ORDER BY r.subject)
 FROM (VALUES ($1::text)) requested(id)
 LEFT JOIN ONLY kaname.resource_mirror m ON (m.object_type,m.object_id)=('registry.registries',requested.id)
 LEFT JOIN ONLY kaname.authority_resource_withdrawal_custody w ON (w.object_type,w.object_id)=('registry_registry',requested.id)`, id).
		Scan(&state.Project, &state.Account, &state.Version, &state.Edges, &state.Scopes, &state.ProjectSubjects,
			&state.CanonicalVersion, &state.Permanent, &state.CustodyScope, &state.CustodyRemoved, &state.CustodyCutoff,
			&state.RetiredProjects, &state.RetirementCutoffs))
	return state
}

func requireRegistryPB06Hierarchy(t *testing.T, state registryPB06State, s registrationscene.Scene, version time.Time, omittedClaims bool) {
	t.Helper()
	if omittedClaims {
		require.Empty(t, state.Project)
		require.Empty(t, state.Account)
	} else {
		require.Equal(t, s.Project, state.Project)
		require.Equal(t, s.Account, state.Account)
	}
	require.NotNil(t, state.Version)
	require.True(t, state.Version.Equal(version))
	require.Equal(t, s.ProjectChain(), state.Edges)
	require.Equal(t, []string{s.Account + "/" + s.Project}, state.Scopes)
	require.Equal(t, []string{"project:" + s.Project}, state.ProjectSubjects)
	require.True(t, state.CanonicalVersion)
	require.False(t, state.Permanent, "PB-06 must leave the permanent project table untouched")
}

func requireRegistryPB06Retirement(t *testing.T, state registryPB06State, project string, cutoff time.Time) {
	t.Helper()
	require.Equal(t, []string{"project:" + project}, state.RetiredProjects)
	require.Len(t, state.RetirementCutoffs, 1)
	require.True(t, state.RetirementCutoffs[0].Equal(cutoff))
}
