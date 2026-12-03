// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	accessbindingapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding/reconcile"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/internal_iam"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/config"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/catalog"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	"github.com/PRO-Robotech/kaname/internal/testsupport/activewayin"
	"github.com/PRO-Robotech/kaname/internal/testsupport/bindingset"
	"github.com/PRO-Robotech/kaname/internal/testsupport/registrationscene"
	"github.com/PRO-Robotech/kaname/internal/testsupport/registrationwriterfixture"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func TestFullStartupRegistryUnregisterWithdrawsLiveRoleThroughMTLS(t *testing.T) {
	for _, mode := range []string{"static", "published"} {
		t.Run(mode, func(t *testing.T) { runFullStartupRegistryRoleWithdrawal(t, mode) })
	}
}

func runFullStartupRegistryRoleWithdrawal(t *testing.T, mode string) {
	t.Helper()
	ctx, owner, _, logger := bootRolesOnLiveBase(t)
	scene := registrationscene.Seed(t, ctx, owner)
	unassigned := registrationscene.Seed(t, ctx, owner).Account
	roster := seedStartupRegistryWriter(t, ctx, owner, scene.Account)
	_, bundle := fullStartupTestBundle(t, ctx, owner)
	halves, err := kanamepg.NewCatalogRepo(owner).ReadCatalogHalves(ctx)
	require.NoError(t, err)
	facts, err := catalog.NewFacts(halves)
	require.NoError(t, err)
	source := catalog.Fixed{F: facts}
	removed, kept, otherParent := ids.NewID("reg"), ids.NewID("reg"), ids.NewID("reg")
	version := time.Now().UTC().Truncate(time.Microsecond)
	seedFullStartupRegistryMirrors(t, ctx, owner, source, scene, version, removed, kept, otherParent)
	role, binding, reader := seedFullStartupRegistryHeldRole(t, ctx, owner, facts, scene, removed, kept)
	require.NoError(t, reconcile.New(kanamepg.NewReconcileAdapter(owner, source), logger, source).ReconcileBinding(ctx, binding))

	privileged := kanamepg.New(owner, nil)
	if mode == "published" {
		_, err := privileged.BootstrapCatalogPublication(ctx, bundle, nil)
		require.NoError(t, err)
	} else {
		require.NoError(t, privileged.StageFullAuthorityBundle(ctx, bundle))
		require.NoError(t, privileged.ActivateFullAuthorityBundle(ctx, bundle))
	}
	cfg := fullStartupCompositionConfig(t)
	cfg.AuthN.TrustDomainName = "kacho.cloud"
	cfg.Repository.Postgres.ReplicaBudget = 1
	cfg.AuthorityProtocol = config.AuthorityProtocolConfig{Participation: "participant", FullSemantics: true}
	ctx, runtime, profile, svcs, _, trace := wireStartupRegistrationForRoster(t, ctx, cfg, owner, logger, roster)
	require.Equal(t, mode == "published", profile.publication != nil)
	client := startupModuleRegistrationClient(t, cfg, svcs, runtime, profile, roster, "kacho-registry", trace.observeResourceRPC)
	asker := relverdict.NewPreparedAsker(runtime, profile.model.plans)
	check := func(subject, typ, id, relation string, want bool) {
		t.Helper()
		allowed, err := asker.Allowed(ctx, subject, typ, id, relation, nil)
		require.NoError(t, err)
		require.Equal(t, want, allowed, "%s %s %s:%s", subject, relation, typ, id)
	}
	assertRepositoryMembers := func(want ...string) {
		t.Helper()
		var members, claims, expectedClaims []string
		require.NoError(t, owner.QueryRow(ctx, `SELECT
 ARRAY(SELECT object_id FROM kaname.access_binding_target_members
  WHERE binding_id=$1 AND object_type='registry.repositories' AND object_id IN ($2,$3)
    AND verification_status='ACTIVE'),
 ARRAY(SELECT member_object_id||':'||relation FROM kaname.access_binding_emitted_tuples
  WHERE binding_id=$1 AND member_object_type='registry.repositories' AND member_object_id IN ($2,$3)
	AND relation IN ('v_get','viewer') AND source='member')`, binding, removed, kept).Scan(&members, &claims))
		for _, repository := range want {
			expectedClaims = append(expectedClaims, repository+":v_get", repository+":viewer")
		}
		require.ElementsMatch(t, want, members, "active repository members")
		require.ElementsMatch(t, expectedClaims, claims, "repository viewer and v_get member claims")
	}

	module := "service_account:" + authzguard.ServiceAccountIDForService("registry")
	check(module, "account", scene.Account, authzguard.RelationWriteRelation, true)
	check(module, "account", unassigned, authzguard.RelationWriteRelation, false)
	check(reader, "registry_repository", removed, "v_get", true)
	check(reader, "registry_repository", kept, "v_get", true)
	assertRepositoryMembers(removed, kept)
	var journalBefore, fgaBefore int64
	require.NoError(t, owner.QueryRow(ctx, `SELECT
 (SELECT coalesce(max(sequence_no),0) FROM kaname.resource_journal),
 (SELECT coalesce(max(id),0) FROM kaname.fga_outbox)`).Scan(&journalBefore, &fgaBefore))
	signedBefore := trace.signedCalls()
	response, err := client.UnregisterResource(ctx, &iamv1.UnregisterResourceRequest{
		SubjectId: "project:" + scene.Project, Relation: "project", Object: "registry_registry:" + removed,
		ParentProjectId: scene.Project, SourceVersion: timestamppb.New(version.Add(time.Second)),
	})
	if err != nil {
		trace.report(t)
	}
	require.NoError(t, err)
	require.NotNil(t, response)
	signedAfter := trace.signedCalls()
	require.Greater(t, signedAfter.enterV3, signedBefore.enterV3)
	require.Greater(t, signedAfter.finalize, signedBefore.finalize)
	check(reader, "registry_repository", removed, "v_get", false)
	check(reader, "registry_repository", kept, "v_get", true)

	var mirrorsExact, roleHeld, bindingHeld bool
	var roleUpdates, exactRoleUpdates, repoEvents, exactDeletes int
	require.NoError(t, owner.QueryRow(ctx, `SELECT
 NOT EXISTS(SELECT FROM kaname.resource_mirror WHERE (object_type,object_id)=('registry.registries',$1))
 AND (SELECT count(*) FROM kaname.resource_mirror WHERE object_type='registry.repositories' AND object_id IN ($1,$2))=2,
 EXISTS(SELECT FROM kaname.roles WHERE id=$3 AND live),
 EXISTS(SELECT FROM kaname.access_bindings WHERE id=$4 AND role_id=$3 AND status='ACTIVE' AND revoked_at IS NULL),
 count(*),
 count(*) FILTER (WHERE event_type='UPDATED' AND project_id=$6
  AND scope=jsonb_build_array(jsonb_build_object('type','project','id',project_id))
  AND payload=jsonb_build_object('id',resource_id))
FROM kaname.resource_journal WHERE resource_kind='iam_role' AND resource_id=$3 AND sequence_no>$5`,
		removed, kept, role, binding, journalBefore, scene.Project).Scan(&mirrorsExact, &roleHeld, &bindingHeld, &roleUpdates, &exactRoleUpdates))
	require.True(t, mirrorsExact, "the root was removed and both unrelated repositories survived")
	require.True(t, roleHeld)
	require.True(t, bindingHeld)
	assertRepositoryMembers(kept)
	require.Equal(t, 1, roleUpdates)
	require.Equal(t, 1, exactRoleUpdates)
	require.NoError(t, owner.QueryRow(ctx, `SELECT count(*), count(*) FILTER (
 WHERE event_type='fga.tuple.delete' AND payload=jsonb_build_object('object',$2::text,'user',$4::text,'relations',jsonb_build_array('v_get','viewer')))
FROM kaname.fga_outbox WHERE id>$1 AND payload->>'object' IN ($2,$3)`,
		fgaBefore, "registry_repository:"+removed, "registry_repository:"+kept, reader).Scan(&repoEvents, &exactDeletes))
	require.Equal(t, 1, repoEvents)
	require.Equal(t, 1, exactDeletes)
}

func seedFullStartupRegistryMirrors(t *testing.T, ctx context.Context, owner *pgxpool.Pool, source catalog.Fixed,
	scene registrationscene.Scene, version time.Time, removed, kept, otherParent string,
) {
	t.Helper()
	register := internal_iam.NewRegisterResourceUseCase(kanamepg.NewFGAOutboxEmitter(), kanamepg.NewResourceMirrorEmitter(),
		kanamepg.NewPoolTxBeginner(owner), kanamepg.NewCatalogTypeReader(), kanamepg.NewPublicReadPublisher(),
		accessbindingapp.NewUnregisteredKeyWithdrawal(kanamepg.NewUnregisteredKeyStore(), source),
		kanamepg.NewRegistrationAudit(), kanamepg.NewRegistrationScopeReader()).
		WithRegistrationAuthority(registrationwriterfixture.Authority{Module: "registry"}).
		WithAccountResolver(kanamepg.NewProjectAccountResolver())
	for _, id := range []string{removed, kept, otherParent} {
		require.NoError(t, register.Register(ctx, &iamv1.RegisterResourceRequest{
			SubjectId: "project:" + scene.Project, Relation: "project", Object: "registry_registry:" + id,
			ParentProjectId: scene.Project, ParentAccountId: scene.Account, ParentChain: scene.ProjectChain(), SourceVersion: timestamppb.New(version),
		}))
	}
	// The same-ID repositories belong to a different registry in the same project.
	// Project-scoped reconciliation uses the project stored in each mirror row.
	parent := "registry_registry:" + otherParent
	chain := append([]string{parent}, scene.ProjectChain()...)
	for _, id := range []string{removed, kept} {
		require.NoError(t, register.Register(ctx, &iamv1.RegisterResourceRequest{
			SubjectId: parent, Relation: "parent", Object: "registry_repository:" + id,
			ParentProjectId: scene.Project, ParentAccountId: scene.Account,
			ParentChain: chain, SourceVersion: timestamppb.New(version),
		}))
	}
}

func seedFullStartupRegistryHeldRole(t *testing.T, ctx context.Context, owner *pgxpool.Pool, facts *catalog.Facts,
	scene registrationscene.Scene, removed, kept string,
) (domain.RoleID, domain.AccessBindingID, string) {
	t.Helper()
	reader := ids.NewID(domain.PrefixUser)
	_, err := owner.Exec(ctx, activewayin.WithWayIn(`INSERT INTO kaname.users
 (id,account_id,external_id,email,display_name,invite_status,email_verified_at)
 VALUES($1,$2,$3,$4,'Registry reader','ACTIVE',clock_timestamp())`), reader, scene.Account, "ext-"+reader, reader+"@example.test")
	require.NoError(t, err)
	rules := domain.Rules{{Module: "registry", Resources: []string{"registries", "repositories"}, Verbs: []string{"get"}, ResourceNames: []string{removed, kept}}}
	for len(rules) < domain.MaxRules {
		rules = append(rules, domain.Rule{Module: "iam", Resources: []string{"account"}, Verbs: []string{"get"}})
	}
	projection, err := facts.ProjectGrantRules(rules, domain.TenantPolicy())
	require.NoError(t, err)
	w, err := kanamepg.New(owner, nil).Writer(ctx)
	require.NoError(t, err)
	defer func() { _ = w.Rollback(ctx) }()
	role, err := w.RolesW().Insert(ctx, domain.Role{
		ID: domain.RoleID(ids.NewID(domain.PrefixRole)), ProjectID: domain.ProjectID(scene.Project),
		Name: "startup_registry_withdrawal", Rules: rules, Permissions: projection.Permissions,
	})
	require.NoError(t, err)
	require.NoError(t, w.RolesW().ReplaceRuleSelectors(ctx, role.ID, projection.Selectors))
	require.NoError(t, w.RolesW().ReplaceRoleVerbs(ctx, role.ID, projection.Verbs))
	require.NoError(t, w.RolesW().ReplaceRuleRefs(ctx, role.ID, domain.RuleRefsOf(rules)))
	binding, err := bindingset.Insert(ctx, w.AccessBindingsW(), domain.AccessBinding{
		ID: domain.AccessBindingID(ids.NewID(domain.PrefixAccessBinding)), RoleID: role.ID,
		Scope: domain.ScopeProject, ResourceType: "project", ResourceID: scene.Project, Status: domain.AccessBindingStatusActive,
		SubjectType: domain.SubjectTypeUser, SubjectID: domain.SubjectID(reader), Target: domain.AccessTarget{AllInScope: true},
	})
	require.NoError(t, err)
	require.NoError(t, w.Commit(ctx))
	return role.ID, binding.ID, "user:" + reader
}
