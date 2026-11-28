// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"fmt"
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
	"github.com/PRO-Robotech/kaname/internal/testsupport/bindingset"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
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
	const registry, typ = "registry.registries", "registry.repositories"

	setup := publicReadFixtureOver(pool)
	version := time.Now().UTC().Truncate(time.Microsecond)
	for _, id := range []string{removed, kept, parent} {
		require.NoError(t, setup.Register(r.ctx, &iamv1.RegisterResourceRequest{
			SubjectId: "project:" + f.scene.Project, Relation: "project", Object: "registry_registry:" + id,
			ParentProjectId: f.scene.Project, ParentAccountId: f.scene.Account, ParentChain: f.scene.ProjectChain(), SourceVersion: timestamppb.New(version),
		}))
	}
	// The same-ID repositories belong to a different registry in the same project.
	// Project-scoped reconciliation uses the project stored in each mirror row.
	registryParent := "registry_registry:" + parent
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
	read := func(t *testing.T, ctx context.Context, binding domain.AccessBindingID, id string) coordinate {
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
			binding, typ, id).Scan(&result.rows, &result.claims, &result.materialized))
		return result
	}
	type materializedCase struct {
		fixture
		binding       domain.AccessBindingID
		role          domain.RoleID
		subject       string
		removed, kept coordinate
	}
	// Each flavor gets its own database and role ID namespace. The last
	// digit keeps the withdrawal plan in fixture case order.
	roleIDSuffix := domain.DerivedIDSuffix("registry-withdrawal-survivor/" + flavor)
	roleIDPrefix := domain.PrefixRole + roleIDSuffix[:len(roleIDSuffix)-1]
	rec, _ := newReconciler(pool)
	var checks []materializedCase
	for i, c := range cases {
		subject := seedMemberUser(t, r.ctx, pool, f.scene.Account, fmt.Sprintf("registry-role-withdrawal-%d", i))
		_, err := pool.Exec(r.ctx, `UPDATE kaname.users SET email_verified_at=clock_timestamp() WHERE id=$1`, subject)
		require.NoError(t, err)
		rules := domain.Rules{{Module: "registry", Resources: []string{"registries", "repositories"}, Verbs: []string{"get"}, ResourceNames: []string{removed, kept}}}
		if c.alternate {
			rules = append(rules, domain.Rule{Module: "registry", Resources: []string{"repositories"}, Verbs: []string{"get"}, ResourceNames: []string{removed}})
		}
		for len(rules) < c.count {
			rules = append(rules, domain.Rule{Module: "iam", Resources: []string{"account"}, Verbs: []string{"get"}})
		}
		projection, err := facts.ProjectGrantRules(rules, domain.TenantPolicy())
		require.NoError(t, err)
		w, err := owner.Writer(r.ctx)
		require.NoError(t, err)
		t.Cleanup(func() { policyFixtureRollback(w) })
		role, err := w.RolesW().Insert(r.ctx, domain.Role{
			ID: domain.RoleID(fmt.Sprintf("%s%d", roleIDPrefix, i)), ProjectID: domain.ProjectID(f.scene.Project),
			Name: domain.RoleName(c.name), Rules: rules, Permissions: projection.Permissions,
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
		require.NoError(t, rec.ReconcileBinding(r.ctx, binding))
		oldRemoved, oldKept := read(t, r.ctx, binding, removed), read(t, r.ctx, binding, kept)
		require.Positive(t, oldRemoved.rows, c.name)
		require.Contains(t, oldRemoved.claims, "v_get", c.name)
		require.Positive(t, oldKept.rows, c.name)
		require.Contains(t, oldKept.claims, "v_get", c.name)
		checks = append(checks, materializedCase{c, binding, role.ID, "user:" + subject, oldRemoved, oldKept})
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
	native := func(t *testing.T, ctx context.Context, subject, id string, want bool) {
		t.Helper()
		allowed, err := (delegationNativeDoor{r}).Check(ctx, subject, "v_get", publicReadObject(id))
		require.NoError(t, err)
		require.Equal(t, want, allowed)
	}
	for _, c := range checks {
		native(t, ctx, c.subject, removed, true)
		native(t, ctx, c.subject, kept, true)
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
	callStarted := time.Now()
	result, err := runner.RunResourceDecision(callCtx, kaname.ResourceDecisionIntent{
		Action: kaname.ResourceDecisionUnregister,
		Tuple:  outboxtypes.RelationTuple{User: "project:" + f.scene.Project, Relation: "project", Object: "registry_registry:" + removed},
		Mirror: outboxtypes.ResourceMirrorRow{ObjectType: "registry_registry", ObjectID: removed, SourceVersion: version.Add(time.Second)},
	})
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

	var deletedSubject string
	for _, c := range checks {
		if c.losesGrant {
			deletedSubject = c.subject
		}
		t.Run(c.name, func(t *testing.T) {
			require.Equal(t, c.kept, read(t, checkCtx, c.binding, kept),
				"FP changes preserve existing member visibility and materialization time")
			native(t, checkCtx, c.subject, kept, true)
			native(t, checkCtx, c.subject, removed, !c.losesGrant)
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
				after := read(t, checkCtx, c.binding, removed)
				require.Zero(t, after.rows)
				require.Empty(t, after.claims)
				require.Nil(t, after.materialized)
			} else {
				require.Equal(t, c.removed, read(t, checkCtx, c.binding, removed))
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
}
