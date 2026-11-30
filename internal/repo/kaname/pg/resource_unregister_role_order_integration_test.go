// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/grpcsrv"
	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/catalog"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/moduleidentity"
	"github.com/PRO-Robotech/kaname/internal/outboxtypes"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func TestGen1ResourceUnregisterConsumesOrderedRoleReceipt(t *testing.T) {
	const removed = "ordered-role-removed"
	const survivor = "ordered-role-survivor"
	f := setupResourcePublicFixture(t, 1, [2][]string{{removed, survivor}, nil}, true)
	ctx := f.ctx
	version := time.Now().UTC().Truncate(time.Microsecond)
	resourcePublicRequireNoError(t, f.uc.Register(ctx, f.request(0, removed, version)))
	resourcePublicRequireNoError(t, f.uc.Register(ctx, f.request(0, survivor, version)))
	f.native(t, 0, removed, true)
	f.native(t, 0, survivor, true)

	enableGen1ResourceRoleReceipts(t, f.r)

	const read = `
SELECT (SELECT to_jsonb(r)::text FROM kaname.roles r WHERE r.id=b.role_id),
       EXISTS(SELECT FROM kaname.resource_mirror m WHERE m.object_type='vpc.network' AND m.object_id=$2),
       (SELECT count(*) FROM kaname.audit_outbox a WHERE a.event_type='iam.role.resource_unregistered_narrowed'
           AND a.event_payload->>'role_id'=b.role_id AND a.event_payload#>>'{unregistered_resource,id}'=$2)
FROM kaname.access_bindings b WHERE b.id=$1`
	var before, current string
	var mirrored bool
	var audits int
	require.NoError(t, f.r.admin.QueryRow(ctx, read, f.bindings[0], removed).Scan(&before, &mirrored, &audits))
	require.True(t, mirrored)
	require.Zero(t, audits)

	// Drop only the extra observation. The ordinary DELETE and v2 effect
	// still succeed, so the ordered role step must stop and roll back.
	installReceiptLossProbe(t, f.r)
	_, err := f.r.admin.Exec(ctx, `CREATE TRIGGER zz_test_forget_unregister_role_receipt AFTER DELETE ON kaname.resource_mirror
    FOR EACH ROW EXECUTE FUNCTION kaname.test_forget_unregister_role_receipt()`)
	require.NoError(t, err)

	request := &iamv1.UnregisterResourceRequest{
		SubjectId:     "project:" + f.scenes[0].Project,
		Relation:      "project",
		Object:        "vpc_network:" + removed,
		SourceVersion: timestamppb.New(version.Add(time.Second)),
	}
	err = f.uc.Unregister(ctx, request)
	require.Error(t, err)
	require.Contains(t, resourcePublicErrorDetails(err), "lacks matching earlier mirror DELETE")
	require.NoError(t, f.r.admin.QueryRow(ctx, read, f.bindings[0], removed).Scan(&current, &mirrored, &audits))
	require.Equal(t, before, current)
	require.True(t, mirrored)
	require.Zero(t, audits)

	_, err = f.r.admin.Exec(ctx, `DROP TRIGGER zz_test_forget_unregister_role_receipt ON kaname.resource_mirror`)
	require.NoError(t, err)
	resourcePublicRequireNoError(t, f.uc.Unregister(ctx, request))
	require.NoError(t, f.r.admin.QueryRow(ctx, read, f.bindings[0], removed).Scan(&current, &mirrored, &audits))
	require.False(t, mirrored)
	require.Equal(t, 1, audits)
	require.NotContains(t, current, removed)
	require.Contains(t, current, survivor)
	f.native(t, 0, removed, false)
	f.native(t, 0, survivor, true)
}

func installReceiptLossProbe(t *testing.T, r protocolRig) {
	t.Helper()
	_, err := r.admin.Exec(r.ctx, `
CREATE FUNCTION kaname.test_forget_unregister_role_receipt() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $test$
BEGIN
    IF TG_NARGS=0 OR OLD.object_id=TG_ARGV[0] THEN
        UPDATE ONLY pg_temp.kaname_unregister_role_order r SET observed=false
            WHERE r.kind='cleanup_mirror_delete' AND r.facts#>>'{old,object_id}'=OLD.object_id;
    END IF;
    RETURN NULL;
END;
$test$;
REVOKE ALL ON FUNCTION kaname.test_forget_unregister_role_receipt() FROM PUBLIC`)
	require.NoError(t, err)
}

func installGen1ResourceRoleReceipts(t *testing.T, r protocolRig) *pgxpool.Pool {
	t.Helper()
	seat, _, _ := roleActorFiniteLogin(t, r)
	enableGen1ResourceRoleReceipts(t, r)
	return seat
}

// Install the receipt program for the existing paired LOGIN.
func enableGen1ResourceRoleReceipts(t *testing.T, r protocolRig) {
	t.Helper()
	install, err := r.admin.Begin(r.ctx)
	require.NoError(t, err)
	t.Cleanup(func() { _ = install.Rollback(r.ctx) })
	_, err = install.Exec(r.ctx, `SELECT kaname.authority_protocol_drain(); SELECT kaname.authority_role_gen1_install_v1()`)
	require.NoError(t, err)
	require.NoError(t, install.Commit(r.ctx))
}

func TestGen1ResourceUnregisterCascadeChainsRoleReceipts(t *testing.T) {
	const parent, otherParent = "container-one", "container-two"
	// The Role selector takes opaque IDs. The registration tuple and chain provide each child's parent.
	const removedA, removedB, survivor = parent + "-a", parent + "-b", otherParent + "-c"
	policy := catalog.ChildRegistrationRule{Verb: "registerchild", ParentSegments: 1, MaxChildren: 24, MaxCreates: 4, WindowSeconds: 60}
	r, owner, scene, _ := childStageFixtureWithPolicy(t, policy, parent, otherParent)
	roster, err := moduleidentity.Parse([]string{"modules/kacho-childstage=module-writer"})
	require.NoError(t, err)
	var halves catalog.Halves
	require.NoError(t, json.Unmarshal(r.bundle.CanonicalCatalog(), &halves))
	facts, err := catalog.NewFacts(halves)
	require.NoError(t, err)
	rules := domain.Rules{{Module: "childstage", Resources: []string{"child"}, Verbs: []string{"get"},
		ResourceNames: []string{removedA, removedB, survivor}}}
	projection, err := facts.ProjectGrantRules(rules, domain.TenantPolicy())
	require.NoError(t, err)
	w, err := owner.Writer(r.ctx)
	require.NoError(t, err)
	t.Cleanup(func() { policyFixtureRollback(w) })
	_, err = w.ServiceAccountsW().Insert(r.ctx, domain.ServiceAccount{
		ID:        domain.ServiceAccountID(authzguard.ServiceAccountIDForService("childstage")),
		AccountID: domain.AccountID(r.a), Name: "kacho-childstage", Description: "ordered cascade module identity",
	})
	require.NoError(t, err)
	role, err := w.RolesW().Insert(r.ctx, domain.Role{ID: domain.RoleID(ids.NewID("rol")), ProjectID: domain.ProjectID(scene.Project),
		Name: "ordered_cascade_reader", Rules: rules, Permissions: projection.Permissions})
	require.NoError(t, err)
	require.NoError(t, w.RolesW().ReplaceRuleSelectors(r.ctx, role.ID, projection.Selectors))
	require.NoError(t, w.RolesW().ReplaceRoleVerbs(r.ctx, role.ID, projection.Verbs))
	require.NoError(t, w.RolesW().ReplaceRuleRefs(r.ctx, role.ID, domain.RuleRefsOf(rules)))
	require.NoError(t, w.Commit(r.ctx))
	require.NoError(t, seed.ApplyRegistrationAccountWriters(r.ctx, kanamepg.NewRegistrationAccountWriterStore(r.admin), roster,
		seed.RegistrationWriterPlan{Assignments: []domain.RegistrationAccountWriter{{AssignmentID: "ordered-cascade", AccountID: scene.Account, Module: "childstage"}}}))
	seedResourceParticipantGrant(t, r, scene, catalog.Fixed{F: facts}, "childstage", domain.ScopeAccount)
	require.NoError(t, owner.PrepareAuthorityBundle(r.ctx, r.bundle))
	require.NoError(t, owner.ActivateAuthorityBundle(r.ctx, r.bundle))

	gate := authzguard.NewRelationWriteGate(delegationNativeDoor{r}).WithModuleRoster(roster)
	ctx := grpcsrv.WithCertIdentityIn(r.ctx, grpcsrv.NewTrustDomain("kacho.cloud"), "spiffe://kacho.cloud/ns/modules/sa/kacho-childstage", true)
	require.NoError(t, gate.AuthorizeAccount(ctx, scene.Account))
	runner, err := kanamepg.NewResourceDecisionRunner(ctx, r.repo, r.bundle, gate)
	require.NoError(t, err)
	grantPool, _, _ := roleActorFiniteLogin(t, r)
	runner, err = runner.WithGen1PublicationExecutor(ctx, kanamepg.New(grantPool, nil))
	require.NoError(t, err)
	version := time.Now().UTC().Truncate(time.Microsecond)
	for _, child := range []struct{ id, parent string }{{removedA, parent}, {removedB, parent}, {survivor, otherParent}} {
		parentRef := "childstage_container:" + child.parent
		result, err := runner.RunResourceDecision(ctx, kaname.ResourceDecisionIntent{
			Action: kaname.ResourceDecisionRegister,
			Tuple:  outboxtypes.RelationTuple{User: parentRef, Relation: "parent", Object: "childstage_child:" + child.id},
			Mirror: outboxtypes.ResourceMirrorRow{ObjectType: "childstage_child", ObjectID: child.id,
				ParentAccountID: scene.Account, ParentProjectID: scene.Project,
				ParentChain: append([]string{parentRef}, scene.ProjectChain()...), SourceVersion: version},
		})
		resourcePublicRequireNoError(t, err)
		require.True(t, result.Changed)
	}
	enableGen1ResourceRoleReceipts(t, r)

	intent := kaname.ResourceDecisionIntent{
		Action: kaname.ResourceDecisionUnregister,
		Tuple:  outboxtypes.RelationTuple{User: "project:" + scene.Project, Relation: "project", Object: "childstage_container:" + parent},
		Mirror: outboxtypes.ResourceMirrorRow{ObjectType: "childstage_container", ObjectID: parent, SourceVersion: version.Add(time.Second)},
	}

	var selectedNames, auditKeys, remainingMirrors []string
	var roleWrites int
	readState := func() {
		t.Helper()
		require.NoError(t, r.admin.QueryRow(ctx, `
SELECT
 ARRAY(SELECT DISTINCT name FROM kaname.role_rule_selectors s CROSS JOIN LATERAL unnest(s.resource_names) name
  WHERE s.role_id=$1 AND s.live ORDER BY name),
 ARRAY(SELECT a.event_payload#>>'{unregistered_resource,id}' FROM kaname.audit_outbox a
  WHERE a.event_type='iam.role.resource_unregistered_narrowed' AND a.event_payload->>'role_id'=$1 ORDER BY 1),
 ARRAY(SELECT m.object_id FROM kaname.resource_mirror m WHERE m.object_type='childstage.child'
  AND m.object_id=ANY($2::text[]) ORDER BY m.object_id),
 (SELECT count(*) FROM kaname.resource_journal j WHERE j.resource_kind='iam_role'
  AND j.resource_id=$1 AND j.event_type='UPDATED')`, role.ID, []string{removedA, removedB, survivor}).
			Scan(&selectedNames, &auditKeys, &remainingMirrors, &roleWrites))
	}
	installReceiptLossProbe(t, r)
	_, err = r.admin.Exec(ctx, `CREATE TRIGGER zz_test_forget_unregister_role_receipt AFTER DELETE ON kaname.resource_mirror
    FOR EACH ROW EXECUTE FUNCTION kaname.test_forget_unregister_role_receipt('`+removedB+`')`)
	require.NoError(t, err)
	_, err = runner.RunResourceDecision(ctx, intent)
	require.Error(t, err)
	require.Contains(t, resourcePublicErrorDetails(err), "lacks matching earlier mirror DELETE")
	readState()
	require.Equal(t, []string{removedA, removedB, survivor}, selectedNames)
	require.Equal(t, []string{removedA, removedB, survivor}, remainingMirrors)
	require.Empty(t, auditKeys)
	require.Zero(t, roleWrites)

	_, err = r.admin.Exec(ctx, `DROP TRIGGER zz_test_forget_unregister_role_receipt ON kaname.resource_mirror`)
	require.NoError(t, err)
	result, err := runner.RunResourceDecision(ctx, intent)
	resourcePublicRequireNoError(t, err)
	require.True(t, result.Changed)
	readState()
	require.Equal(t, []string{survivor}, selectedNames)
	require.Equal(t, []string{removedA, removedB}, auditKeys)
	require.Equal(t, []string{survivor}, remainingMirrors)
	require.Equal(t, 2, roleWrites)
}
