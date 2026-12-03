// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	bindingapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/modulecatalog"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/moduleroles"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/moduleseed"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	"github.com/PRO-Robotech/kaname/internal/manifest"
	"github.com/PRO-Robotech/kaname/internal/manifest/roleexport"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/testsupport/registrationscene"
	"github.com/PRO-Robotech/kaname/internal/testsupport/registrationwriterfixture"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func TestModuleSeedExecutionRoleReplayPreservesBindingProjection(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: PostgreSQL")
	}
	const delivery = `apiVersion: iam/v1
module: ridreplay
revision: 1
resources:
  - name: objects
    objectType: ridreplay_object
    parents: [project]
    producer: derived
    verbs:
      - {name: get, from: [super_admin]}
      - {name: list, from: [super_admin]}
roles:
  - id: ridreplay.reader
    description: Read replay fixture objects
    tier: {tierType: iam.cluster, tierId: cluster_root}
    rules:
      - {module: ridreplay, resources: [objects], classes: [get, list]}
seed:
  groups:
    - {account: system, name: ridreplay-readers, description: Replay fixture readers}
  accessBindings:
    - subjects: [{type: group, name: ridreplay-readers}]
      roleId: ridreplay.reader
      scopeType: iam.cluster
      scopeId: cluster_root
      target: allInScope
`
	r, owner := writerProtocolRigBeforePreparation(t)
	ctx := r.ctx
	mount := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(mount, "ridreplay.yaml"), []byte(delivery), 0o600))
	docs, err := manifest.LoadDeliveredDocuments(mount)
	require.NoError(t, err)
	require.Len(t, docs, 1)
	doc := docs[0]
	plan, err := moduleseed.CompileSignedPlan(ctx, doc)
	require.NoError(t, err)
	require.NotNil(t, plan)
	revision, versioned := doc.Manifest.Revision()
	require.True(t, versioned)
	_, err = modulecatalog.NewApplier(kanamepg.NewCatalogWriteRepo(r.admin)).Apply(ctx, doc.Manifest)
	require.NoError(t, err)
	r.bundle = catalogAtomicBundle(t, r, doc.Manifest)
	edition := kaname.AuthorityModuleEdition{Module: plan.Module(), Revision: revision, Digest: plan.DocumentDigest()}

	project := seedMetadataActualProject(t, r, "seed-replay-target")
	scene := registrationscene.Scene{Project: string(project.ID), Account: r.a}
	const modelType, objectID = "ridreplay_object", "seed-replay-object"
	registrar := newRegisterUCWired(r.admin).WithRegistrationAuthority(registrationwriterfixture.Authority{Module: plan.Module()})
	require.NoError(t, registrar.Register(ctx, &iamv1.RegisterResourceRequest{
		SubjectId: "project:" + scene.Project, Relation: "project", Object: modelType + ":" + objectID,
		ParentProjectId: scene.Project, ParentAccountId: scene.Account, ParentChain: scene.ProjectChain(),
		SourceVersion: timestamppb.New(time.Now()),
	}))

	require.NoError(t, owner.StageAuthorityBundle(ctx, r.bundle, edition))
	target := kanamepg.ModuleSeedApprovalTarget{Identity: r.bundle.Identity(), WriterContract: 1}
	approval, err := owner.StageModuleSeedApproval(ctx, doc, kanamepg.ModuleSeedDelivered, target)
	require.NoError(t, err)
	role := installModuleSeedReplayRole(t, r, doc.Manifest)
	seatPool, seatName, _ := roleActorFiniteLogin(t, r)
	seat := kanamepg.New(seatPool, nil)
	require.NoError(t, owner.EnrollModuleSeedExecutor(ctx, seat, kanamepg.WriterEnrollment{
		Bundle: r.bundle, Editions: []kaname.AuthorityModuleEdition{edition}, RuntimeRole: r.role, ExecutorRole: seatName,
	}))
	executor, err := kanamepg.NewEnrolledModuleSeedExecutor(ctx, r.repo, seat, r.bundle, target)
	require.NoError(t, err)
	first, err := executor.Apply(ctx, plan, kanamepg.ModuleSeedDelivered, &revision)
	require.NoError(t, err)
	require.Equal(t, kanamepg.ModuleSeedExecutionResult{ApprovalID: approval, Report: moduleseed.Report{
		Module: plan.Module(), DeclaredGroups: 1, DeclaredGrants: 1, WrittenGroups: 1, WrittenGrants: 1,
	}}, first)

	var binding domain.AccessBindingID
	var groupID string
	require.NoError(t, r.admin.QueryRow(ctx, `SELECT b.id,g.id FROM ONLY kaname.access_bindings b
 JOIN ONLY kaname.groups g ON g.id=b.subject_id WHERE b.role_id=$1 AND b.subject_type='group'
 AND b.status='ACTIVE' AND b.is_system AND b.deletion_protection`, role.ID).Scan(&binding, &groupID))
	// The existing role-tuple producer owns the binding-level lineage edge.
	w, err := owner.InstallationAuthorityWriter(ctx, kaname.AuthorityBinding)
	require.NoError(t, err)
	defer policyFixtureRollback(w)
	require.NoError(t, bindingapp.NewRoleTupleReconciler().ReconcileRoleTuples(ctx, w, role.ID, role))
	require.NoError(t, w.Commit(ctx))
	require.NoError(t, owner.ActivateAuthorityBundle(ctx, r.bundle, edition))
	// The protected participant writes the target member and its per-object claims.
	require.NoError(t, bindingStageEngine(t, r, nil).ReconcileBinding(ctx, binding))
	var lineage, member bool
	var memberClaims, foldedFacts []string
	require.NoError(t, r.admin.QueryRow(ctx, `SELECT
 EXISTS(SELECT FROM ONLY kaname.access_binding_emitted_tuples WHERE binding_id=$1 AND source='binding'
  AND (member_object_type,member_object_id,fga_user,relation,object)=('','','cluster:cluster_root','cluster','iam_access_binding:'||$1)),
 EXISTS(SELECT FROM ONLY kaname.access_binding_target_members WHERE binding_id=$1 AND role_id=$2
  AND object_type='ridreplay.objects' AND object_id=$3 AND verification_status='ACTIVE'),
 ARRAY(SELECT t.relation FROM ONLY kaname.access_binding_emitted_tuples t
  WHERE t.binding_id=$1 AND t.source='member' AND t.member_object_type='ridreplay.objects' AND t.member_object_id=$3
  AND t.fga_user=$5 AND t.object=$4||':'||$3 ORDER BY t.relation COLLATE "C"),
 ARRAY(SELECT f.relation FROM ONLY kaname.relation_fact f WHERE (f.object_type,f.object_id,f.subject)=($4,$3,$5)
  AND f.condition_name='' AND f.condition_params='{}'::jsonb ORDER BY f.relation COLLATE "C")`,
		binding, role.ID, objectID, modelType, domain.FGASubjectRef(string(domain.SubjectTypeGroup), groupID)).
		Scan(&lineage, &member, &memberClaims, &foldedFacts))
	require.True(t, lineage, "binding-level lineage belongs to the existing protected binding")
	require.True(t, member, "ordinary reconciliation materialized the matching object")
	require.Equal(t, []string{"v_get", "v_list", "viewer"}, memberClaims, "per-object claims belong to the same binding and group")
	// The journal fold stores the viewer tier. The per-verb claims come from the binding's role projection.
	require.Equal(t, []string{"viewer"}, foldedFacts, "the member's viewer claim folds to a direct fact")

	counts := signedSeedEffectCounts(t, r)
	before := moduleSeedRoleReplayRows(t, r, binding, modelType, objectID)
	replay, err := executor.Apply(ctx, plan, kanamepg.ModuleSeedDelivered, &revision)
	require.NoError(t, err)
	require.Equal(t, kanamepg.ModuleSeedExecutionResult{ApprovalID: approval, Report: plan.Report()}, replay)
	require.Equal(t, counts, signedSeedEffectCounts(t, r), "replay creates no business or journal rows")
	require.Equal(t, before, moduleSeedRoleReplayRows(t, r, binding, modelType, objectID), "replay preserves row versions and projection")
}

func installModuleSeedReplayRole(t *testing.T, r protocolRig, m *manifest.Manifest) domain.Role {
	t.Helper()
	registry, err := seed.LoadPermissionRegistry(r.ctx, slog.New(slog.DiscardHandler))
	require.NoError(t, err)
	var entries []roleexport.CatalogEntry
	for _, p := range registry.All() {
		entries = append(entries, roleexport.CatalogEntry{FQN: p.FQN, RequiredRelation: p.RequiredRelation, ScopeObjectType: p.ScopeExtractor.ObjectType})
	}
	actions, _ := roleexport.Attribute(entries)
	rights, err := moduleroles.NewRightsExport(rolePolicyCatalog(t, r).Facts(), actions)
	require.NoError(t, err)
	roles, skipped, err := moduleroles.CompileClusterRoles(m, m.Module, rights)
	require.NoError(t, err)
	require.Zero(t, skipped)
	require.Len(t, roles, 1)
	w, err := lifecycleOwner(r).InstallationAuthorityWriter(r.ctx, kaname.AuthorityRole)
	require.NoError(t, err)
	defer policyFixtureRollback(w)
	role, changed, err := w.RolesW().UpsertSystemRole(r.ctx, roles[0])
	require.NoError(t, err)
	require.True(t, changed)
	require.NoError(t, w.RolesW().ReplaceRuleRefs(r.ctx, role.ID, domain.RuleRefsOf(role.Rules)))
	projector, ok := w.RolesW().(interface {
		CompleteModuleSeedRoleProjection(context.Context, domain.Role, *granteffect.Bundle) error
	})
	require.True(t, ok)
	require.NoError(t, projector.CompleteModuleSeedRoleProjection(r.ctx, role, r.bundle))
	require.NoError(t, w.Commit(r.ctx))
	return role
}

func moduleSeedRoleReplayRows(t *testing.T, r protocolRig, binding domain.AccessBindingID, modelType, objectID string) string {
	t.Helper()
	var snapshot string
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT jsonb_build_array(
 (SELECT jsonb_build_array(b.xmin::text,to_jsonb(b)) FROM ONLY kaname.access_bindings b WHERE b.id=$1),
 (SELECT jsonb_agg(jsonb_build_array(s.xmin::text,to_jsonb(s)) ORDER BY s.ordinal)
  FROM ONLY kaname.access_binding_subjects s WHERE s.binding_id=$1),
 (SELECT jsonb_agg(jsonb_build_array(m.xmin::text,to_jsonb(m)) ORDER BY m.object_type,m.object_id,m.rule_fp)
  FROM ONLY kaname.access_binding_target_members m WHERE m.binding_id=$1),
 (SELECT jsonb_agg(jsonb_build_array(l.xmin::text,to_jsonb(l)) ORDER BY to_jsonb(l)::text)
  FROM ONLY kaname.access_binding_emitted_tuples l WHERE l.binding_id=$1),
 (SELECT jsonb_agg(jsonb_build_array(f.xmin::text,to_jsonb(f)) ORDER BY to_jsonb(f)::text)
  FROM ONLY kaname.relation_fact f WHERE (f.object_type,f.object_id) IN (('iam_access_binding',$1),($2,$3))))::text`,
		binding, modelType, objectID).Scan(&snapshot))
	return snapshot
}
