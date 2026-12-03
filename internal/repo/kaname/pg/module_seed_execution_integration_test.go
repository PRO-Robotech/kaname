// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/modulecatalog"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/moduleseed"
	"github.com/PRO-Robotech/kaname/internal/manifest"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/stretchr/testify/require"
)

const signedSeedDelivery = `apiVersion: iam/v1
module: ridseed
revision: 1
resources:
  - name: objects
    objectType: ridseed_object
    parents: [project]
    producer: derived
    verbs:
      - {name: get, from: [super_admin]}
      - {name: list, from: [super_admin]}
seed:
  serviceAccounts:
    - {account: system, name: svc-ridseed, description: Signed module relation producer}
  groups:
    - {account: system, name: ridseed-writers, description: Signed module relation writers}
  joins:
    - serviceAccount: {account: system, name: svc-ridseed}
      group: {account: system, name: ridseed-writers}
      why: The module publishes its object relations through this group
  accessBindings:
    - subjects: [{type: group, name: ridseed-writers}]
      grantedRelation: fga_writer
      scopeType: iam.cluster
      scopeId: cluster_root
      target: allInScope
`

func TestModuleSeedExecutionGen1ApprovedDelivery(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: PostgreSQL")
	}
	r, owner := writerProtocolRigBeforePreparation(t)
	path := filepath.Join(t.TempDir(), "ridseed.yaml")
	loadDelivery := func(raw string) manifest.DeliveredDocument {
		t.Helper()
		require.NoError(t, os.WriteFile(path, []byte(raw), 0o600))
		docs, err := manifest.LoadDeliveredDocuments(filepath.Dir(path))
		require.NoError(t, err)
		require.Len(t, docs, 1)
		require.Equal(t, []byte(raw), docs[0].Bytes)
		return docs[0]
	}
	doc := loadDelivery(signedSeedDelivery)
	revision, ok := doc.Manifest.Revision()
	require.True(t, ok)
	plan, err := moduleseed.CompileSignedPlan(r.ctx, doc)
	require.NoError(t, err)
	require.NotNil(t, plan)

	_, err = modulecatalog.NewApplier(kanamepg.NewCatalogWriteRepo(r.admin)).Apply(r.ctx, doc.Manifest)
	require.NoError(t, err)
	bundle := catalogAtomicBundle(t, r, doc.Manifest)
	edition := kaname.AuthorityModuleEdition{Module: doc.Manifest.Module, Revision: revision, Digest: doc.Manifest.Digest()}
	require.NoError(t, owner.StageAuthorityBundle(r.ctx, bundle, edition))
	require.NoError(t, owner.ActivateAuthorityBundle(r.ctx, bundle, edition))
	seatPool, seatName, _ := roleActorFiniteLogin(t, r)
	seat := kanamepg.New(seatPool, nil)
	require.NoError(t, owner.EnrollModuleSeedExecutor(r.ctx, seat, kanamepg.WriterEnrollment{
		Bundle: bundle, Editions: []kaname.AuthorityModuleEdition{edition}, RuntimeRole: r.role, ExecutorRole: seatName,
	}))
	target := kanamepg.ModuleSeedApprovalTarget{Identity: bundle.Identity(), WriterContract: 1}
	executor, err := kanamepg.NewEnrolledModuleSeedExecutor(r.ctx, r.repo, seat, bundle, target)
	require.NoError(t, err)

	// Owner setup installs catalog and approval metadata. All seed effects come from Apply on the executor LOGIN.
	before := signedSeedEffectCounts(t, r)
	approval, err := owner.StageModuleSeedApproval(r.ctx, doc, kanamepg.ModuleSeedDelivered, target)
	require.NoError(t, err)
	require.NotEmpty(t, approval)
	var storedRawDigest string
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT raw_digest FROM ONLY kaname.authority_module_seed_approval
 WHERE approval_id::text=$1 AND module=$2 AND document_revision=$3`, approval, plan.Module(), revision).Scan(&storedRawDigest))
	require.Equal(t, plan.RawDigest(), storedRawDigest)

	// The mounted sibling has the same installed edition and actions. Its bytes require a separate approval.
	sibling, err := moduleseed.CompileSignedPlan(r.ctx, loadDelivery(signedSeedDelivery+"\n"))
	require.NoError(t, err)
	require.NotNil(t, sibling)
	require.Equal(t, plan.DocumentDigest(), sibling.DocumentDigest())
	require.Equal(t, plan.EffectDigest(), sibling.EffectDigest())
	require.NotEqual(t, plan.RawDigest(), sibling.RawDigest())
	refused, err := executor.Apply(r.ctx, sibling, kanamepg.ModuleSeedDelivered, &revision)
	require.ErrorIs(t, err, kaname.ErrSemanticIdentityUnavailable)
	require.ErrorContains(t, err, "no owner approval for this exact module seed document and effect plan")
	require.Equal(t, kanamepg.ModuleSeedExecutionResult{}, refused)

	_, err = r.runtime.Exec(r.ctx, `SELECT kaname.authority_module_seed_execute_v1(
 $1::text,$2::text,$3::bigint,$4::text,$5::text,$6::text,$7::bytea,$8::integer,$9::text,$10::text,$11::text,$12::bigint,$13::text)`,
		plan.Module(), string(kanamepg.ModuleSeedDelivered), revision, plan.DocumentDigest(), plan.RawDigest(),
		plan.EffectDigest(), plan.ActionsJSON(), target.WriterContract, target.ModelID, target.CatalogID, target.ProjectorVersion,
		target.PublicationRevision, target.PublicationDigest)
	requireAccessDefinitionSQLState(t, err, "42501")
	require.Equal(t, before, signedSeedEffectCounts(t, r), "approval and refused applications leave business rows untouched")

	first, err := executor.Apply(r.ctx, plan, kanamepg.ModuleSeedDelivered, &revision)
	require.NoError(t, err)
	require.Equal(t, kanamepg.ModuleSeedExecutionResult{ApprovalID: approval, Report: moduleseed.Report{
		Module: "ridseed", DeclaredAccounts: 1, DeclaredGroups: 1, DeclaredJoins: 1, DeclaredGrants: 1,
		WrittenAccounts: 1, WrittenGroups: 1, WrittenJoins: 1, WrittenGrants: 1,
	}}, first)
	requireSignedSeedEffects(t, r)
	after := signedSeedEffectCounts(t, r)

	replay, err := executor.Apply(r.ctx, plan, kanamepg.ModuleSeedDelivered, &revision)
	require.NoError(t, err)
	require.Equal(t, kanamepg.ModuleSeedExecutionResult{ApprovalID: approval, Report: plan.Report()}, replay)
	require.Equal(t, after, signedSeedEffectCounts(t, r), "replay preserves row and journal counts")
	requireSignedSeedEffects(t, r)
}

func signedSeedEffectCounts(t *testing.T, r protocolRig) string {
	t.Helper()
	var counts string
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT json_build_array(
 (SELECT count(*) FROM kaname.service_accounts), (SELECT count(*) FROM kaname.groups),
 (SELECT count(*) FROM kaname.group_members), (SELECT count(*) FROM kaname.access_bindings),
 (SELECT count(*) FROM kaname.access_binding_subjects), (SELECT count(*) FROM kaname.access_binding_emitted_tuples),
 (SELECT count(*) FROM kaname.relation_fact), (SELECT count(*) FROM kaname.resource_journal),
 (SELECT count(*) FROM kaname.fga_outbox), (SELECT count(*) FROM kaname.project_resource_quotas))::text`).Scan(&counts))
	return counts
}

func requireSignedSeedEffects(t *testing.T, r protocolRig) {
	t.Helper()
	var rows, membership, membershipFact, directFact, recipient, emitted, serviceJournal, groupJournal, membershipJournal, grantJournal int
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT
 count(*) OVER (),
 (SELECT count(*) FROM kaname.group_members m WHERE m.group_id=g.id AND m.member_type='service_account' AND m.member_id=s.id),
 (SELECT count(*) FROM kaname.relation_fact f WHERE (f.object_type,f.object_id,f.relation,f.subject)=
   ('group',g.id,'member','service_account:'||s.id) AND f.condition_name='' AND f.condition_params='{}'::jsonb),
 (SELECT count(*) FROM kaname.relation_fact f WHERE (f.object_type,f.object_id,f.relation,f.subject)=
   ('cluster','cluster_root','fga_writer','group:'||g.id||'#member') AND f.condition_name='' AND f.condition_params='{}'::jsonb),
 (SELECT count(*) FROM kaname.access_binding_subjects c WHERE c.binding_id=b.id AND c.subject_type='group' AND c.subject_id=g.id),
 (SELECT count(*) FROM kaname.access_binding_emitted_tuples x WHERE x.binding_id=b.id AND x.fga_user='group:'||g.id||'#member'
   AND x.relation='fga_writer' AND x.object='cluster:cluster_root' AND x.source='binding'),
 (SELECT count(*) FROM kaname.resource_journal j WHERE j.resource_kind='iam_service_account'
   AND j.resource_id=s.id AND j.event_type='CREATED' AND j.payload->>'id'=s.id),
 (SELECT count(*) FROM kaname.resource_journal j WHERE j.resource_kind='iam_group'
   AND j.resource_id=g.id AND j.event_type='CREATED' AND j.payload->>'id'=g.id),
 (SELECT count(*) FROM kaname.resource_journal j WHERE j.resource_kind='iam_group'
   AND j.resource_id=g.id AND j.event_type='UPDATED' AND j.payload->>'id'=g.id),
 (SELECT count(DISTINCT j.event_type) FROM kaname.resource_journal j WHERE j.resource_kind='iam_access_binding'
   AND j.resource_id=b.id AND j.event_type IN ('CREATED','UPDATED') AND j.payload->>'id'=b.id)
 FROM kaname.accounts a JOIN kaname.service_accounts s ON s.account_id=a.id
 JOIN kaname.groups g ON g.account_id=a.id
 JOIN kaname.access_bindings b ON b.subject_type='group' AND b.subject_id=g.id
 WHERE a.name IN ('system','kacho-system') AND s.name='svc-ridseed' AND s.enabled
   AND s.description='Signed module relation producer' AND g.name='ridseed-writers'
   AND g.description='Signed module relation writers' AND b.resource_type='cluster' AND b.resource_id='cluster_root'
   AND b.granted_relation='fga_writer' AND b.role_id IS NULL AND b.status='ACTIVE' AND b.revoked_at IS NULL
   AND b.is_system AND b.deletion_protection`).Scan(&rows, &membership, &membershipFact, &directFact, &recipient, &emitted,
		&serviceJournal, &groupJournal, &membershipJournal, &grantJournal))
	require.Equal(t, [10]int{1, 1, 1, 1, 1, 1, 1, 1, 1, 2}, [10]int{rows, membership, membershipFact, directFact, recipient,
		emitted, serviceJournal, groupJournal, membershipJournal, grantJournal})
}
