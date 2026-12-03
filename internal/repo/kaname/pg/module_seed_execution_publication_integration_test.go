// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/modulecatalog"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/moduleseed"
	"github.com/PRO-Robotech/kaname/internal/authzsnapshot"
	"github.com/PRO-Robotech/kaname/internal/manifest"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/stretchr/testify/require"
)

func TestModuleSeedExecutionPublishedCatalogProjection(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: PostgreSQL")
	}
	fixture := newClusterParticipantFixture(t, false)
	r, owner := fixture.r, lifecycleOwner(fixture.r)
	ctx := r.ctx
	const module = "ridseed"
	const maxPublicationBytes = 8192
	catalogOnly, _, found := strings.Cut(signedSeedDelivery, "\nseed:\n")
	require.True(t, found)
	projection := []byte(catalogOnly + "\n")
	projected, err := modulecatalog.ParseCatalogPublicationDocument(module, projection, maxPublicationBytes)
	require.NoError(t, err)
	require.Nil(t, projected.Seed)

	loadDelivery := func(raw string) manifest.DeliveredDocument {
		t.Helper()
		mount := t.TempDir()
		path := filepath.Join(mount, module+".yaml")
		require.NoError(t, os.WriteFile(path, []byte(raw), 0o600))
		docs, err := manifest.LoadDeliveredDocuments(mount)
		require.NoError(t, err)
		require.Len(t, docs, 1)
		require.Equal(t, []byte(raw), docs[0].Bytes)
		return docs[0]
	}
	doc := loadDelivery(signedSeedDelivery)
	plan, err := moduleseed.CompileSignedPlan(ctx, doc)
	require.NoError(t, err)
	require.NotNil(t, plan)
	revision, ok := doc.Manifest.Revision()
	require.True(t, ok)
	projectedEdition := modulecatalog.DeclaredEdition(projected)
	require.NotNil(t, projectedEdition)
	require.Equal(t, revision, projectedEdition.Revision)
	require.NotEqual(t, projectedEdition.Digest, plan.DocumentDigest())
	projectedRows, err := modulecatalog.RowsOf(projected)
	require.NoError(t, err)
	mountedRows, err := modulecatalog.RowsOf(doc.Manifest)
	require.NoError(t, err)
	require.Equal(t, projectedRows, mountedRows)

	// Publish the catalog through the ordinary operator, then activate it as owner.
	fullContractActivate(t, r)
	baseline, err := owner.BootstrapCatalogPublication(ctx, r.bundle, nil)
	require.NoError(t, err)
	reader := kanamepg.NewCatalogRepo(r.runtime)
	active, err := reader.LoadActivePublication(ctx)
	require.NoError(t, err)
	operator, err := authzsnapshot.WithContext(fixture.ctx(), &active)
	require.NoError(t, err)
	baselineContract, err := kanamepg.NewPublishedFullWriterContract(operator, r.repo, baseline)
	require.NoError(t, err)
	writer, err := kanamepg.NewCatalogWriteRepo(r.runtime).WithFullWriterContract(baselineContract)
	require.NoError(t, err)
	catalogPlan, err := modulecatalog.PlanCatalogPublication(operator, writer, module, projection, maxPublicationBytes)
	require.NoError(t, err)
	committed, err := modulecatalog.ApplyCatalogPublication(operator, writer, module, projection, maxPublicationBytes, catalogPlan.StateToken)
	require.NoError(t, err)
	publication, err := owner.LoadPublicationAuthorityBundle(ctx)
	require.NoError(t, err)
	require.Equal(t, committed.Revision, publication.Revision)
	require.NotEqual(t, revision, publication.Revision, "module and publication revisions are distinct coordinates")
	advanced, err := owner.AdvanceNextCatalogPublication(ctx, publication)
	require.NoError(t, err)
	require.True(t, advanced)
	active, err = reader.LoadActivePublication(ctx)
	require.NoError(t, err)
	require.Equal(t, publication.Revision, active.Revision)
	pinned, err := authzsnapshot.WithContext(ctx, &active)
	require.NoError(t, err)

	assertCatalogProjection := func() {
		t.Helper()
		applied, err := reader.ReadAppliedEdition(ctx, module)
		require.NoError(t, err)
		require.Equal(t, projectedEdition, applied)
		var archived []byte
		var digest, rawDigest string
		require.NoError(t, r.admin.QueryRow(ctx, `SELECT document, digest, 'sha256:'||encode(sha256(document),'hex')
 FROM ONLY kaname.module_part_revision WHERE module=$1 AND revision=$2`, module, revision).Scan(&archived, &digest, &rawDigest))
		require.Equal(t, projection, archived)
		require.Equal(t, projectedEdition.Digest, digest)
		require.NotEqual(t, plan.RawDigest(), rawDigest)
		_, err = reader.ConfirmActivePublication(ctx, &active)
		require.NoError(t, err)
	}
	assertCatalogProjection()

	seatPool, seatName, _ := roleActorFiniteLogin(t, r)
	seat := kanamepg.New(seatPool, nil)
	require.NoError(t, owner.EnrollModuleSeedExecutor(ctx, seat, kanamepg.WriterEnrollment{
		Bundle: publication.Bundle, Full: true, Revision: publication.Revision, Digest: publication.Digest,
		Editions:    []kaname.AuthorityModuleEdition{{Module: module, Revision: revision, Digest: projectedEdition.Digest}},
		RuntimeRole: r.role, ExecutorRole: seatName,
	}))
	primaryContract, err := kanamepg.NewPublishedFullWriterContract(ctx, r.repo, publication)
	require.NoError(t, err)
	primary, err := r.repo.WithFullWriterContract(primaryContract)
	require.NoError(t, err)
	seatContract, err := kanamepg.NewPublishedFullWriterContract(ctx, seat, publication)
	require.NoError(t, err)
	seat, err = seat.WithFullWriterContract(seatContract)
	require.NoError(t, err)
	target := kanamepg.ModuleSeedApprovalTarget{Identity: publication.Bundle.Identity(), WriterContract: 2,
		PublicationRevision: publication.Revision, PublicationDigest: publication.Digest}
	executor, err := kanamepg.NewEnrolledModuleSeedExecutor(pinned, primary, seat, publication.Bundle, target)
	require.NoError(t, err)

	before := signedSeedEffectCounts(t, r)
	approval, err := owner.StageModuleSeedApproval(ctx, doc, kanamepg.ModuleSeedDelivered, target)
	require.NoError(t, err)
	require.NotEmpty(t, approval)
	storedApproval := func() string {
		t.Helper()
		var row, documentDigest, rawDigest, effectDigest string
		var documentRevision, publicationRevision int64
		require.NoError(t, r.admin.QueryRow(ctx, `SELECT to_jsonb(a)::text, document_digest, raw_digest, effect_digest,
 document_revision, publication_revision FROM ONLY kaname.authority_module_seed_approval a WHERE approval_id=$1::uuid`,
			approval).Scan(&row, &documentDigest, &rawDigest, &effectDigest, &documentRevision, &publicationRevision))
		require.Equal(t, plan.DocumentDigest(), documentDigest)
		require.Equal(t, plan.RawDigest(), rawDigest)
		require.Equal(t, plan.EffectDigest(), effectDigest)
		require.Equal(t, revision, documentRevision)
		require.Equal(t, publication.Revision, publicationRevision)
		return row
	}
	staged := storedApproval()

	catalogMismatch := loadDelivery(strings.Replace(signedSeedDelivery, "      - {name: list, from: [super_admin]}\n", "", 1))
	mismatchRevision, ok := catalogMismatch.Manifest.Revision()
	require.True(t, ok)
	require.Equal(t, revision, mismatchRevision)
	require.NotEqual(t, plan.DocumentDigest(), catalogMismatch.Manifest.Digest())
	refusedApproval, err := owner.StageModuleSeedApproval(ctx, catalogMismatch, kanamepg.ModuleSeedDelivered, target)
	require.ErrorIs(t, err, kaname.ErrSemanticIdentityUnavailable)
	require.Empty(t, refusedApproval)
	var approvals int
	require.NoError(t, r.admin.QueryRow(ctx, `SELECT count(*) FROM ONLY kaname.authority_module_seed_approval
 WHERE module=$1`, module).Scan(&approvals))
	require.Equal(t, 1, approvals, "a matching revision cannot approve a different catalog projection")
	require.Equal(t, staged, storedApproval())

	sibling, err := moduleseed.CompileSignedPlan(ctx, loadDelivery(signedSeedDelivery+"\n"))
	require.NoError(t, err)
	require.NotNil(t, sibling)
	require.Equal(t, plan.DocumentDigest(), sibling.DocumentDigest())
	require.Equal(t, plan.EffectDigest(), sibling.EffectDigest())
	require.NotEqual(t, plan.RawDigest(), sibling.RawDigest())
	refused, err := executor.Apply(pinned, sibling, kanamepg.ModuleSeedDelivered, &revision)
	require.ErrorIs(t, err, kaname.ErrSemanticIdentityUnavailable)
	require.ErrorContains(t, err, "no owner approval for this exact module seed document and effect plan")
	require.Equal(t, kanamepg.ModuleSeedExecutionResult{}, refused)
	require.Equal(t, before, signedSeedEffectCounts(t, r), "staging and refusal leave business rows untouched")

	first, err := executor.Apply(pinned, plan, kanamepg.ModuleSeedDelivered, &revision)
	require.NoError(t, err)
	require.Equal(t, kanamepg.ModuleSeedExecutionResult{ApprovalID: approval, Report: moduleseed.Report{
		Module: module, DeclaredAccounts: 1, DeclaredGroups: 1, DeclaredJoins: 1, DeclaredGrants: 1,
		WrittenAccounts: 1, WrittenGroups: 1, WrittenJoins: 1, WrittenGrants: 1,
	}}, first)
	requireSignedSeedEffects(t, r)
	after := signedSeedEffectCounts(t, r)

	replay, err := executor.Apply(pinned, plan, kanamepg.ModuleSeedDelivered, &revision)
	require.NoError(t, err)
	require.Equal(t, kanamepg.ModuleSeedExecutionResult{ApprovalID: approval, Report: plan.Report()}, replay)
	require.Equal(t, after, signedSeedEffectCounts(t, r), "replay preserves row and journal counts")
	requireSignedSeedEffects(t, r)
	require.Equal(t, staged, storedApproval())
	assertCatalogProjection()
}
