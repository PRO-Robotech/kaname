// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/modulecatalog"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/moduleseed"
	"github.com/PRO-Robotech/kaname/internal/grantcoverage"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	"github.com/PRO-Robotech/kaname/internal/manifest"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/servicemanifest"
	"github.com/PRO-Robotech/kaname/internal/testsupport/installruntime"
	"github.com/stretchr/testify/require"
)

func (f *installationNativeWorld) prepareDeliveryMount(t *testing.T, input installruntime.RIDDeliveryFixture, reverse bool) string {
	t.Helper()
	root, err := os.MkdirTemp(f.session.Root, "rid-delivery-")
	require.NoError(t, err)
	dir := filepath.Join(root, "manifests")
	_, err = input.Write(dir, reverse)
	require.NoError(t, err)
	f.prepareMountedDelivery(t, dir)
	return dir
}

func (f *installationNativeWorld) prepareMountedDelivery(t *testing.T, dir string) {
	t.Helper()
	if f.protectedAuthority != nil {
		f.protectedAuthority.prepareDelivery(t, f, dir)
	}
}

// The catalog trigger closes the prior identity at commit. Reuse its actual
// admitted writer so every delivered catalog fragment uses that same commit.
type ridDeliveryCatalogTx struct{ writer modulecatalog.CatalogWriter }

func (s ridDeliveryCatalogTx) RunInWriteTx(ctx context.Context, fn func(context.Context, modulecatalog.CatalogWriter) error) error {
	return fn(ctx, s.writer)
}

func (a *nativeRIDProtectedAuthority) prepareDelivery(t *testing.T, f *installationNativeWorld, dir string) {
	t.Helper()
	ctx := f.given.ctx
	docs, err := manifest.LoadDeliveredDocuments(dir)
	require.NoError(t, err)
	require.NotEmpty(t, docs)
	own, err := servicemanifest.Load()
	require.NoError(t, err)
	delivered := make([]*manifest.Manifest, 0, len(docs))
	for _, doc := range docs {
		delivered = append(delivered, doc.Manifest)
	}
	require.NoError(t, moduleseed.Preflight(own, delivered))
	prepared, err := prepareComposedModel(quietLogger(), delivered)
	require.NoError(t, err)
	pool := nativeAccessLabelLoginPool(t, f, a.runtime)
	defer pool.Close()
	repo := kanamepg.New(pool, nil)
	require.NoError(t, repo.ValidateAuthorityRuntime(ctx))
	target := kanamepg.ModuleSeedApprovalTarget{WriterContract: 1}
	seedProfile, actionSuffix := "--gen1", ""
	if a.fullDelivery {
		target.WriterContract = 2
		seedProfile, actionSuffix = "--full", "-full"
	}
	var activeContract int
	require.NoError(t, f.given.pool.QueryRow(ctx, `SELECT required_contract
		FROM kaname.authority_writer_contract WHERE singleton`).Scan(&activeContract))
	require.Contains(t, []int{1, target.WriterContract}, activeContract)
	catalogWriter := kanamepg.NewCatalogWriteRepo(pool)
	if activeContract == 2 {
		current := a.activeFullModel
		require.NotNil(t, current, "the active FULL model must be known before applying a delivery")
		installed, loadErr := repo.LoadAuthorityBundle(ctx, current.text, current.report.KeyTerms...)
		require.NoError(t, loadErr)
		contract, contractErr := kanamepg.NewFullWriterContract(ctx, repo, installed)
		require.NoError(t, contractErr)
		catalogWriter, err = catalogWriter.WithFullWriterContract(contract)
		require.NoError(t, err)
	}
	var census modulecatalog.Census
	require.NoError(t, catalogWriter.RunInWriteTx(ctx, func(ctx context.Context, writer modulecatalog.CatalogWriter) error {
		var err error
		census, err = modulecatalog.NewApplier(ridDeliveryCatalogTx{writer}).ApplyAll(ctx, delivered)
		if err == nil && census.Applied != len(delivered) {
			return fmt.Errorf("catalog did not apply every exact selected document")
		}
		return err
	}), "apply all delivered catalog fragments through one production writer commit")
	rid08Write(t, filepath.Dir(dir), "protected-owner-catalog", census)
	rows, err := kanamepg.NewCatalogRepo(pool).ReadCatalogHalves(ctx)
	require.NoError(t, err)
	bundle, err := granteffect.NewBundle(ctx, prepared.text, rows, granteffect.ProjectorVersion, prepared.report.KeyTerms...)
	require.NoError(t, err)
	target.Identity = bundle.Identity()
	var phase string
	var prior grantcoverage.Identity
	require.NoError(t, f.given.pool.QueryRow(ctx, `SELECT phase,model_id,catalog_id,projector_version
		FROM kaname.authority_semantic_identity WHERE singleton`).Scan(&phase, &prior.ModelID, &prior.CatalogID, &prior.ProjectorVersion))
	require.Contains(t, []string{"active", "transition"}, phase)
	source := []string{"--manifest-dir", dir}
	if phase == "active" && (prior != target.Identity || activeContract != target.WriterContract) {
		// A model-only change or contract promotion can leave the catalog unchanged.
		a.runOwner(t, f, "close")
		phase = "transition"
	}
	if phase == "transition" {
		a.runOwner(t, f, "stage"+actionSuffix, source...)
		a.runOwner(t, f, "activate"+actionSuffix, source...)
	}
	a.runOwner(t, f, "verify"+actionSuffix, source...)
	if a.fullDelivery {
		a.activeFullModel = &prepared
	}
	args := append([]string{seedProfile}, source...)
	if a.moduleSeedExecutor != target {
		a.runOwner(t, f, "enroll-module-seed", a.enrollmentArgs(args...)...)
		a.moduleSeedExecutor = target
	}
	approved := a.runOwner(t, f, "stage-module-seed", args...)
	image := manifest.DeliveredDocument{Manifest: own, Bytes: servicemanifest.Raw()}
	requireRIDDeliveredSeedApprovals(t, target, approved, append([]manifest.DeliveredDocument{image}, docs...))
}

func requireRIDDeliveredSeedApprovals(t *testing.T, target kanamepg.ModuleSeedApprovalTarget, raw []byte, docs []manifest.DeliveredDocument) {
	t.Helper()
	decoder := json.NewDecoder(bytes.NewReader(raw))
	for i, doc := range docs {
		var receipt struct {
			Action, Status, Module, Selection string
			Identity                          grantcoverage.Identity
			ApprovalID                        string `json:"approval_id"`
			DocumentDigest                    string `json:"document_digest"`
			RawDigest                         string `json:"raw_digest"`
			WriterContract                    int    `json:"writer_contract"`
		}
		require.NoError(t, decoder.Decode(&receipt))
		selection := kanamepg.ModuleSeedDelivered
		if i == 0 {
			selection = kanamepg.ModuleSeedImageOwn
		}
		require.Equal(t, "stage-module-seed", receipt.Action)
		require.Equal(t, doc.Manifest.Module, receipt.Module)
		require.Equal(t, string(selection), receipt.Selection)
		require.Equal(t, target.Identity, receipt.Identity)
		require.Equal(t, target.WriterContract, receipt.WriterContract)
		require.Equal(t, doc.Manifest.Digest(), receipt.DocumentDigest)
		require.Equal(t, fmt.Sprintf("sha256:%x", sha256.Sum256(doc.Bytes)), receipt.RawDigest)
		if doc.Manifest.Seed == nil {
			require.Equal(t, "seed-absent", receipt.Status)
			require.Empty(t, receipt.ApprovalID)
		} else {
			require.Equal(t, "staged", receipt.Status)
			require.NotEmpty(t, receipt.ApprovalID)
		}
	}
	require.ErrorIs(t, decoder.Decode(new(json.RawMessage)), io.EOF)
}
