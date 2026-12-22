// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/config"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/modulecatalog"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/moduleseed"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/authzcascade"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	"github.com/PRO-Robotech/kaname/internal/manifest"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/personmarks"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	"github.com/PRO-Robotech/kaname/internal/servicemanifest"
	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const fullInstallationOwnerWait = 2 * time.Minute

type initialFullInstallation struct {
	model          preparedModel
	anchor         seed.Anchor
	manifests      []*manifest.Manifest
	documents      []manifest.DeliveredDocument
	catalog        []byte
	editionChanges bool
	creator        string
	clientID       string
	keyID          string
	deadline       time.Time
}

func prepareInitialFullInstallation(ctx context.Context, pool *pgxpool.Pool, repo *kanamepg.Repository, logger *slog.Logger,
	model preparedModel, anchor seed.Anchor, manifests []*manifest.Manifest, documents []manifest.DeliveredDocument,
) (context.Context, *fullStartupProfile, error) {
	// A matching model and parity anchor can still conceal changes to row
	// forms. Project the real applier's live and retired catalog before choosing
	// between ordinary startup and the first-delivery handoff.
	reader := kanamepg.NewCatalogRepo(pool)
	halves, err := reader.ReadCatalogHalves(ctx)
	if err != nil {
		return ctx, nil, err
	}
	projected := modulecatalog.NewCatalogState(halves.Live, halves.Retired)
	current, err := projected.CanonicalJSON()
	if err != nil {
		return ctx, nil, err
	}
	var editionChanges bool
	for _, m := range manifests {
		installed, err := reader.ReadAppliedEdition(ctx, m.Module)
		if err != nil {
			return ctx, nil, err
		}
		outcome := modulecatalog.JudgeRevision(installed, modulecatalog.DeclaredEdition(m))
		if outcome.Refused() {
			// The signed applier leaves these rows intact and records the
			// refusal in its ordinary startup census.
			continue
		}
		declared, err := modulecatalog.RowsOf(m)
		if err != nil {
			return ctx, nil, err
		}
		projected = projected.AfterApplying(declared)
		editionChanges = editionChanges || outcome.Writes()
	}
	target, err := projected.CanonicalJSON()
	if err != nil {
		return ctx, nil, err
	}
	if !editionChanges && bytes.Equal(current, target) {
		return ctx, nil, nil
	}
	// Built-in modules can be present before delivery. A retired or previously
	// applied edition of a selected module cannot enter this first-delivery path.
	modules := make([]string, 0, len(manifests))
	for _, m := range manifests {
		modules = append(modules, m.Module)
	}
	var alreadyDelivered bool
	if err := pool.QueryRow(ctx, `SELECT EXISTS (
 SELECT FROM ONLY kaname.catalog_module WHERE module=ANY($1::text[])
 AND (NOT live OR applied_revision IS NOT NULL OR applied_digest IS NOT NULL)
)`, modules).Scan(&alreadyDelivered); err != nil {
		return ctx, nil, err
	}
	if alreadyDelivered {
		return ctx, nil, kaname.ErrSemanticIdentityUnavailable
	}
	stockModel, err := prepareComposedModel(logger, nil)
	if err != nil {
		return ctx, nil, err
	}
	stockCtx, stock, err := loadStaticFullStartup(ctx, pool, repo, stockModel, seed.ImageAnchor())
	if err != nil {
		return ctx, nil, err
	}
	if !bytes.Equal(stock.bundle.CanonicalCatalog(), current) {
		return ctx, nil, kaname.ErrSemanticIdentityUnavailable
	}
	stock.initialDelivery = &initialFullInstallation{
		model: model, anchor: anchor, manifests: manifests, documents: documents, catalog: target, editionChanges: editionChanges,
	}
	return stockCtx, stock, nil
}

func confirmInitialFullInstallationEditions(ctx context.Context, reader *kanamepg.CatalogRepo, manifests []*manifest.Manifest) error {
	for _, m := range manifests {
		installed, err := reader.ReadAppliedEdition(ctx, m.Module)
		if err != nil {
			return err
		}
		outcome := modulecatalog.JudgeRevision(installed, modulecatalog.DeclaredEdition(m))
		if outcome != modulecatalog.RevisionRepeat && outcome != modulecatalog.RevisionUndeclaredOverUnapplied {
			return kaname.ErrSemanticIdentityUnavailable
		}
	}
	return nil
}

func completeInitialFullInstallation(ctx context.Context, cfg config.Config, pool *pgxpool.Pool, logger *slog.Logger,
	stock *fullStartupProfile, dependencies installationServeDependencies,
) (context.Context, *fullStartupProfile, error) {
	initial := stock.initialDelivery
	own, err := loadOwnManifest(logger)
	if err != nil {
		return ctx, nil, err
	}
	if err := moduleseed.Preflight(own, initial.manifests); err != nil {
		return ctx, nil, err
	}
	if err := validateInstallationInput(cfg.ModuleSeedInstaller); err != nil {
		return ctx, nil, failInstallation(logger, "input", "tenantAccountId", "", "", 0, err)
	}
	keystore, signer, err := buildTokenSigning(ctx, pool, cfg, logger)
	if err != nil {
		return ctx, nil, fmt.Errorf("shared issuance preparation: %w", err)
	}
	reader, err := preparePresentedReader(pool, cfg, keystore, logger)
	if err != nil {
		return ctx, nil, err
	}
	authn, err := prepareInstallationAuthentication(pool, cfg, signer, reader, logger)
	if err != nil {
		return ctx, nil, failInstallation(logger, "input", "credentialFile", "", "", 0, err)
	}
	authn.observeCredential = dependencies.observeCredential
	authn.observeMaterial("")
	verified, err := authn.Authenticate(ctx)
	if err != nil {
		return ctx, nil, failInstallation(logger, "authentication", "", "", "", 0, err)
	}
	var relations authzguard.RelationChecker = authzcascade.WrapAdmitted(relverdict.NewPreparedAsker(pool, stock.model.plans), personmarks.New(pool))
	if dependencies.decorateInstallationRelations != nil {
		relations = dependencies.decorateInstallationRelations(relations)
	}
	if err := authzguard.RequireClusterAdmin(verified, relations); err != nil {
		return ctx, nil, failInstallation(logger, "preflight-authority", "moduleSeedInstaller.credentialFile", "", "", 0, err)
	}
	if account := installationTarget(cfg.ModuleSeedInstaller); account != "" {
		if _, _, err := kanamepg.NewInstallationReader(pool).InstallationAccounts(ctx, account, 256); err != nil {
			return ctx, nil, failInstallation(logger, "input", "tenantAccountId", "", "", 0, shared.MapRepoErrAt(ctx, err))
		}
	}
	initial.creator = operations.PrincipalFromContext(verified).ID
	initial.clientID = authn.credential.ClientID
	initial.keyID = authn.credential.KeyID

	writer, err := kanamepg.NewCatalogWriteRepo(pool).WithFullWriterContract(stock.contract)
	if err != nil {
		return ctx, nil, err
	}
	if err := writer.RunInWriteTx(ctx, func(ctx context.Context, writer modulecatalog.CatalogWriter) error {
		applier := modulecatalog.NewApplier(initialFullCatalogTx{writer}).WithDeliveryContract(cfg.Manifests.Contract)
		census, err := applier.ApplyAll(ctx, initial.manifests)
		if err != nil {
			return err
		}
		if census.Applied != len(initial.manifests) || (!initial.editionChanges && !census.Changed()) {
			return fmt.Errorf("initial FULL installation did not apply the complete changed catalog: %w", kaname.ErrSemanticIdentityUnavailable)
		}
		actual, err := writer.ReadCatalog(ctx)
		if err != nil {
			return err
		}
		canonical, err := actual.CanonicalJSON()
		if err != nil {
			return err
		}
		if !bytes.Equal(canonical, initial.catalog) {
			return kaname.ErrSemanticIdentityUnavailable
		}
		return nil
	}); err != nil {
		return ctx, nil, fmt.Errorf("apply initial FULL installation catalog: %w", err)
	}
	census, err := seed.AssertCatalogParity(ctx, kanamepg.NewCatalogRepo(pool), initial.anchor)
	if err != nil {
		return ctx, nil, err
	}
	target, err := granteffect.NewBundle(ctx, initial.model.text, census.Halves(), granteffect.ProjectorVersion, initial.model.report.KeyTerms...)
	if err != nil {
		return ctx, nil, err
	}
	if !bytes.Equal(target.CanonicalCatalog(), initial.catalog) {
		return ctx, nil, kaname.ErrSemanticIdentityUnavailable
	}
	prior, next := stock.bundle.Identity(), target.Identity()
	initial.deadline = time.Now().Add(fullInstallationOwnerWait)
	logger.Info("full installation catalog waiting for owner handoff",
		slog.String("phase", "transition"),
		slog.String("stock_model_id", prior.ModelID), slog.String("stock_catalog_id", prior.CatalogID), slog.String("stock_projector_version", prior.ProjectorVersion),
		slog.String("target_model_id", next.ModelID), slog.String("target_catalog_id", next.CatalogID), slog.String("target_projector_version", next.ProjectorVersion))

	wait, cancel := context.WithDeadline(ctx, initial.deadline)
	defer cancel()
	repository := kanamepg.New(pool, nil)
	var profile *fullStartupProfile
	err = waitFullInstallationOwner(wait, func(ctx context.Context) (bool, error) {
		var published bool
		if err := pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM kaname.publication_model_revision)`).Scan(&published); err != nil {
			return false, err
		}
		if published {
			return false, kaname.ErrSemanticIdentityUnavailable
		}
		_, active, err := loadStaticFullStartup(ctx, pool, repository, initial.model, initial.anchor)
		if errors.Is(err, kaname.ErrSemanticIdentityUnavailable) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		if active.bundle.Identity() != next {
			return false, kaname.ErrSemanticIdentityUnavailable
		}
		profile = active
		return true, nil
	})
	if err != nil {
		return ctx, nil, fmt.Errorf("wait for initial FULL installation authority: %w", err)
	}
	profile.manifests, profile.documents, profile.initialDelivery = initial.manifests, initial.documents, initial
	return profile.contract.Context(ctx), profile, nil
}

// The entire delivery shares the actual signed catalog transaction. Its
// deferred close would make any second transaction under stock FULL invalid.
type initialFullCatalogTx struct{ writer modulecatalog.CatalogWriter }

func (tx initialFullCatalogTx) RunInWriteTx(ctx context.Context, apply func(context.Context, modulecatalog.CatalogWriter) error) error {
	return apply(ctx, tx.writer)
}

func waitFullInstallationOwner(ctx context.Context, ready func(context.Context) (bool, error)) error {
	tick := time.NewTicker(250 * time.Millisecond)
	defer tick.Stop()
	for ctx.Err() == nil {
		complete, err := ready(ctx)
		if err != nil {
			return err
		}
		if complete {
			return ctx.Err()
		}
		select {
		case <-ctx.Done():
		case <-tick.C:
		}
	}
	return ctx.Err()
}

func awaitInitialFullSeedApprovals(ctx context.Context, primary *kanamepg.Repository, rolePool *pgxpool.Pool,
	profile *fullStartupProfile,
) error {
	type seedDocument struct {
		plan      *moduleseed.SignedPlan
		selection kanamepg.ModuleSeedSelection
		revision  *int64
	}
	own, err := servicemanifest.Load()
	if err != nil {
		return err
	}
	documents := append([]manifest.DeliveredDocument{{Manifest: own, Bytes: servicemanifest.Raw()}}, profile.documents...)
	plans := make([]seedDocument, 0, len(documents))
	for i, doc := range documents {
		plan, err := moduleseed.CompileSignedPlan(ctx, doc)
		if err != nil {
			return err
		}
		if plan == nil {
			continue
		}
		selection := kanamepg.ModuleSeedDelivered
		if i == 0 {
			selection = kanamepg.ModuleSeedImageOwn
		}
		var revision *int64
		if value, present := doc.Manifest.Revision(); present {
			revision = &value
		}
		plans = append(plans, seedDocument{plan, selection, revision})
	}
	wait, cancel := context.WithDeadline(ctx, profile.initialDelivery.deadline)
	defer cancel()
	var executor *kanamepg.ModuleSeedExecutor
	return waitFullInstallationOwner(wait, func(ctx context.Context) (bool, error) {
		if executor == nil {
			var err error
			executor, err = prepareSignedModuleSeedExecutor(ctx, primary, rolePool, profile, profile.bundle)
			if errors.Is(err, kaname.ErrSemanticIdentityUnavailable) {
				return false, nil
			}
			if err != nil {
				return false, err
			}
		}
		for _, doc := range plans {
			ready, err := executor.ApprovalReady(ctx, doc.plan, doc.selection, doc.revision)
			if errors.Is(err, kaname.ErrSemanticIdentityUnavailable) {
				return false, nil
			}
			if err != nil || !ready {
				return false, err
			}
		}
		return true, nil
	})
}

func requireInitialFullInstallationCreator(ctx context.Context, profile *fullStartupProfile, credential installationCredential) error {
	if profile == nil || profile.initialDelivery == nil {
		return nil
	}
	initial := profile.initialDelivery
	if initial.creator != operations.PrincipalFromContext(ctx).ID ||
		initial.clientID != credential.ClientID || initial.keyID != credential.KeyID {
		return status.Error(codes.Unauthenticated, "unauthenticated")
	}
	return nil
}
