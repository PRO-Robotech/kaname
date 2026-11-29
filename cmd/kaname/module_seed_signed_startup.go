// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"sort"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/modulecatalog"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/moduleseed"
	"github.com/PRO-Robotech/kaname/internal/authzsnapshot"
	"github.com/PRO-Robotech/kaname/internal/catalog"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	"github.com/PRO-Robotech/kaname/internal/manifest"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/servicemanifest"
	"github.com/jackc/pgx/v5/pgxpool"
)

// selectPublishedSeedManifests joins the installed edition and the live
// catalog of the active publication to the configured mount. The mounted
// document remains the source of seed and delegation declarations. Its full
// document digest is verified against the separate owner approval, since a
// public catalog publication may carry only the catalog projection.
func selectPublishedSeedManifests(ctx context.Context, logger *slog.Logger, source *kanamepg.CatalogRepo,
	snapshot *authzsnapshot.Snapshot, live catalog.Rows, mounted []*manifest.Manifest,
) ([]*manifest.Manifest, error) {
	modules := make(map[string]catalog.Rows, len(live.Modules))
	for _, module := range live.Modules {
		modules[module] = catalog.Rows{Modules: []string{module}}
	}
	for _, r := range live.Resources {
		rows := modules[r.Module]
		rows.Resources = append(rows.Resources, r)
		modules[r.Module] = rows
	}
	for _, v := range live.Verbs {
		rows := modules[v.Module]
		rows.Verbs = append(rows.Verbs, v)
		modules[v.Module] = rows
	}

	var selected []*manifest.Manifest
	for _, m := range mounted {
		rows := modules[m.Module]
		if len(rows.Modules) == 0 {
			logger.Warn("поставка посева пропущена: модуль отсутствует в активной публикации", slog.String("module", m.Module))
			continue
		}
		applied, err := source.ReadAppliedEdition(ctx, m.Module)
		if err != nil {
			return nil, err
		}
		declared := modulecatalog.DeclaredEdition(m)
		if (applied == nil) != (declared == nil) || (applied != nil && applied.Revision != declared.Revision) {
			logger.Warn("поставка посева пропущена: редакция модуля не применена", slog.String("module", m.Module),
				slog.Any("mounted", declared), slog.Any("applied", applied))
			continue
		}
		part, err := modulecatalog.RowsOf(m)
		if err != nil {
			return nil, err
		}
		expected, err := catalog.CanonicalJSON(catalog.Halves{Live: catalog.Rows{
			Modules: []string{part.Module}, Resources: part.Resources, Verbs: part.Verbs,
		}})
		if err != nil {
			return nil, err
		}
		actual, err := catalog.CanonicalJSON(catalog.Halves{Live: rows})
		if err != nil {
			return nil, err
		}
		if !bytes.Equal(actual, expected) {
			logger.Warn("поставка посева пропущена: каталог модуля расходится с активной публикацией", slog.String("module", m.Module))
			continue
		}
		selected = append(selected, m)
	}
	if _, err := source.ConfirmActivePublication(ctx, snapshot); err != nil {
		return nil, err
	}
	logger.Info("поставка посева для активной публикации", slog.Int64("revision", snapshot.Revision),
		slog.Int("mounted", len(mounted)), slog.Int("applied", len(selected)))
	return selected, nil
}

func prepareSignedModuleSeedExecutor(ctx context.Context, primary *kanamepg.Repository, seatPool *pgxpool.Pool,
	full *fullStartupProfile, bundle *granteffect.Bundle,
) (*kanamepg.ModuleSeedExecutor, error) {
	seat := kanamepg.New(seatPool, nil)
	target := kanamepg.ModuleSeedApprovalTarget{WriterContract: 1}
	if full != nil {
		primary, bundle = full.primary, full.bundle
		target.WriterContract = 2
		var contract *kanamepg.FullWriterContract
		var err error
		if full.publication == nil {
			contract, err = kanamepg.NewFullWriterContract(ctx, seat, bundle)
		} else {
			snapshot := full.publication.snapshot
			target.PublicationRevision, target.PublicationDigest = snapshot.Revision, snapshot.Digest
			contract, err = kanamepg.NewPublishedFullWriterContract(ctx, seat, kanamepg.PublicationAuthorityBundle{
				Bundle: bundle, Revision: snapshot.Revision, Digest: snapshot.Digest, CatalogID: snapshot.CatalogID,
			})
		}
		if err != nil {
			return nil, fmt.Errorf("signed module seed FULL executor profile: %w", err)
		}
		seat, err = seat.WithFullWriterContract(contract)
		if err != nil {
			return nil, err
		}
	}
	target.Identity = bundle.Identity()
	executor, err := kanamepg.NewEnrolledModuleSeedExecutor(ctx, primary, seat, bundle, target)
	if err != nil {
		return nil, fmt.Errorf("signed module seed executor: %w", err)
	}
	return executor, nil
}

func applySignedModuleSeed(ctx context.Context, logger *slog.Logger, executor *kanamepg.ModuleSeedExecutor,
	own *manifest.Manifest, applied []*manifest.Manifest, documents []manifest.DeliveredDocument,
) error {
	census := moduleseed.Census{Manifests: len(applied)}
	byManifest := make(map[*manifest.Manifest]manifest.DeliveredDocument, len(documents))
	for _, doc := range documents {
		byManifest[doc.Manifest] = doc
	}
	for _, m := range applied {
		if _, ok := byManifest[m]; !ok {
			return reportModuleSeedApplication(logger, census, fmt.Errorf("applied module %q has no paired delivery bytes", m.Module))
		}
	}
	if own != nil {
		doc := manifest.DeliveredDocument{Manifest: own, Bytes: servicemanifest.Raw()}
		report, err := executeModuleSeedDocument(ctx, executor, doc, kanamepg.ModuleSeedImageOwn)
		if err != nil {
			return reportModuleSeedApplication(logger, census, fmt.Errorf("image-owned seed %s: %w", own.Module, err))
		}
		census.Own = &report
	}
	for _, m := range applied {
		if m.Seed == nil {
			continue
		}
		census.Seeding++
		report, err := executeModuleSeedDocument(ctx, executor, byManifest[m], kanamepg.ModuleSeedDelivered)
		if err != nil {
			return reportModuleSeedApplication(logger, census, fmt.Errorf("delivered seed %s: %w", m.Module, err))
		}
		census.Reports = append(census.Reports, report)
	}
	sort.Slice(census.Reports, func(i, j int) bool { return census.Reports[i].Module < census.Reports[j].Module })
	return reportModuleSeedApplication(logger, census, nil)
}

func executeModuleSeedDocument(ctx context.Context, executor *kanamepg.ModuleSeedExecutor,
	doc manifest.DeliveredDocument, selection kanamepg.ModuleSeedSelection,
) (moduleseed.Report, error) {
	plan, err := moduleseed.CompileSignedPlan(ctx, doc)
	if err != nil || plan == nil {
		return moduleseed.Report{Module: doc.Manifest.Module}, err
	}
	var documentRevision *int64
	if revision, present := doc.Manifest.Revision(); present {
		documentRevision = &revision
	}
	// For role grants the executor verifies the held role projection recorded by
	// migrator stage-module-seed. Startup does not complete that projection
	// inside the seed transaction.
	result, err := executor.Apply(ctx, plan, selection, documentRevision)
	return result.Report, err
}
