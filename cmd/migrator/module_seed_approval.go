// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/PRO-Robotech/corelib/envknob"
	"github.com/PRO-Robotech/corelib/migratorcli"
	"github.com/PRO-Robotech/corelib/migratorcli/cobraargs"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/config"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/moduleseed"
	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/catalog"
	"github.com/PRO-Robotech/kaname/internal/grantcoverage"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	"github.com/PRO-Robotech/kaname/internal/manifest"
	"github.com/PRO-Robotech/kaname/internal/modelcompose"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/servicemanifest"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/spf13/cobra"
)

const stageModuleSeedAction = "stage-module-seed"

type moduleSeedApprovalOptions struct {
	manifestDir           string
	imageOnly, gen1, full bool
	publication           bool
	expectedRevision      int64
	expectedDigest        string
}

type moduleSeedDocuments struct {
	own       manifest.DeliveredDocument
	delivery  []manifest.DeliveredDocument
	manifests []*manifest.Manifest
}

func (selected *moduleSeedApprovalOptions) registerSelectionFlags(cmd *cobra.Command) {
	flags := cmd.Flags()
	flags.BoolVar(&selected.gen1, "gen1", false, "Текущий Gen1 bundle в PREPARED или ACTIVE")
	flags.BoolVar(&selected.imageOnly, "image-only", false, "Использовать только манифест образа")
	flags.StringVar(&selected.manifestDir, "manifest-dir", "", "Использовать манифест образа и манифесты из каталога доставки")
}

func newStageModuleSeedCmd(opts *rootOptions) *cobra.Command {
	var selected moduleSeedApprovalOptions
	cmd := &cobra.Command{
		Use:   stageModuleSeedAction,
		Short: "Подтвердить посев выбранных манифестов для действующей редакции полномочий",
		Long: "Для подключения владельца миграций укажите --dsn или MIGRATOR_DSN. " +
			"Команда печатает одну строку JSON на документ после подтверждения или пропуска. " +
			"Подтверждения фиксируются по одному документу и сохраняются при отказе последующего документа. " +
			"Новая объявленная роль подтверждается по её ожидаемой проекции. При посеве база сверяет фактическую проекцию.",
		Args: cobraargs.NoExtraArguments,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := selected.validate(); err != nil {
				return err
			}
			dsn, err := moduleSeedOwnerDSN(opts)
			if err != nil {
				return err
			}
			return selected.stage(cmd, dsn)
		},
	}
	selected.registerSelectionFlags(cmd)
	flags := cmd.Flags()
	flags.BoolVar(&selected.full, "full", false, "Текущий ACTIVE FULL bundle")
	flags.BoolVar(&selected.publication, "publication", false, "Связать подтверждение с активной редакцией PostgreSQL")
	flags.Int64Var(&selected.expectedRevision, "expected-revision", 0, "При --publication требовать указанный номер редакции")
	flags.StringVar(&selected.expectedDigest, "expected-digest", "", "При --publication требовать указанный SHA-256 digest редакции")
	return cmd
}

func (selected moduleSeedApprovalOptions) validate() error {
	if selected.gen1 == selected.full {
		return errors.New("укажите ровно один профиль: --gen1 или --full")
	}
	if selected.imageOnly == (selected.manifestDir != "") {
		return errors.New("укажите ровно один источник манифестов: --image-only или --manifest-dir")
	}
	if selected.publication && !selected.full {
		return errors.New("--publication требует --full")
	}
	if selected.expectedRevision < 0 || (!selected.publication && (selected.expectedRevision != 0 || selected.expectedDigest != "")) ||
		(selected.expectedDigest != "" && !credentialPublicationDigest.MatchString(selected.expectedDigest)) {
		return errors.New("--expected-revision и --expected-digest принимают номер и SHA-256 digest редакции --publication")
	}
	return nil
}

// The approval command selects an explicit migrator credential. The service
// configuration may carry the ordinary runtime LOGIN and is never loaded here.
func moduleSeedOwnerDSN(opts *rootOptions) (string, error) {
	if _, err := migratorcli.ResolveDialectSpec(opts.dialect); err != nil {
		return "", err
	}
	if env, name, ok := envknob.Lookup(migratorcli.EnvDSN, migratorcli.LegacyEnvDSN); ok &&
		strings.TrimSpace(env) != "" && strings.TrimSpace(opts.dsn) != "" {
		return "", fmt.Errorf("укажите один DSN владельца миграций: --dsn или ENV %s", name)
	}
	dsn, err := migratorcli.ResolveDSN(opts.dsn, nil)
	if err != nil {
		return "", err
	}
	if !config.DSNNamesAHost(dsn) {
		return "", errors.New("DSN владельца миграций должен называть хост PostgreSQL")
	}
	return dsn, nil
}

func (selected moduleSeedApprovalOptions) loadDocuments() (moduleSeedDocuments, error) {
	own, err := servicemanifest.Load()
	if err != nil {
		return moduleSeedDocuments{}, err
	}
	var documents []manifest.DeliveredDocument
	if selected.manifestDir != "" {
		documents, err = manifest.LoadDeliveredDocuments(selected.manifestDir)
		if err != nil {
			return moduleSeedDocuments{}, err
		}
	}
	delivered := make([]*manifest.Manifest, 0, len(documents))
	for _, doc := range documents {
		delivered = append(delivered, doc.Manifest)
	}
	if err := moduleseed.Preflight(own, delivered); err != nil {
		return moduleSeedDocuments{}, err
	}
	return moduleSeedDocuments{
		own:      manifest.DeliveredDocument{Manifest: own, Bytes: servicemanifest.Raw()},
		delivery: documents, manifests: delivered,
	}, nil
}

func (selected moduleSeedApprovalOptions) stage(cmd *cobra.Command, ownerDSN string) error {
	documents, err := selected.loadDocuments()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(cmd.Context(), 30*time.Second)
	defer cancel()
	pool, err := pgxpool.New(ctx, ownerDSN)
	if err != nil {
		return errors.New("не удалось разобрать DSN владельца миграций")
	}
	defer pool.Close()
	var ownerLogin bool
	if err := pool.QueryRow(ctx, `SELECT current_user=session_user AND current_setting('role')='none'
		AND EXISTS (SELECT FROM pg_catalog.pg_class c JOIN pg_catalog.pg_roles r ON r.oid=c.relowner
		            WHERE c.oid='kaname.authority_writer_protocol'::pg_catalog.regclass
		              AND r.rolname=session_user AND r.rolcanlogin)`).Scan(&ownerLogin); err != nil {
		return fmt.Errorf("проверить подключение владельца миграций: %w", err)
	}
	if !ownerLogin {
		return errors.New("подтверждение посева требует прямого подключения LOGIN владельца миграций")
	}

	repo := kanamepg.New(pool, nil)
	target, err := selected.target(ctx, repo, kanamepg.NewCatalogRepo(pool), documents.manifests)
	if err != nil {
		return err
	}
	encoder := json.NewEncoder(cmd.OutOrStdout())
	if err := stageModuleSeedDocument(ctx, repo, encoder, documents.own, kanamepg.ModuleSeedImageOwn, target); err != nil {
		return err
	}
	for _, doc := range documents.delivery {
		if err := stageModuleSeedDocument(ctx, repo, encoder, doc, kanamepg.ModuleSeedDelivered, target); err != nil {
			return err
		}
	}
	return nil
}

func (selected moduleSeedApprovalOptions) target(
	ctx context.Context, repo *kanamepg.Repository, catalogReader *kanamepg.CatalogRepo, delivered []*manifest.Manifest,
) (kanamepg.ModuleSeedApprovalTarget, error) {
	if selected.publication {
		publication, err := repo.LoadPublicationAuthorityBundle(ctx)
		if err != nil {
			return kanamepg.ModuleSeedApprovalTarget{}, err
		}
		if (selected.expectedRevision != 0 && selected.expectedRevision != publication.Revision) ||
			(selected.expectedDigest != "" && selected.expectedDigest != publication.Digest) {
			return kanamepg.ModuleSeedApprovalTarget{}, kaname.ErrSemanticIdentityUnavailable
		}
		if err := repo.ValidateFullAuthorityBundle(ctx, publication.Bundle); err != nil {
			return kanamepg.ModuleSeedApprovalTarget{}, err
		}
		return kanamepg.ModuleSeedApprovalTarget{
			Identity: publication.Bundle.Identity(), WriterContract: 2,
			PublicationRevision: publication.Revision, PublicationDigest: publication.Digest,
		}, nil
	}

	installed, _, err := selected.staticBundle(ctx, repo, catalogReader, delivered)
	if err != nil {
		return kanamepg.ModuleSeedApprovalTarget{}, err
	}
	writerContract := 1
	if selected.full {
		writerContract = 2
	}
	return kanamepg.ModuleSeedApprovalTarget{Identity: installed.Identity(), WriterContract: writerContract}, nil
}

func (selected moduleSeedApprovalOptions) staticBundle(
	ctx context.Context, repo *kanamepg.Repository, catalogReader *kanamepg.CatalogRepo, delivered []*manifest.Manifest,
) (*granteffect.Bundle, catalog.Rows, error) {
	source, report, err := modelcompose.Compose(authzmodel.DSL, delivered)
	if err != nil {
		return nil, catalog.Rows{}, err
	}
	rows, err := catalogReader.ReadCatalogHalves(ctx)
	if err != nil {
		return nil, catalog.Rows{}, err
	}
	expected, _, err := authorityDeliveredBundle(ctx, source, report.KeyTerms, delivered, rows)
	if err != nil {
		return nil, catalog.Rows{}, err
	}
	installed, err := repo.LoadAuthorityBundle(ctx, source, report.KeyTerms...)
	if err != nil {
		return nil, catalog.Rows{}, err
	}
	if installed.Identity() != expected.Identity() {
		return nil, catalog.Rows{}, kaname.ErrSemanticIdentityUnavailable
	}
	if selected.full {
		if err := repo.ValidateFullAuthorityBundle(ctx, installed); err != nil {
			return nil, catalog.Rows{}, err
		}
	} else if err := repo.ValidateStagedWriterContract(ctx); err != nil {
		return nil, catalog.Rows{}, err
	}
	return installed, rows.Live, nil
}

func stageModuleSeedDocument(
	ctx context.Context, repo *kanamepg.Repository, encoder *json.Encoder,
	doc manifest.DeliveredDocument, selection kanamepg.ModuleSeedSelection, target kanamepg.ModuleSeedApprovalTarget,
) error {
	approvalID := ""
	status := "seed-absent"
	if doc.Manifest.Seed != nil {
		id, err := repo.StageModuleSeedApproval(ctx, doc, selection, target)
		if err != nil {
			return err
		}
		approvalID = id
		status = "staged"
	}
	revision, _ := doc.Manifest.Revision()
	return encoder.Encode(struct {
		Action              string                       `json:"action"`
		Status              string                       `json:"status"`
		Module              string                       `json:"module"`
		Selection           kanamepg.ModuleSeedSelection `json:"selection"`
		ApprovalID          string                       `json:"approval_id,omitempty"`
		DocumentRevision    int64                        `json:"document_revision,omitempty"`
		DocumentDigest      string                       `json:"document_digest"`
		RawDigest           string                       `json:"raw_digest"`
		Identity            grantcoverage.Identity       `json:"identity"`
		WriterContract      int                          `json:"writer_contract"`
		PublicationRevision int64                        `json:"publication_revision,omitempty"`
		PublicationDigest   string                       `json:"publication_digest,omitempty"`
	}{
		Action: stageModuleSeedAction, Status: status, Module: doc.Manifest.Module,
		Selection: selection, ApprovalID: approvalID, DocumentRevision: revision,
		DocumentDigest: doc.Manifest.Digest(), RawDigest: fmt.Sprintf("sha256:%x", sha256.Sum256(doc.Bytes)),
		Identity: target.Identity, WriterContract: target.WriterContract,
		PublicationRevision: target.PublicationRevision, PublicationDigest: target.PublicationDigest,
	})
}
