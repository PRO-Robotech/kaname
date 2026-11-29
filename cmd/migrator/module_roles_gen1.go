// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/PRO-Robotech/corelib/migratorcli/cobraargs"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/moduleroles"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/PRO-Robotech/kaname/internal/grantcoverage"
	"github.com/PRO-Robotech/kaname/internal/manifest"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/spf13/cobra"
)

const applyModuleRolesAction = "apply-module-roles"

func newApplyModuleRolesGen1Cmd(opts *rootOptions) *cobra.Command {
	var selected moduleSeedApprovalOptions
	cmd := &cobra.Command{
		Use:   applyModuleRolesAction,
		Short: "Применить системные роли выбранных манифестов в Gen1",
		Long: "Для прямого подключения владельца миграций укажите --dsn или MIGRATOR_DSN. " +
			"Требуется действующий Gen1 bundle в PREPARED или ACTIVE и применённый каталог выбранной доставки. " +
			"Команда печатает одну строку JSON на документ. Фиксация происходит по одному документу.",
		Args: cobraargs.NoExtraArguments,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if !selected.gen1 {
				return errors.New("укажите --gen1")
			}
			if err := selected.validate(); err != nil {
				return err
			}
			dsn, err := moduleSeedOwnerDSN(opts)
			if err != nil {
				return err
			}
			return selected.applyModuleRoles(cmd, dsn)
		},
	}
	selected.registerSelectionFlags(cmd)
	return cmd
}

func (selected moduleSeedApprovalOptions) applyModuleRoles(cmd *cobra.Command, ownerDSN string) error {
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
	repo := kanamepg.New(pool, nil)
	if err := repo.ValidateModuleRolesGen1Owner(ctx); err != nil {
		return err
	}
	bundle, liveCatalog, err := selected.staticBundle(ctx, repo, kanamepg.NewCatalogRepo(pool), documents.manifests)
	if err != nil {
		return err
	}
	registry, err := seed.LoadPermissionRegistry(ctx, slog.New(slog.DiscardHandler))
	if err != nil {
		return err
	}
	rights, _, _, err := moduleroles.BuildCatalogRightsExport(liveCatalog, registry)
	if err != nil {
		return err
	}

	encoder := json.NewEncoder(cmd.OutOrStdout())
	apply := func(m *manifest.Manifest, selection kanamepg.ModuleSeedSelection) error {
		report, err := repo.ApplyModuleRolesGen1(ctx, bundle, m, selection, rights)
		if err != nil {
			return fmt.Errorf("роли модуля %s: %w", m.Module, err)
		}
		revision, _ := m.Revision()
		return encoder.Encode(struct {
			Action           string                       `json:"action"`
			Module           string                       `json:"module"`
			Selection        kanamepg.ModuleSeedSelection `json:"selection"`
			DocumentRevision int64                        `json:"document_revision,omitempty"`
			DocumentDigest   string                       `json:"document_digest"`
			Identity         grantcoverage.Identity       `json:"identity"`
			Report           moduleroles.Report           `json:"report"`
		}{applyModuleRolesAction, m.Module, selection, revision, m.Digest(), bundle.Identity(), report})
	}
	for _, m := range documents.manifests {
		if err := apply(m, kanamepg.ModuleSeedDelivered); err != nil {
			return err
		}
	}
	return apply(documents.own.Manifest, kanamepg.ModuleSeedImageOwn)
}
