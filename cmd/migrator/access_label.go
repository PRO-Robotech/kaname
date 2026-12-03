// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/PRO-Robotech/corelib/migratorcli/cobraargs"
	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/manifest"
	"github.com/PRO-Robotech/kaname/internal/modelcompose"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/spf13/cobra"
)

func newAddAccessLabelCmd(opts *rootOptions) *cobra.Command {
	var declaration kanamepg.AccessLabelDeclaration
	cmd := &cobra.Command{
		Use:   "add-access-label",
		Short: "Объявить ключ защищённой метки и добавить допустимые значения от имени владельца миграций",
		Example: "kaname-migrator authority-bundle add-access-label --account ACCOUNT_ID --project PROJECT_ID " +
			"--module vpc --resource network --key team --value blue --value green\n" +
			"kaname-migrator authority-bundle add-access-label --cluster --module iam --resource account --key class --value managed",
		Args: cobraargs.NoExtraArguments,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if cmd.Flags().Changed("project") && declaration.Project == "" {
				return errors.New("передан пустой идентификатор проекта")
			}
			dsn, err := validatedMigrationDSN(opts)
			if err != nil {
				return err
			}
			ctx := cmd.Context()
			pool, err := pgxpool.New(ctx, dsn)
			if err != nil {
				return err
			}
			defer pool.Close()
			result, err := kanamepg.New(pool, nil).AddAccessLabelValues(ctx, declaration)
			if err != nil {
				return err
			}
			return json.NewEncoder(cmd.OutOrStdout()).Encode(result)
		},
	}
	flags := cmd.Flags()
	flags.BoolVar(&declaration.Cluster, "cluster", false, "Объявить ключ в области кластера")
	flags.StringVar(&declaration.Account, "account", "", "Аккаунт, которому принадлежит определение или указанный проект")
	flags.StringVar(&declaration.Project, "project", "", "Проект внутри аккаунта; при пропуске ключ объявляется в аккаунте")
	flags.StringVar(&declaration.Module, "module", "", "Модуль из действующего каталога")
	flags.StringVar(&declaration.Resource, "resource", "", "Имя ресурса в модуле")
	flags.StringVar(&declaration.Key, "key", "", "Ключ защищённой метки")
	flags.StringArrayVar(&declaration.Values, "value", nil, "Допустимое значение; флаг можно повторить, существующие значения сохраняются")
	cmd.MarkFlagsMutuallyExclusive("cluster", "account")
	cmd.MarkFlagsMutuallyExclusive("cluster", "project")
	return cmd
}

func newIssueInitialAccessLabelApplyCmd(opts *rootOptions) *cobra.Command {
	var initial kanamepg.InitialAccessLabelApply
	var dir, definitionID, recipient string
	var imageOnly, fromPublication, staged, cluster bool
	cmd := &cobra.Command{
		Use:   "issue-initial-access-label-apply",
		Short: "Выдать первое отзывное полномочие Apply на одно определение accessLabels",
		Example: "kaname-migrator authority-bundle issue-initial-access-label-apply --cluster --image-only " +
			"--recipient USER_ID --definition UUID --expected-revision REVISION\n" +
			"kaname-migrator authority-bundle issue-initial-access-label-apply --cluster --publication " +
			"--recipient USER_ID --definition UUID --expected-revision REVISION\n" +
			"kaname-migrator authority-bundle issue-initial-access-label-apply --cluster --staged --image-only " +
			"--recipient USER_ID --definition UUID --expected-revision REVISION\n" +
			"kaname-migrator authority-bundle issue-initial-access-label-apply --staged --account ACCOUNT_ID " +
			"--image-only --definition UUID --expected-revision REVISION",
		Args: cobraargs.NoExtraArguments,
		RunE: func(cmd *cobra.Command, _ []string) error {
			sources := 0
			for _, selected := range []bool{dir != "", imageOnly, fromPublication} {
				if selected {
					sources++
				}
			}
			if sources != 1 {
				return errors.New("укажите ровно один источник модели: --manifest-dir, --image-only или --publication")
			}
			if cluster && recipient == "" {
				return errors.New("--cluster требует --recipient с идентификатором пользователя")
			}
			if !cluster && cmd.Flags().Changed("recipient") {
				return errors.New("--recipient требует --cluster")
			}
			if !cluster && initial.Account == "" {
				return errors.New("нужен --account или --cluster")
			}
			if staged && fromPublication {
				return errors.New("--staged требует --image-only или --manifest-dir")
			}
			if cmd.Flags().Changed("project") && initial.Project == "" {
				return errors.New("передан пустой идентификатор проекта")
			}
			if staged && initial.Project != "" {
				return errors.New("--staged поддерживает определения iam.user и iam.project на уровне аккаунта")
			}
			var manifests []*manifest.Manifest
			if dir != "" {
				delivery, err := manifest.LoadDelivered(dir)
				if err != nil {
					return err
				}
				manifests = delivery.Manifests
			}
			var source string
			var report modelcompose.Report
			if !fromPublication {
				var err error
				source, report, err = modelcompose.Compose(authzmodel.DSL, manifests)
				if err != nil {
					return err
				}
			}
			dsn, err := validatedMigrationDSN(opts)
			if err != nil {
				return err
			}
			ctx, cancel := context.WithTimeout(cmd.Context(), 30*time.Second)
			defer cancel()
			pool, err := pgxpool.New(ctx, dsn)
			if err != nil {
				return err
			}
			defer pool.Close()
			repo := kanamepg.New(pool, nil)
			initial.DefinitionID = domain.AccessLabelDefinitionID(definitionID)
			clusterInitial := kanamepg.InitialClusterAccessLabelApply{
				Recipient: domain.UserID(recipient), DefinitionID: initial.DefinitionID, ExpectedRevision: initial.ExpectedRevision,
			}
			if fromPublication {
				publication, err := repo.LoadPublicationAuthorityBundle(ctx)
				if err != nil {
					return err
				}
				var issued kanamepg.InitialAccessLabelApplyResult
				if cluster {
					issued, err = repo.IssueInitialPublishedClusterAccessLabelApply(ctx, clusterInitial, publication)
				} else {
					issued, err = repo.IssueInitialPublishedAccessLabelApply(ctx, initial, publication)
				}
				if err != nil {
					return err
				}
				return json.NewEncoder(cmd.OutOrStdout()).Encode(issued)
			}
			rows, err := kanamepg.NewCatalogRepo(pool).ReadCatalogHalves(ctx)
			if err != nil {
				return err
			}
			bundle, _, err := authorityDeliveredBundle(ctx, source, report.KeyTerms, manifests, rows)
			if err != nil {
				return err
			}
			var issued kanamepg.InitialAccessLabelApplyResult
			switch {
			case cluster && staged:
				issued, err = repo.IssueInitialStagedClusterAccessLabelApply(ctx, clusterInitial, bundle)
			case cluster:
				issued, err = repo.IssueInitialClusterAccessLabelApply(ctx, clusterInitial, bundle)
			case staged:
				issued, err = repo.IssueInitialStagedAccountAccessLabelApply(ctx, initial, bundle)
			default:
				issued, err = repo.IssueInitialAccessLabelApply(ctx, initial, bundle)
			}
			if err != nil {
				return err
			}
			return json.NewEncoder(cmd.OutOrStdout()).Encode(issued)
		},
	}
	flags := cmd.Flags()
	flags.StringVar(&dir, "manifest-dir", "", "Каталог фактически доставленных манифестов")
	flags.BoolVar(&imageOnly, "image-only", false, "Явно использовать только канон образа")
	flags.BoolVar(&fromPublication, "publication", false, "Использовать активную редакцию журнала публикаций PostgreSQL")
	flags.BoolVar(&staged, "staged", false, "Использовать Gen1 для кластерного iam.account или аккаунтных iam.user и iam.project")
	flags.BoolVar(&cluster, "cluster", false, "Выдать Apply для кластерного определения iam.account в FULL или с явным --staged")
	flags.StringVar(&recipient, "recipient", "", "Идентификатор активного пользователя для выдачи --cluster")
	flags.StringVar(&initial.Account, "account", "", "Аккаунт владельца и определения")
	flags.StringVar(&initial.Project, "project", "", "Проект определения внутри аккаунта")
	flags.StringVar(&definitionID, "definition", "", "UUID уже объявленного определения")
	flags.Int64Var(&initial.ExpectedRevision, "expected-revision", 0, "Ожидаемая редакция определения")
	cmd.MarkFlagsMutuallyExclusive("cluster", "account")
	cmd.MarkFlagsMutuallyExclusive("cluster", "project")
	_ = cmd.MarkFlagRequired("definition")
	_ = cmd.MarkFlagRequired("expected-revision")
	return cmd
}
