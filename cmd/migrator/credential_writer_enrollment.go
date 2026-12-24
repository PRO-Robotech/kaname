// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/PRO-Robotech/corelib/migratorcli/cobraargs"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/config"
	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/grantcoverage"
	"github.com/PRO-Robotech/kaname/internal/manifest"
	"github.com/PRO-Robotech/kaname/internal/modelcompose"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/spf13/cobra"
)

const enrollAuthenticationWritersAction = "enroll-credential-writers"
const userUnblockEnrollmentAction = "enroll-user-unblock"
const membershipAccessEnrollmentAction = "enroll-membership-access"
const roleGen1EnrollmentAction = "enroll-role-gen1"
const projectCreateGen1EnrollmentAction = "enroll-project-create-gen1"
const serviceAccountWriterEnrollmentAction = "enroll-service-account-writers"

var (
	credentialExecutorDSNEnvName = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z_0-9]*$`)
	enrollmentSHA256             = regexp.MustCompile(`^[0-9a-f]{64}$`)
	credentialPublicationDigest  = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

type writerEnrollmentOptions struct {
	manifestDir, runtimeRole, executorRole, executorDSNEnv string
	gen1, full, imageOnly, publication                     bool
	expectedRevision                                       int64
	expectedDigest, expectedCatalog                        string
}

func newEnrollCredentialWritersCmd(opts *rootOptions) *cobra.Command {
	return newWriterEnrollmentCmd(opts, writerEnrollmentCommand{
		action: enrollAuthenticationWritersAction,
		short:  "Установить три подписанных credential writer для действующей редакции",
		long: "Владелец миграций назначает существующую пару LOGIN и устанавливает AccessKey registration, UserToken Issue и ResetSecondFactor. " +
			"Каждый шаг фиксируется отдельно. При повторе используйте ту же редакцию и пару. " +
			"Команда подтверждает права через настоящее подключение executor.",
		install: (*kanamepg.Repository).EnrollCredentialWriters,
	})
}

func newEnrollUserUnblockCmd(opts *rootOptions) *cobra.Command {
	return newWriterEnrollmentCmd(opts, writerEnrollmentCommand{
		action: userUnblockEnrollmentAction,
		short:  "Установить подписанный User.Unblock для действующего Gen1 или FULL bundle",
		long:   "Владелец миграций устанавливает User.Unblock и проверяет допуск через отдельное подключение executor.",
		install: func(owner *kanamepg.Repository, ctx context.Context, executor *kanamepg.Repository, target kanamepg.WriterEnrollment) error {
			if target.Full {
				return owner.EnrollFullUserUnblock(ctx, executor, target)
			}
			return owner.EnrollGen1UserUnblock(ctx, executor, target)
		},
	})
}

func newEnrollMembershipAccessCmd(opts *rootOptions) *cobra.Command {
	return newWriterEnrollmentCmd(opts, writerEnrollmentCommand{
		action:  membershipAccessEnrollmentAction,
		short:   "Установить подписанные Membership.Suspend и Membership.Resume для действующего bundle",
		long:    "Владелец миграций устанавливает команды Membership для пары LOGIN на ведущей БД и подтверждает допуск через подключение executor.",
		install: (*kanamepg.Repository).EnrollMembershipAccess,
	})
}

func newEnrollRoleGen1Cmd(opts *rootOptions) *cobra.Command {
	return newWriterEnrollmentCmd(opts, writerEnrollmentCommand{
		action: roleGen1EnrollmentAction,
		short:  "Установить подписанный Role writer для действующего Gen1 bundle",
		long: "Владелец миграций устанавливает Role writer для уже назначенной пары LOGIN с установленным BindingMetadata. " +
			"Команда проверяет результат через отдельное подключение executor.",
		gen1Only: true,
		install:  (*kanamepg.Repository).EnrollRoleGen1,
	})
}

func newEnrollProjectCreateGen1Cmd(opts *rootOptions) *cobra.Command {
	return newWriterEnrollmentCmd(opts, writerEnrollmentCommand{
		action:   projectCreateGen1EnrollmentAction,
		short:    "Установить подписанный Project.Create для действующего Gen1 bundle",
		long:     "Владелец миграций устанавливает Project.Create для уже назначенной пары LOGIN и подтверждает допуск через отдельное подключение executor.",
		gen1Only: true,
		install:  (*kanamepg.Repository).EnrollProjectCreateGen1,
	})
}

func newEnrollServiceAccountWritersCmd(opts *rootOptions) *cobra.Command {
	var bootstrapPEMSHA256 string
	cmd := newWriterEnrollmentCmd(opts, writerEnrollmentCommand{
		action: serviceAccountWriterEnrollmentAction,
		short:  "Установить подписанные ServiceAccount.Create и SAKey.Issue для действующего bundle",
		long: "Владелец миграций устанавливает обе команды за одну транзакцию для уже назначенной пары LOGIN. " +
			"Доступность проверяется через отдельное подключение executor. " +
			"Без нового SHA-256 сохраняется уже настроенный verifier bootstrap.",
		validate: func(cmd *cobra.Command) error {
			if cmd.Flags().Changed("bootstrap-pem-sha256") && !enrollmentSHA256.MatchString(bootstrapPEMSHA256) {
				return errors.New("--bootstrap-pem-sha256 принимает 64 строчных шестнадцатеричных символа SHA-256 публичного PEM")
			}
			return nil
		},
		install: func(owner *kanamepg.Repository, ctx context.Context, executor *kanamepg.Repository, target kanamepg.WriterEnrollment) error {
			return owner.EnrollServiceAccountWriters(ctx, executor, target, bootstrapPEMSHA256)
		},
	})
	cmd.Flags().StringVar(&bootstrapPEMSHA256, "bootstrap-pem-sha256", "", "SHA-256 от точных байтов публичного PEM bootstrap verifier")
	return cmd
}

func newEnrollModuleSeedCmd(opts *rootOptions) *cobra.Command {
	return newWriterEnrollmentCmd(opts, writerEnrollmentCommand{
		action:  "enroll-module-seed",
		short:   "Установить подписанный посев для действующей редакции полномочий",
		long:    "Владелец миграций устанавливает исполнитель посева для зарегистрированной пары LOGIN и подтверждает допуск через отдельное подключение executor.",
		install: (*kanamepg.Repository).EnrollModuleSeedExecutor,
	})
}

type writerEnrollmentCommand struct {
	action, short, long string
	gen1Only            bool
	validate            func(*cobra.Command) error
	install             func(*kanamepg.Repository, context.Context, *kanamepg.Repository, kanamepg.WriterEnrollment) error
}

func newWriterEnrollmentCmd(opts *rootOptions, spec writerEnrollmentCommand) *cobra.Command {
	var selected writerEnrollmentOptions
	cmd := &cobra.Command{
		Use:   spec.action,
		Short: spec.short,
		Long:  spec.long,
		Args:  cobraargs.NoExtraArguments,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if spec.gen1Only && !selected.gen1 {
				return errors.New("укажите профиль --gen1")
			}
			if err := selected.validate(); err != nil {
				return err
			}
			if spec.validate != nil {
				if err := spec.validate(cmd); err != nil {
					return err
				}
			}
			ownerDSN, err := validatedMigrationDSN(opts)
			if err != nil {
				return err
			}
			executorDSN := os.Getenv(selected.executorDSNEnv)
			if executorDSN == "" || !config.DSNNamesAHost(executorDSN) {
				return errors.New("--executor-dsn-from-env должен указывать на DSN executor с заданным хостом")
			}
			delivery, err := loadMigrationDelivery(selected.manifestDir)
			if err != nil {
				return err
			}
			ctx, cancel := context.WithTimeout(cmd.Context(), 30*time.Second)
			defer cancel()
			owner, err := pgxpool.New(ctx, ownerDSN)
			if err != nil {
				return errors.New("не удалось разобрать DSN владельца миграций")
			}
			defer owner.Close()
			executor, err := pgxpool.New(ctx, executorDSN)
			if err != nil {
				return errors.New("не удалось разобрать DSN executor")
			}
			defer executor.Close()
			repo := kanamepg.New(owner, nil)
			target, err := selected.load(ctx, repo, kanamepg.NewCatalogRepo(owner), delivery.manifests)
			if err != nil {
				return err
			}
			id := target.Bundle.Identity()
			if err := spec.install(repo, ctx, kanamepg.New(executor, nil), target); err != nil {
				return fmt.Errorf("%s (model %s, catalog %s, projector %s, revision %d, digest %q): %w",
					spec.action, id.ModelID, id.CatalogID, id.ProjectorVersion, target.Revision, target.Digest, err)
			}
			profile := "gen1"
			if selected.full {
				profile = "full"
			}
			return json.NewEncoder(cmd.OutOrStdout()).Encode(struct {
				Action   string                 `json:"action"`
				Profile  string                 `json:"profile"`
				Identity grantcoverage.Identity `json:"identity"`
				Revision int64                  `json:"revision,omitempty"`
				Digest   string                 `json:"digest,omitempty"`
			}{spec.action, profile, id, target.Revision, target.Digest})
		},
	}
	flags := cmd.Flags()
	flags.BoolVar(&selected.gen1, "gen1", false, "Текущий Gen1 bundle в PREPARED или ACTIVE")
	flags.BoolVar(&selected.imageOnly, "image-only", false, "Использовать канон установленного образа")
	flags.StringVar(&selected.manifestDir, "manifest-dir", "", "Каталог фактически доставленных манифестов")
	if !spec.gen1Only {
		flags.BoolVar(&selected.full, "full", false, "Текущий ACTIVE FULL bundle")
		flags.BoolVar(&selected.publication, "publication", false, "Использовать текущую активную редакцию PostgreSQL")
		flags.Int64Var(&selected.expectedRevision, "expected-revision", 0, "При --publication требовать выбранный номер редакции")
		flags.StringVar(&selected.expectedDigest, "expected-digest", "", "При --publication требовать выбранный SHA-256 digest редакции")
	}
	flags.StringVar(&selected.expectedCatalog, "expected-catalog", "", "Требовать выбранный идентификатор каталога")
	flags.StringVar(&selected.runtimeRole, "runtime-role", "", "Существующий обычный LOGIN службы")
	flags.StringVar(&selected.executorRole, "executor-role", "", "Существующий выделенный LOGIN исполнителя")
	flags.StringVar(&selected.executorDSNEnv, "executor-dsn-from-env", "", "Имя переменной с DSN executor, который может подключаться к базе")
	return cmd
}

func (selected writerEnrollmentOptions) validate() error {
	if selected.gen1 == selected.full {
		return errors.New("укажите ровно один профиль: --gen1 или --full")
	}
	sources := 0
	for _, set := range []bool{selected.imageOnly, selected.manifestDir != "", selected.publication} {
		if set {
			sources++
		}
	}
	if sources != 1 {
		return errors.New("укажите ровно один источник модели: --manifest-dir, --image-only или --publication")
	}
	if selected.publication && !selected.full {
		return errors.New("--publication требует --full")
	}
	if selected.expectedRevision < 0 || (!selected.publication && (selected.expectedRevision != 0 || selected.expectedDigest != "")) ||
		(selected.expectedDigest != "" && !credentialPublicationDigest.MatchString(selected.expectedDigest)) {
		return errors.New("--expected-revision и --expected-digest принимают номер и SHA-256 digest редакции --publication")
	}
	if selected.expectedCatalog != "" && !enrollmentSHA256.MatchString(selected.expectedCatalog) {
		return errors.New("--expected-catalog принимает SHA-256 идентификатор каталога")
	}
	if strings.TrimSpace(selected.runtimeRole) == "" || strings.TrimSpace(selected.executorRole) == "" || selected.runtimeRole == selected.executorRole {
		return errors.New("--runtime-role и --executor-role должны указывать на разные существующие LOGIN")
	}
	if !credentialExecutorDSNEnvName.MatchString(selected.executorDSNEnv) {
		return errors.New("укажите имя переменной окружения в --executor-dsn-from-env")
	}
	return nil
}

func (selected writerEnrollmentOptions) load(ctx context.Context, repo *kanamepg.Repository, catalogReader *kanamepg.CatalogRepo, manifests []*manifest.Manifest) (kanamepg.WriterEnrollment, error) {
	target := kanamepg.WriterEnrollment{Full: selected.full, RuntimeRole: selected.runtimeRole, ExecutorRole: selected.executorRole}
	if selected.publication {
		publication, err := repo.LoadPublicationAuthorityBundle(ctx)
		if err != nil {
			return target, err
		}
		if (selected.expectedRevision != 0 && selected.expectedRevision != publication.Revision) ||
			(selected.expectedDigest != "" && selected.expectedDigest != publication.Digest) {
			return target, kaname.ErrSemanticIdentityUnavailable
		}
		target.Bundle, target.Revision, target.Digest = publication.Bundle, publication.Revision, publication.Digest
	} else {
		source, report, err := modelcompose.Compose(authzmodel.DSL, manifests)
		if err != nil {
			return target, err
		}
		rows, err := catalogReader.ReadCatalogHalves(ctx)
		if err != nil {
			return target, err
		}
		target.Bundle, target.Editions, err = authorityDeliveredBundle(ctx, source, report.KeyTerms, manifests, rows)
		if err != nil {
			return target, err
		}
	}
	if selected.expectedCatalog != "" && selected.expectedCatalog != target.Bundle.Identity().CatalogID {
		return target, kaname.ErrSemanticIdentityUnavailable
	}
	return target, nil
}
