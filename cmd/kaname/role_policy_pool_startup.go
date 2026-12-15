// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"fmt"
	"math"
	"os"

	coredb "github.com/PRO-Robotech/corelib/db"
	bindingapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/config"
	"github.com/PRO-Robotech/kaname/internal/authzsnapshot"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Пуск службы владеет возвращаемым пулом. При отказе пул закрывается,
// а ошибка завершает пуск.
func prepareRolePolicyPool(ctx context.Context, cfg config.Config, primary *pgxpool.Pool, profile *fullStartupProfile) (*pgxpool.Pool, *kanamepg.RolePolicyWriters, error) {
	settings := cfg.Repository.Postgres.RoleWriter
	if err := settings.Validate(); err != nil {
		return nil, nil, err
	}
	if !settings.Enabled() {
		// The first published generation is read before this pool is configured.
		// Refuse a missing executor here, before any startup writes or listeners.
		if profile != nil {
			if _, err := prepareFullServiceAccountCreation(ctx, profile.primary, nil); err != nil {
				return nil, nil, err
			}
		}
		return nil, nil, nil
	}
	if !cfg.AuthorityProtocol.Participant() {
		return nil, nil, fmt.Errorf("repository.postgres.role-writer requires authority-protocol.participation=participant")
	}
	if primary == nil {
		return nil, nil, fmt.Errorf("repository.postgres.role-writer requires the primary database pool")
	}
	if (profile == nil && cfg.AuthorityProtocol.FullSemantics) || (profile != nil && profile.primary == nil) {
		return nil, nil, fmt.Errorf("repository.postgres.role-writer requires the prepared full startup profile")
	}
	password := "" // У отдельной учётной записи свой пароль.
	if settings.PasswordFromEnv != "" {
		var present bool
		password, present = os.LookupEnv(settings.PasswordFromEnv)
		if !present || password == "" {
			return nil, nil, fmt.Errorf("repository.postgres.role-writer.password-from-env is missing or empty")
		}
	}
	// Копия настроек сохраняет адрес, TLS и поведение основного пула.
	roleConfig := primary.Config()
	roleConfig.ConnConfig.User = settings.User
	roleConfig.ConnConfig.Password = password
	if maxConns := settings.MaxConns; maxConns > 0 {
		if maxConns > math.MaxInt32 {
			return nil, nil, fmt.Errorf("repository.postgres.role-writer.max-conns must be zero or a positive int32")
		}
		roleConfig.MaxConns = int32(maxConns)
	}
	roleConfig.MinConns = min(roleConfig.MinConns, roleConfig.MaxConns)
	roleConfig.MinIdleConns = min(roleConfig.MinIdleConns, roleConfig.MaxConns)
	// До открытия второго пула проверяем общий бюджет реплик и подписок.
	total := int64(primary.Config().MaxConns) + int64(roleConfig.MaxConns)
	if total <= 0 || total > 1<<31-1 {
		return nil, nil, fmt.Errorf("repository.postgres.role-writer: combined pool cap exceeds int32")
	}
	ceiling, err := coredb.ReadConnCeiling(ctx, primary)
	if err != nil {
		return nil, nil, fmt.Errorf("role-writer database connection ceiling: %w", err)
	}
	if err := connBudgetComplaint(int32(total), cfg.Repository.Postgres.ReplicaBudget, cfg.APIServer.Subscription.MaxStreams, ceiling); err != nil {
		return nil, nil, fmt.Errorf("repository.postgres.role-writer.max-conns included in combined pool cap: %w", err)
	}
	pool, err := pgxpool.NewWithConfig(ctx, roleConfig)
	if err != nil {
		return nil, nil, fmt.Errorf("role-writer pool creation: %w", err)
	}
	success := false
	defer func() {
		if !success {
			pool.Close()
		}
	}()
	if err := pool.Ping(ctx); err != nil {
		return nil, nil, fmt.Errorf("role-writer pool ping: %w", err)
	}
	if profile == nil {
		success = true
		return pool, nil, nil
	}
	if publication := profile.publication; publication != nil {
		// Проверяем отдельный LOGIN на той же редакции до запуска workers.
		// Следующие редакции построят свой контракт на этом же ограниченном пуле.
		pinned, err := authzsnapshot.WithContext(ctx, publication.snapshot)
		if err != nil {
			return nil, nil, err
		}
		writers := newPublishedWriterGenerations(primary, publication.writers.repo, publication.store)
		writers.rolePool = pool
		if _, _, err := writers.resolve(pinned); err != nil {
			return nil, nil, fmt.Errorf("published role-writer dependency: %w", err)
		}
		publication.writers = writers
		success = true
		return pool, nil, nil
	}
	repository := kanamepg.New(pool, nil)
	contract, err := kanamepg.NewFullWriterContract(ctx, repository, profile.bundle)
	if err != nil {
		return nil, nil, fmt.Errorf("role-writer full contract: %w", err)
	}
	repository, err = repository.WithFullWriterContract(contract)
	if err != nil {
		return nil, nil, err
	}
	writers, err := kanamepg.NewRolePolicyWriters(ctx, profile.primary, repository, profile.bundle)
	if err != nil {
		return nil, nil, fmt.Errorf("role-writer dependency: %w", err)
	}
	success = true
	return pool, writers, nil
}

func prepareEnrolledBindingMetadata(ctx context.Context, primary *kanamepg.Repository, seat *pgxpool.Pool, profile *fullStartupProfile, model preparedModel) (*kanamepg.EnrolledBindingMetadataWriter, error) {
	if seat == nil || profile != nil {
		return nil, nil
	}
	bundle, err := primary.LoadAuthorityBundle(ctx, model.text, model.report.KeyTerms...)
	if err != nil {
		return nil, fmt.Errorf("binding metadata role-writer bundle: %w", err)
	}
	writer, err := kanamepg.NewEnrolledBindingMetadataWriter(ctx, primary, kanamepg.New(seat, nil), bundle)
	if err != nil {
		return nil, fmt.Errorf("binding metadata role-writer enrollment: %w", err)
	}
	return writer, nil
}

// The binding metadata installation enrolls the closed create command on the same seat.
func wireGen1BindingCreation(ctx context.Context, h *bindingapp.Handler, seat *kanamepg.EnrolledBindingMetadataWriter) error {
	if seat == nil {
		return nil
	}
	writer, err := kanamepg.NewEnrolledBindingCreation(ctx, seat)
	if err != nil {
		return fmt.Errorf("binding creation role-writer enrollment: %w", err)
	}
	h.WithEnrolledBindingCreation(writer)
	return nil
}
