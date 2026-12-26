// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"time"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
)

type publishedInstallationRepository struct {
	kaname.Repository
	writers *publishedWriterGenerations
}

func (r publishedInstallationRepository) InstallationAuthorityWriter(ctx context.Context, kind kaname.AuthorityOperation) (kaname.Writer, error) {
	pinned, generation, err := r.writers.resolve(ctx)
	if err != nil {
		return nil, err
	}
	return generation.repo.InstallationAuthorityWriter(pinned, kind)
}

func newOrphanScopeSweeper(repo kaname.Repository, store seed.OrphanScopeStore, cfg seed.OrphanScopeConfig, publication *publishedStartupProfile) *seed.OrphanScopeSweeper {
	if publication != nil {
		repo = publishedInstallationRepository{Repository: repo, writers: publication.writers}
	}
	return seed.NewOrphanScopeSweeper(repo, store, cfg)
}

func maintenancePollInterval(revision string) time.Duration {
	if revision == "" {
		// An unstamped process has no marker to check. Each call scans.
		return 5 * time.Minute
	}
	// The marker is fresh for five minutes after completion. Poll sooner so
	// a tick just before expiry cannot defer the next scan for five minutes.
	return 30 * time.Second
}

func pollMaintenance(ctx context.Context, triggerShutdown func(), ticks <-chan time.Time, run func(context.Context) error) error {
	return superviseStartupTask(ctx, triggerShutdown, func(ctx context.Context) error {
		for {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-ticks:
				if err := ctx.Err(); err != nil {
					return err
				}
				if err := run(ctx); err != nil {
					return err
				}
			}
		}
	})
}
