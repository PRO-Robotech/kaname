// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package cluster

import (
	"context"

	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname"
)

type clusterReadSnapshot interface {
	kaname.ResourceSnapshot
	kaname.OperationSessions
	grantReader
	GetCluster(context.Context) (domain.Cluster, error)
}

// clusterAdminRead resolves and authorizes cluster reads on the same
// primary snapshot that supplies the singleton and roster.
type clusterAdminRead struct {
	repo kaname.Repository
}

func (r clusterAdminRead) open(ctx context.Context) (clusterReadSnapshot, error) {
	if err := authzguard.RequireAuthenticated(ctx); err != nil {
		return nil, err
	}
	source, ok := r.repo.(interface {
		OpenResourceSnapshot(context.Context) (kaname.ResourceSnapshot, error)
	})
	if !ok {
		return nil, iamerr.ErrUnavailable
	}
	snapshot, err := source.OpenResourceSnapshot(ctx)
	if err != nil {
		return nil, err
	}
	read, ok := snapshot.(clusterReadSnapshot)
	if !ok {
		_ = snapshot.Rollback(ctx)
		return nil, iamerr.ErrUnavailable
	}
	if err := authorizeClusterRead(ctx, read); err != nil {
		_ = snapshot.Rollback(ctx)
		return nil, err
	}
	return read, nil
}

func authorizeClusterRead(ctx context.Context, read clusterReadSnapshot) error {
	login, verified, err := authzguard.ResolveReadLogin(ctx, read)
	if err != nil {
		return err
	}
	if !verified || login.Account != "" {
		return authzguard.PermissionDenied()
	}
	return requireClusterSystemAdmin(ctx, read)
}

func (r clusterAdminRead) Get(ctx context.Context) (domain.Cluster, error) {
	read, err := r.open(ctx)
	if err != nil {
		return domain.Cluster{}, err
	}
	defer func() { _ = read.Rollback(ctx) }()
	return read.GetCluster(ctx)
}

func (r clusterAdminRead) activeAdmins(ctx context.Context) ([]domain.ClusterAdminEntry, error) {
	read, err := r.open(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = read.Rollback(ctx) }()
	return read.ListActive(ctx)
}
