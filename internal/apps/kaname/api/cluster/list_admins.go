// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package cluster

// list_admins.go — ListAdminsUseCase (InternalClusterService.ListAdmins).
//
// Synchronous read-only RPC. Returns all currently-active cluster admin grants
// with denormalised user fields (email, display_name) resolved by the SQL JOIN
// in ClusterAdminGrantReader.ListActive.

import (
	"context"

	"github.com/PRO-Robotech/kaname/internal/domain"
)

// ListAdminsUseCase — reads all active cluster admin grants.
type ListAdminsUseCase struct {
	readActive func(context.Context) ([]domain.ClusterAdminEntry, error)
}

// NewListAdminsUseCase — constructor.
func NewListAdminsUseCase(r grantReader) *ListAdminsUseCase {
	return &ListAdminsUseCase{readActive: r.ListActive}
}

// Execute — returns the slice of active ClusterAdminEntry rows.
func (uc *ListAdminsUseCase) Execute(ctx context.Context) ([]domain.ClusterAdminEntry, error) {
	return uc.readActive(ctx)
}
