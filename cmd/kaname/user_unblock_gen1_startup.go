// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"

	"github.com/PRO-Robotech/corelib/operations"
	userapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/user"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/jackc/pgx/v5/pgxpool"
)

func (s *services) wireGen1UserUnblock(primary *kanamepg.Repository, opsRepo operations.Repo,
	seat *pgxpool.Pool, bundle *granteffect.Bundle,
) {
	var executor *kanamepg.Repository
	if seat != nil {
		executor = kanamepg.New(seat, nil)
	}
	s.userHandler.WithSignedUnblockWriter(primary, opsRepo, func(ctx context.Context) (userapp.SignedUserUnblockWriter, error) {
		if executor == nil || bundle == nil {
			return nil, kaname.ErrSemanticIdentityUnavailable
		}
		// The owner can enroll the finite command after the listeners start.
		writer, err := kanamepg.NewStagedUserUnblockWriter(ctx, primary, executor, bundle)
		if err != nil {
			return nil, err
		}
		return writer, nil
	})
}
