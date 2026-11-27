// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"fmt"

	"github.com/PRO-Robotech/kaname/internal/granteffect"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/jackc/pgx/v5/pgxpool"
)

func (s *services) wireGen1ProjectCreation(primary *kanamepg.Repository, seat *pgxpool.Pool, bundle *granteffect.Bundle) error {
	if s.projectCreate == nil {
		return fmt.Errorf("project creation authority participant public handler is absent")
	}
	var executor *kanamepg.Repository
	if seat != nil {
		executor = kanamepg.New(seat, nil)
	}
	s.projectCreate.WithProjectCreateCommandLoader(func(ctx context.Context) (kaname.ProjectCreationWriter, error) {
		if executor == nil || bundle == nil {
			return nil, kaname.ErrSemanticIdentityUnavailable
		}
		// The owner may enroll the command after the listeners start. Verify
		// the bound pair before the public request can enqueue any work.
		return kanamepg.NewStagedProjectCreation(ctx, primary, executor, bundle)
	})
	return nil
}
