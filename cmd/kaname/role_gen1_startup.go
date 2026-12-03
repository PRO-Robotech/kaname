// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"fmt"

	roleapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/role"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
)

func wireGen1RoleMutations(ctx context.Context, handler *roleapp.Handler, primary *kanamepg.Repository,
	seat *kanamepg.EnrolledBindingMetadataWriter, full *fullStartupProfile) error {
	if full != nil {
		return nil
	}
	required, err := primary.RoleGen1MutationRequired(ctx)
	if err != nil {
		return fmt.Errorf("role Gen1 mutation storage: %w", err)
	}
	if !required {
		return nil
	}
	if handler == nil {
		return fmt.Errorf("role Gen1 mutation handler: %w", kaname.ErrSemanticIdentityUnavailable)
	}
	command, err := kanamepg.NewEnrolledRoleMutationWriter(ctx, seat)
	if err != nil {
		return fmt.Errorf("role Gen1 mutation enrollment: %w", err)
	}
	handler.WithRoleMutationCommand(command)
	return nil
}
