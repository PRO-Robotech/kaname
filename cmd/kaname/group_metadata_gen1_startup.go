// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import (
	"context"
	"fmt"

	groupapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/group"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
)

func wireGen1GroupMetadata(ctx context.Context, handler *groupapp.Handler, primary *kanamepg.Repository, seat *kanamepg.EnrolledBindingMetadataWriter, full *fullStartupProfile) error {
	if full != nil {
		return nil
	}
	if err := primary.ValidateGroupGen1MetadataGuard(ctx); err != nil {
		return fmt.Errorf("group metadata storage guard: %w", err)
	}
	if seat == nil {
		return nil
	}
	writer, err := kanamepg.NewEnrolledGroupMetadataWriter(ctx, seat)
	if err != nil {
		return fmt.Errorf("group metadata enrollment: %w", err)
	}
	handler.WithEnrolledGroupMetadata(writer)
	return nil
}
