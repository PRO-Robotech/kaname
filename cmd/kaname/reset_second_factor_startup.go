// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"

	"github.com/PRO-Robotech/corelib/operations"
	userapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/user"
	"github.com/PRO-Robotech/kaname/internal/authzsnapshot"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/jackc/pgx/v5/pgxpool"
)

func (s *services) wireResetSecondFactor(primary *kanamepg.Repository, opsRepo operations.Repo,
	profile *fullStartupProfile, role *kanamepg.RolePolicyWriters, seat *pgxpool.Pool, staged *granteffect.Bundle,
) {
	// Enrollment is checked for each initiating request. Services can start
	// before enrollment, and the reset verb begins serving once enabled.
	selectWriter := func(ctx context.Context) (kaname.SignedSecondFactorResetWriter, error) {
		switch {
		case profile == nil && staged == nil:
			return nil, kaname.ErrSemanticIdentityUnavailable
		case profile == nil:
			return kanamepg.NewStagedResetSecondFactorWriter(ctx, primary, kanamepg.New(seat, nil), staged)
		case profile.publication == nil:
			return kanamepg.NewEnrolledResetSecondFactorWriter(ctx, role, 0, "")
		default:
			return selectPublishedResetSecondFactorWriter(ctx, profile.publication.writers)
		}
	}
	s.userHandler.WithResetSecondFactor(userapp.NewSignedResetSecondFactorUseCase(primary, opsRepo, selectWriter))
}

func selectPublishedResetSecondFactorWriter(ctx context.Context, generations *publishedWriterGenerations) (*kanamepg.ResetSecondFactorWriter, error) {
	if _, pinned := authzsnapshot.FromContext(ctx); !pinned || generations == nil {
		return nil, authzsnapshot.ErrUnconfirmed
	}
	pinned, generation, err := generations.resolve(ctx)
	if err != nil {
		return nil, err
	}
	role, ok := generation.roles.(*kanamepg.RolePolicyWriters)
	if !ok {
		return nil, kaname.ErrSemanticIdentityUnavailable
	}
	writer, err := kanamepg.NewEnrolledResetSecondFactorWriter(pinned, role, generation.snapshot.Revision, generation.snapshot.Digest)
	if err != nil {
		return nil, err
	}
	if err := generations.store.ConfirmPin(pinned); err != nil {
		return nil, err
	}
	return writer, nil
}
