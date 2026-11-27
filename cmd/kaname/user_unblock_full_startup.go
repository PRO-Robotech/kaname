// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"

	"github.com/PRO-Robotech/corelib/operations"
	userapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/user"
	"github.com/PRO-Robotech/kaname/internal/authzsnapshot"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
)

func (s *services) wireFullUserUnblock(primary *kanamepg.Repository, opsRepo operations.Repo,
	profile *fullStartupProfile, role *kanamepg.RolePolicyWriters,
) {
	s.userHandler.WithSignedUnblockWriter(primary, opsRepo, func(ctx context.Context) (userapp.SignedUserUnblockWriter, error) {
		if profile.publication == nil {
			return kanamepg.NewEnrolledUserUnblockWriter(ctx, role, 0, "")
		}
		return selectPublishedUserUnblockWriter(ctx, profile.publication.writers)
	})
}

func selectPublishedUserUnblockWriter(ctx context.Context, generations *publishedWriterGenerations) (*kanamepg.UserUnblockWriter, error) {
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
	writer, err := kanamepg.NewEnrolledUserUnblockWriter(pinned, role, generation.snapshot.Revision, generation.snapshot.Digest)
	if err != nil {
		return nil, err
	}
	if err := generations.store.ConfirmPin(pinned); err != nil {
		return nil, err
	}
	return writer, nil
}
