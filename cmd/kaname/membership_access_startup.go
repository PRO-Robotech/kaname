// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/authzsnapshot"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// Enrollment may complete after listeners start. Resolve the writer on each
// command, so rotation also retires a previously usable executor.
type membershipAccessResolver func(context.Context) (*kanamepg.MembershipAccessControl, error)

func (resolve membershipAccessResolver) ChangeMembershipAccess(ctx context.Context, in domain.MembershipAccessChange) (*operations.Operation, error) {
	control, err := resolve(ctx)
	if err != nil || control == nil {
		return nil, status.Error(codes.Unavailable, "membership access control unavailable")
	}
	return control.ChangeMembershipAccess(ctx, in)
}

func (s *services) wireMembershipAccess(primary *kanamepg.Repository, ops *kanamepg.OperationRepo,
	profile *fullStartupProfile, role *kanamepg.RolePolicyWriters, pool *pgxpool.Pool, bundle *granteffect.Bundle,
) {
	ops.WithMembershipAuthority(func(ctx context.Context) (*granteffect.Bundle, *kanamepg.FullWriterContract, error) {
		if profile == nil {
			return bundle, nil, nil
		}
		if profile.publication == nil {
			return profile.bundle, profile.contract, nil
		}
		generations := profile.publication.writers
		if _, pinned := authzsnapshot.FromContext(ctx); !pinned || generations == nil {
			return nil, nil, authzsnapshot.ErrUnconfirmed
		}
		_, generation, err := generations.resolve(ctx)
		if err != nil {
			return nil, nil, err
		}
		return generation.bundle, generation.contract, nil
	})
	var executor *kanamepg.Repository
	if profile == nil && pool != nil {
		executor = kanamepg.New(pool, nil)
	}
	s.membershipHandler.WithAccessControl(membershipAccessResolver(func(ctx context.Context) (*kanamepg.MembershipAccessControl, error) {
		if profile == nil {
			if executor == nil || bundle == nil {
				return nil, authzsnapshot.ErrUnconfirmed
			}
			return kanamepg.NewMembershipAccessControl(ctx, primary, executor, bundle, ops, 0, "")
		}
		if profile.publication == nil {
			return kanamepg.NewEnrolledMembershipAccessControl(ctx, role, ops, 0, "")
		}
		generations := profile.publication.writers
		if _, pinned := authzsnapshot.FromContext(ctx); !pinned || generations == nil {
			return nil, authzsnapshot.ErrUnconfirmed
		}
		pinned, generation, err := generations.resolve(ctx)
		if err != nil {
			return nil, err
		}
		selected, ok := generation.roles.(*kanamepg.RolePolicyWriters)
		if !ok {
			return nil, authzsnapshot.ErrUnconfirmed
		}
		control, err := kanamepg.NewEnrolledMembershipAccessControl(pinned, selected, ops, generation.snapshot.Revision, generation.snapshot.Digest)
		if err != nil {
			return nil, err
		}
		if err = generations.store.ConfirmPin(pinned); err != nil {
			return nil, err
		}
		return control, nil
	}))
}
