// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"time"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	"github.com/PRO-Robotech/kaname/internal/grantsource"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	"github.com/jackc/pgx/v5"
)

type UserUnblockHeldSourcesProbe struct {
	At              time.Time
	Bindings        []grantsource.BindingSource
	Direct          []kaname.CanonicalDirectSource
	Groups          []domain.Group
	ReversePaths    int
	ProjectedRoles  int
	LiveFoldedFacts int
}

func CaptureUserUnblockHeldSourcesForTest(ctx context.Context, tx pgx.Tx, bundle *granteffect.Bundle, target domain.UserID, nonce string) (
	func(context.Context) (UserUnblockHeldSourcesProbe, error), error,
) {
	held, err := captureUserUnblockHeldSources(ctx, tx, bundle, target, nonce, &relverdict.AdministrativeReadBudget{})
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context) (UserUnblockHeldSourcesProbe, error) {
		out, err := held.decisionSources(ctx)
		if err != nil {
			return UserUnblockHeldSourcesProbe{}, err
		}
		return UserUnblockHeldSourcesProbe{
			At: out.at, Bindings: out.bindings, Direct: out.direct, Groups: out.groups,
			ReversePaths: len(out.scope.ReverseMemberships), ProjectedRoles: len(out.projections),
			LiveFoldedFacts: len(out.folded),
		}, nil
	}, nil
}
