// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/grantsource"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
)

type MembershipResumeSourcesProbe struct {
	Population   grantsource.MembershipResumePopulation
	AccountOwner domain.UserID
	Folded       int
}

func DiscoverMembershipResumeSourcesForTest(ctx context.Context, tx pgx.Tx, pair grantsource.MembershipResumePair) (
	MembershipResumeSourcesProbe, func(context.Context, pgx.Tx, time.Time) (MembershipResumeSourcesProbe, error), error,
) {
	sources, err := discoverMembershipResumeSources(ctx, tx, membershipResumeTarget{
		membership: pair.MembershipID, account: pair.AccountID, user: pair.UserID,
		incarnation: pair.Incarnation, revision: pair.Revision,
	}, &relverdict.AdministrativeReadBudget{})
	if err != nil {
		return MembershipResumeSourcesProbe{}, nil, err
	}
	initial := MembershipResumeSourcesProbe{Population: sources.population, AccountOwner: sources.accountOwner}
	return initial, func(ctx context.Context, tx pgx.Tx, at time.Time) (MembershipResumeSourcesProbe, error) {
		held, err := sources.recheck(ctx, tx, &relverdict.AdministrativeReadBudget{})
		if err != nil {
			return MembershipResumeSourcesProbe{}, err
		}
		decision, err := held.sourcesAt(at)
		if err != nil {
			return MembershipResumeSourcesProbe{}, err
		}
		return MembershipResumeSourcesProbe{Population: decision.population, AccountOwner: held.sources.accountOwner, Folded: len(decision.folded)}, nil
	}, nil
}
