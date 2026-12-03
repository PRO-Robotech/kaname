// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"reflect"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	"github.com/jackc/pgx/v5"
)

type restoreRegistrationOwners []kaname.ProducerSource

func readRestoreRegistrationOwners(ctx context.Context, tx pgx.Tx, bundle *granteffect.Bundle,
	target domain.Subject, budget *relverdict.AdministrativeReadBudget, covered func(domain.AccountID) error,
) (restoreRegistrationOwners, error) {
	var sources restoreRegistrationOwners
	cursor := ""
	seen := map[string]bool{"": true}
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if err := chargeNativePolicyBudget(budget, 0, 1); err != nil {
			return nil, err
		}
		limit := min(kaname.MaxCanonicalSourcePage, budget.RemainingRows())
		if limit == 0 {
			return nil, kaname.ErrSourceReadLimit
		}
		page, next, err := readProducerSources(ctx, tx, bundle, covered, kaname.CanonicalSourceFilter{
			Actor: target, After: cursor, Limit: limit,
		}, nil, nil, false)
		if err != nil {
			return nil, err
		}
		if page.Cost.Reads < 1 || page.Cost.Rows < len(page.Sources) {
			return nil, kaname.ErrCanonicalSourceInvalid
		}
		if err = chargeNativePolicyBudget(budget, page.Cost.Rows, page.Cost.Reads-1); err != nil {
			return nil, err
		}
		for _, source := range page.Sources {
			r := source.Receipt
			if r.Kind != domain.RegistrationOwnerReceipt || r.Subject != target || source.Identity != bundle.Identity() {
				return nil, kaname.ErrCanonicalSourceInvalid
			}
			if source.Issue != "" {
				// A canonical receipt that disagrees with its live projection
				// cannot establish the absence of usable owner authority.
				return nil, kaname.ErrSourceUnconfirmed
			}
		}
		sources = append(sources, page.Sources...)
		if next == "" {
			return sources, nil
		}
		if seen[next] {
			return nil, kaname.ErrCanonicalSourceInvalid
		}
		seen[next] = true
		cursor = next
	}
}

func (p restoreRegistrationOwners) declare(actor domain.Subject, q *nativePolicyQuestions) error {
	for _, source := range p {
		for _, registered := range source.Receipt.Scopes {
			scope := domain.ScopeAnchor{Type: "account", ID: registered.AccountID}
			if registered.ProjectID != "" {
				scope = domain.ScopeAnchor{Type: "project", ID: registered.ProjectID}
			}
			if err := q.scopeAdmin(actor, scope); err != nil {
				return err
			}
			if err := q.createBinding(actor, scope); err != nil {
				return err
			}
		}
	}
	return nil
}

func (p restoreRegistrationOwners) addScope(plan *policyPlan) {
	for _, source := range p {
		for _, scope := range source.Receipt.Scopes {
			plan.add(scope.AccountID, "", false)
		}
	}
}

func (p restoreRegistrationOwners) recheck(ctx context.Context, w *authorityWriteTx, bundle *granteffect.Bundle,
	target domain.Subject, budget *relverdict.AdministrativeReadBudget,
) error {
	actual, err := readRestoreRegistrationOwners(ctx, w.tx, bundle, target, budget, w.canonicalCoverage)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(p, actual) {
		return kaname.ErrAuthorityClassificationChanged
	}
	return nil
}
