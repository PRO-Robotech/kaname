// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"slices"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/grantpolicy"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	"github.com/jackc/pgx/v5"
)

type serviceAccountRestoreDelegations []serviceAccountRestoreDelegation

type serviceAccountRestoreDelegation struct {
	id, xmin, ctid string
	scope          domain.ScopeAnchor
	issuerGuard    string
}

// ActiveFor and delegated withdrawal use the ACTIVE status without a clock
// predicate. The partial unique index permits one active row per account.
func captureServiceAccountRestoreDelegations(ctx context.Context, tx pgx.Tx, target domain.Subject, budget *relverdict.AdministrativeReadBudget) (serviceAccountRestoreDelegations, error) {
	if target.Type != domain.SubjectTypeServiceAccount || target.Validate() != nil || !nativeQuestionToken(string(target.ID)) {
		return nil, kaname.ErrCanonicalSourceInvalid
	}
	if err := chargeNativePolicyBudget(budget, 0, 1); err != nil {
		return nil, err
	}
	limit := min(budget.RemainingRows(), policyDiscoveryGuards)
	rows, err := tx.Query(ctx, `SELECT g.id,g.account_id,g.delegated_by_type,g.delegated_by_id,g.xmin::text,g.ctid::text
	 FROM ONLY kaname.grant_delegations g WHERE g.delegate_id=$1 AND g.status='ACTIVE'
	 ORDER BY g.account_id COLLATE "C",g.id COLLATE "C" LIMIT $2`, string(target.ID), limit+1)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out serviceAccountRestoreDelegations
	previousAccount := ""
	for rows.Next() {
		if err = chargeNativePolicyBudget(budget, 1, 0); err != nil {
			return nil, err
		}
		if len(out) == limit {
			return nil, kaname.ErrSourceReadLimit
		}
		var row serviceAccountRestoreDelegation
		var issuerType, issuerID string
		if err = rows.Scan(&row.id, &row.scope.ID, &issuerType, &issuerID, &row.xmin, &row.ctid); err != nil {
			return nil, err
		}
		typ, _ := domain.SubjectTypeOfPrincipal(issuerType)
		issuer := domain.Subject{Type: typ, ID: domain.SubjectID(issuerID)}
		if !nativeQuestionToken(row.id) || row.scope.ID <= previousAccount || !nativeQuestionToken(row.scope.ID) ||
			(typ != domain.SubjectTypeUser && typ != domain.SubjectTypeServiceAccount) || issuer.Validate() != nil || !nativeQuestionToken(issuerID) {
			return nil, kaname.ErrCanonicalSourceInvalid
		}
		previousAccount = row.scope.ID
		row.scope.Type = "account"
		// Use the stored actor type for the same key as authority_policy_keys.
		row.issuerGuard = issuerType + ":" + issuerID
		out = append(out, row)
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	return out, ctx.Err()
}

func (s serviceAccountRestoreDelegations) predeclare(actor domain.Subject, questions *nativePolicyQuestions) error {
	for _, source := range s {
		if err := questions.scopeAdmin(actor, source.scope); err != nil {
			return err
		}
	}
	return nil
}

func (s serviceAccountRestoreDelegations) addScope(plan *policyPlan) {
	// The state writer's exclusive target epoch protects even the empty result.
	for _, source := range s {
		plan.add(source.scope.ID, source.issuerGuard, false)
	}
}

func (s serviceAccountRestoreDelegations) recheck(ctx context.Context, tx pgx.Tx, target domain.Subject, budget *relverdict.AdministrativeReadBudget) error {
	actual, err := captureServiceAccountRestoreDelegations(ctx, tx, target, budget)
	if err != nil {
		return err
	}
	if !slices.Equal(s, actual) {
		return kaname.ErrAuthorityClassificationChanged
	}
	return nil
}

func (s serviceAccountRestoreDelegations) authorize(ctx context.Context, w kaname.SemanticAuthorityWriter, actor domain.Subject) error {
	// An active row restores the delegate's withdrawal path regardless of its
	// issuer's current authority. New delegated grants still check the issuer.
	// Restore each account's delegation under the same standing as Create.
	for _, source := range s {
		if err := grantpolicy.RequireScopeAdministration(ctx, w, actor, source.scope); err != nil {
			return err
		}
	}
	return ctx.Err()
}
