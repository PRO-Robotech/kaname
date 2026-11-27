// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"slices"

	"github.com/PRO-Robotech/kaname/internal/domain"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	"github.com/jackc/pgx/v5"
)

func holdUserUnblockNativeScope(ctx context.Context, tx pgx.Tx, budget *relverdict.AdministrativeReadBudget) error {
	if err := chargeNativePolicyBudget(budget, 2, 2); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `LOCK TABLE kaname.resource_scope_edge IN ACCESS SHARE MODE`); err != nil {
		return err
	}
	var nativeAncestry bool
	if err := tx.QueryRow(ctx, `SELECT kaname._authority_metadata_access_label_frontier_storage_v1()`).Scan(&nativeAncestry); err != nil {
		return err
	}
	if !nativeAncestry {
		return kaname.ErrSourceUnconfirmed
	}
	return ctx.Err()
}

// These are the two binding branches of userReader.ListAccountsForUser,
// which expose account IDs even for an expired carrier still marked ACTIVE.
// The holder set and every returned ID are held by the prior global locks.
func readUserUnblockDisclosedAccounts(ctx context.Context, tx pgx.Tx, target domain.Subject,
	budget *relverdict.AdministrativeReadBudget,
) ([]domain.AccountID, error) {
	if err := chargeNativePolicyBudget(budget, 0, 1); err != nil {
		return nil, err
	}
	rows, err := tx.Query(ctx, `
SELECT resource_id FROM ONLY kaname.access_bindings
 WHERE subject_type='user' AND subject_id=$1 AND resource_type='account' AND status='ACTIVE'
UNION ALL
SELECT s.resource_id FROM ONLY kaname.access_binding_subjects s JOIN ONLY kaname.access_bindings b ON b.id=s.binding_id
 WHERE s.subject_type='user' AND s.subject_id=$1 AND s.resource_type='account' AND b.status='ACTIVE'
LIMIT $2`, target.ID, budget.RemainingRows()+1)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.AccountID
	for rows.Next() {
		if err = chargeNativePolicyBudget(budget, 1, 0); err != nil {
			return nil, err
		}
		var id domain.AccountID
		if err = rows.Scan(&id); err != nil {
			return nil, err
		}
		if !nativeQuestionToken(string(id)) {
			return nil, kaname.ErrSourceUnconfirmed
		}
		out = append(out, id)
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	slices.Sort(out)
	return slices.Compact(out), ctx.Err()
}
