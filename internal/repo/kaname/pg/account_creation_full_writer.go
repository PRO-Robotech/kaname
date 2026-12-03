// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"encoding/json"
	"maps"
	"time"

	"github.com/PRO-Robotech/kaname/internal/domain"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
)

func (w *preparedCRUDWriter) insertProtectedAccount(ctx context.Context, target domain.Account) (domain.Account, error) {
	var empty domain.Account
	if w == nil || !w.lifetime.valid(w.authorityWriteTx, w.bundle) {
		return empty, accountCreationWriteError(kaname.ErrSourceUnconfirmed, target)
	}
	input, err := json.Marshal(target)
	if err != nil {
		return empty, err
	}
	budget := w.producerBudget
	if err := chargeNativePolicyBudget(budget, 0, 1); err != nil {
		return empty, accountCreationWriteError(err, target)
	}
	var result struct {
		Account struct {
			ID           domain.AccountID   `json:"id"`
			OwnerUserID  domain.UserID      `json:"owner_user_id"`
			Name         domain.AccountName `json:"name"`
			Description  domain.Description `json:"description"`
			Labels       domain.Labels      `json:"labels"`
			AccessLabels domain.Labels      `json:"access_labels"`
			CreatedAt    time.Time          `json:"created_at"`
		} `json:"account"`
		DecisionAt time.Time `json:"decision_at"`
		Rows       int       `json:"rows"`
		Reads      int       `json:"reads"`
	}
	const query = `SELECT kaname.authority_account_create_full_protected_insert_v1($1::jsonb,$2,$3)`
	if err := w.tx.QueryRow(ctx, query, input, budget.RemainingRows(), budget.RemainingReads()).Scan(&result); err != nil {
		return empty, accountCreationAttemptError(ctx, err, target)
	}
	if err := chargeNativePolicyBudget(budget, result.Rows, result.Reads); err != nil {
		return empty, accountCreationWriteError(err, target)
	}
	row := result.Account
	if result.Rows < 1 || result.Reads < 1 || !result.DecisionAt.Equal(w.lifetime.at) ||
		!row.CreatedAt.Equal(w.transactionAt) || row.ID != target.ID || row.OwnerUserID != target.OwnerUserID ||
		row.Name != target.Name || row.Description != target.Description || row.Labels == nil ||
		!maps.Equal(row.Labels, target.Labels) || !maps.Equal(row.AccessLabels, target.AccessLabels) {
		return empty, accountCreationWriteError(kaname.ErrSourceUnconfirmed, target)
	}
	w.ownerFKHint = string(row.OwnerUserID)
	return domain.Account{
		ID: row.ID, OwnerUserID: row.OwnerUserID, Name: row.Name, Description: row.Description,
		Labels: row.Labels, AccessLabels: row.AccessLabels, CreatedAt: row.CreatedAt,
	}, ctx.Err()
}

func accountCreationAttemptError(ctx context.Context, err error, target domain.Account) error {
	if preparedSingleEntry(ctx) && preparedRetryable(err, false) {
		// The executor needs the original conflict until it completes rollback and restages.
		return err
	}
	return accountCreationWriteError(err, target)
}
