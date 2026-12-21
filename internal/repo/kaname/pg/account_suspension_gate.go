// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"slices"

	"github.com/PRO-Robotech/kaname/internal/domain"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
)

// LockActiveAccounts checks canonical scopes only after admission to the
// existing writer protocol. A status change must hold the same account
// keys, or the exclusive compatibility fence, through commit. The SELECT
// uses a fresh READ COMMITTED snapshot after the wait. No lock promotion.
func (w *writeTx) LockActiveAccounts(ctx context.Context, scopes ...domain.AccountID) (bool, error) {
	if w.accountAdmission == nil || len(scopes) == 0 || len(scopes) > kaname.MaxAuthorityFenceAccounts {
		return false, nil
	}
	ids := make([]string, 0, len(scopes))
	for _, id := range scopes {
		if id == "" || (w.accountAdmission.mode != kaname.AuthorityFenceGlobal &&
			(w.accountAdmission.mode != kaname.AuthorityFenceAccounts || !slices.Contains(w.accountAdmission.accounts, id))) {
			return false, nil
		}
		ids = append(ids, string(id))
	}
	slices.Sort(ids)
	ids = slices.Compact(ids)
	const q = `SELECT count(*) = cardinality($1::text[])
  FROM kaname.active_account_ids
  WHERE account_id=ANY($1::text[])`
	var ok bool
	if err := w.tx.QueryRow(ctx, q, ids).Scan(&ok); err != nil {
		return false, mapErr(err, "LockActiveAccounts", "")
	}
	return ok, nil
}
