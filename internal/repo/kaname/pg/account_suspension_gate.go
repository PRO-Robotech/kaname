// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"errors"
	"slices"

	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	"github.com/jackc/pgx/v5"
)

// LockActiveAccounts checks canonical scopes only after admission to the
// existing writer protocol. A status change must hold the same account
// keys, or the exclusive compatibility fence, through commit. The SELECT
// uses a fresh READ COMMITTED snapshot after the wait. No lock promotion.
func (w *writeTx) LockActiveAccounts(ctx context.Context, scopes ...domain.AccountID) (bool, error) {
	return w.activeAccounts(ctx, w.accountAdmission, scopes)
}

// requireActiveEffect is called after the final source comparison. A zero
// or uncovered account is a broken plan, never an implicit global scope.
func (w *authorityWriteTx) requireActiveEffect(ctx context.Context, id domain.AccountID, budget *relverdict.AdministrativeReadBudget) error {
	if w == nil || w.writeTx == nil || w.closed || id == "" || !w.fence.coversAccount(id) {
		return kaname.ErrSourceUnconfirmed
	}
	if err := chargeNativePolicyBudget(budget, 1, 1); err != nil {
		return err
	}
	ok, err := w.activeAccounts(ctx, &w.fence, []domain.AccountID{id})
	if err != nil {
		return err
	}
	if !ok {
		return iamerr.ErrPermissionDenied
	}
	return nil
}

func (f *authorityFence) coversAccount(id domain.AccountID) bool {
	return f != nil && (f.mode == kaname.AuthorityFenceGlobal ||
		f.mode == kaname.AuthorityFenceAccounts && slices.Contains(f.accounts, id))
}

// A missing group must keep the original not-found and deletion cleanup
// paths. For a live group, only its own account is the mutation target.
func (w *authorityWriteTx) requireActiveGroup(ctx context.Context, id domain.GroupID, budget *relverdict.AdministrativeReadBudget) error {
	if err := chargeNativePolicyBudget(budget, 1, 1); err != nil {
		return err
	}
	var owner domain.AccountID
	err := w.tx.QueryRow(ctx, `SELECT account_id FROM ONLY kaname.groups WHERE id=$1`, id).Scan(&owner)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	return w.requireActiveEffect(ctx, owner, budget)
}

func (w *authorityWriteTx) requireActiveProject(ctx context.Context, id domain.ProjectID, budget *relverdict.AdministrativeReadBudget) error {
	if err := chargeNativePolicyBudget(budget, 1, 1); err != nil {
		return err
	}
	var owner domain.AccountID
	if err := w.tx.QueryRow(ctx, `SELECT account_id FROM ONLY kaname.projects WHERE id=$1`, id).Scan(&owner); err != nil {
		return err
	}
	return w.requireActiveEffect(ctx, owner, budget)
}

func (w *authorityWriteTx) requireActiveRole(ctx context.Context, r domain.Role, budget *relverdict.AdministrativeReadBudget) error {
	switch {
	case r.IsSystem && string(r.ClusterID) == domain.ClusterSingletonID && r.AccountID == "" && r.ProjectID == "":
		return nil
	case !r.IsSystem && r.ClusterID == "" && r.AccountID != "" && r.ProjectID == "":
		return w.requireActiveEffect(ctx, r.AccountID, budget)
	case !r.IsSystem && r.ClusterID == "" && r.AccountID == "" && r.ProjectID != "":
		return w.requireActiveProject(ctx, r.ProjectID, budget)
	default:
		return kaname.ErrSourceUnconfirmed
	}
}

// Binding authority follows the target, independent of the role's tier
// or a recipient's memberships. For updates and withdrawals b is locked OLD.
func (w *authorityWriteTx) requireActiveBinding(ctx context.Context, b domain.AccessBinding, budget *relverdict.AdministrativeReadBudget) error {
	switch {
	case b.Scope == domain.ScopeCluster && b.ResourceType == "cluster" && b.ResourceID == domain.ClusterSingletonID:
		return nil
	case b.Scope == domain.ScopeAccount && b.ResourceType == "account":
		return w.requireActiveEffect(ctx, domain.AccountID(b.ResourceID), budget)
	case b.Scope == domain.ScopeProject && b.ResourceType == "project":
		return w.requireActiveProject(ctx, domain.ProjectID(b.ResourceID), budget)
	default:
		return kaname.ErrSourceUnconfirmed
	}
}

// Registration locks can cover unrelated carriers. Only the canonical OLD
// and NEW targets (including affected descendants) decide this admission.
// The registration source and model have already been rechecked under the
// signed fence. The status command cannot commit past it until we finish.
func (w *authorityWriteTx) requireActiveRegistration(ctx context.Context, footprint resourceFenceFootprint, denied error) error {
	if w == nil || w.writeTx == nil || w.closed || w.fence.decisionAt.IsZero() || len(footprint.registration) == 0 || denied == nil {
		return kaname.ErrSourceUnconfirmed
	}
	ok, err := w.activeAccounts(ctx, &w.fence, footprint.registration)
	if err != nil {
		return err
	}
	if !ok {
		return denied
	}
	return nil
}

func (w *writeTx) activeAccounts(ctx context.Context, fence *authorityFence, scopes []domain.AccountID) (bool, error) {
	if fence == nil || len(scopes) == 0 || len(scopes) > kaname.MaxAuthorityFenceAccounts {
		return false, nil
	}
	ids := make([]string, 0, len(scopes))
	for _, id := range scopes {
		if id == "" || !fence.coversAccount(id) {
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
