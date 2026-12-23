// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"errors"
	"maps"
	"slices"

	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
)

// A reconciliation may read unrelated bindings, roles and ledger holders.
// Collect only the targets of pending grants, new writes and the generation
// being retired. Clearing a pending generation can itself make a grant live.
// The expired branch only retracts rights. Expiry has its own locked writer.
func (p *resourceObjectPreparation) reconcileAccounts(ctx context.Context, parents *resourceParentCapture) ([]domain.AccountID, error) {
	if p.effects == nil || p.root == nil {
		return nil, kaname.ErrSourceUnconfirmed
	}
	targets := make(map[domain.ResourceRef]bool)
	facts := make(map[string]bool)
	for _, ref := range p.generation.outputRefs {
		facts[ref] = true
	}
	for _, ref := range p.generation.externalRoots {
		targets[ref] = true
	}
	effects := newResourceFootprint()
	for _, binding := range p.effects.Bindings {
		grant := false
		for _, cmd := range binding.Live {
			switch cmd.Kind {
			case "members":
				for _, m := range cmd.Members {
					if m.VerificationStatus != domain.VerificationRejected {
						targets[domain.ResourceRef{Type: m.ObjectType, ID: m.ObjectID}] = true
						grant = true
					}
				}
			case "record":
				for _, r := range cmd.Refs {
					targets[domain.ResourceRef{Type: r.Member.ObjectType, ID: r.Member.ObjectID}] = true
					grant = true
				}
			case "write":
				for _, tuple := range cmd.Tuples {
					facts[tuple.Object] = true
					grant = true
				}
			}
		}
		if grant {
			if err := parents.addBindingFootprint(ctx, effects, p.root.bindings[string(binding.Binding)]); err != nil {
				return nil, err
			}
		}
	}
	// The output inventory includes both retained and current scopes.
	// Use the very same captured rows as the signed mutation plan. A
	// person's memberships do not own their global identity.
	for _, out := range p.outputs {
		key := out.modelType + ":" + out.object.ID
		if !targets[out.object] && !facts[key] {
			continue
		}
		if out.object.Type != "iam.user" {
			if err := out.addObjectScopes(ctx, parents, effects); err != nil {
				return nil, err
			}
		}
		delete(facts, key)
		delete(targets, out.object)
	}
	if len(facts) != 0 || len(targets) != 0 {
		return nil, kaname.ErrSourceUnconfirmed
	}
	return slices.Sorted(maps.Keys(effects.mutation)), nil
}

// Check the captured scopes together after source recheck and before the
// final decision clock. A global plan may span more than one bounded batch.
func (w *authorityWriteTx) requireReconcileAccounts(ctx context.Context, accounts []domain.AccountID, budget *relverdict.AdministrativeReadBudget) error {
	for batch := range slices.Chunk(accounts, kaname.MaxAuthorityFenceAccounts) {
		if err := chargeNativePolicyBudget(budget, len(batch), 1); err != nil {
			return err
		}
		for _, id := range batch {
			if !w.fence.coversAccount(id) {
				return kaname.ErrSourceUnconfirmed
			}
		}
		ok, err := w.activeAccounts(ctx, &w.fence, batch)
		if err != nil {
			return err
		}
		if !ok {
			return kaname.ErrAccountReconcileSuspended
		}
	}
	return nil
}

func reconcileAdmission(err error) error {
	if errors.Is(err, iamerr.ErrPermissionDenied) {
		return kaname.ErrAccountReconcileSuspended
	}
	return err
}
