// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"encoding/json"
	"maps"

	"github.com/PRO-Robotech/kaname/internal/catalog"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/jackc/pgx/v5"
)

// Take the shared metadata compiler's input from the owner before the final
// Role clock. The owner independently verifies the desired members and keeps
// the physical fact census private until the selected Role write.
func (s *roleMutationStage) prepareOwnAccessLabelRetention(ctx context.Context, tx pgx.Tx, bundle *granteffect.Bundle) error {
	if !s.request.Update || !s.request.WritesAccessLabels() || s.grant == nil || s.grant.old == nil ||
		maps.Equal(s.grant.old.AccessLabels, s.grant.next.AccessLabels) {
		return nil
	}
	budget := s.plan.nativeBudget
	work := metadataProtectedWorkLimit
	var envelope json.RawMessage
	err := tx.QueryRow(ctx, `SELECT kaname.authority_role_own_retention_prepare_v1($1,$2,$3)`,
		budget.RemainingRows(), budget.RemainingReads(), work).Scan(&envelope)
	if err != nil || len(envelope) == 0 {
		return mapProtectedMetadataErr(err)
	}
	var cost protectedMetadataCost
	if json.Unmarshal(envelope, &cost) != nil || cost.Rows < 1 || cost.Reads < 1 || cost.Work < 1 || cost.Work >= work {
		return kaname.ErrSourceUnconfirmed
	}
	if err := chargeNativePolicyBudget(budget, cost.Rows, cost.Reads); err != nil {
		return err
	}
	work -= cost.Work
	var halves catalog.Halves
	if err := json.Unmarshal(bundle.CanonicalCatalog(), &halves); err != nil {
		return err
	}
	facts, err := catalog.NewFacts(halves)
	if err != nil {
		return err
	}
	desired, err := compileMetadataAccessLabelDesired(ctx, facts, envelope, budget)
	if err != nil {
		return err
	}
	if err := chargeNativePolicyBudget(budget, 2, 2); err != nil {
		return err
	}
	var compiled int
	if err := tx.QueryRow(ctx, `SELECT kaname.authority_role_own_retention_verify_v1($1::jsonb,$2)`, desired, work).Scan(&compiled); err != nil {
		return mapProtectedMetadataErr(err)
	}
	if compiled < 0 || compiled >= work {
		return kaname.ErrSourceUnconfirmed
	}
	return nil
}
