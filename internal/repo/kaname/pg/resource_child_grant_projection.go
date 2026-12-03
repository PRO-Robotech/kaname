// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"encoding/json"
	"time"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
)

type childRegistrationGrantProjection struct {
	Outcome          string                          `json:"outcome"`
	SourceVersion    time.Time                       `json:"source_version"`
	DecisionAt       time.Time                       `json:"decision_at"`
	ModelID          string                          `json:"model_id"`
	CatalogID        string                          `json:"catalog_id"`
	ProjectorVersion string                          `json:"projector_version"`
	Certificate      *resourceChildCreateCertificate `json:"certificate"`
	Rows             int                             `json:"rows"`
	Reads            int                             `json:"reads"`
}

// selectedGrantProjection binds the inventory's proposed image to the
// actual final SQL choice. The owner reads the held image before command
// admission. Grant needs its own independently held authority sources.
func (i *childRegistrationGrantInventory) selectedGrantProjection(ctx context.Context, p *resourceDecisionProposal,
	w *authorityWriteTx,
) (childRegistrationGrantProjection, error) {
	var selected childRegistrationGrantProjection
	if err := ctx.Err(); err != nil {
		return selected, err
	}
	if i == nil || i.rechecked == nil || i.rechecked != p || i.work == nil || i.stage == nil || i.stage.authorization == nil ||
		i.parents == nil || i.parents.source == nil || p.prepared != w || p.lifetime == nil ||
		i.parents.source.lifetime != p.lifetime || !p.lifetime.valid(w, p.lifetime.bundle) || w.fence.mode != kaname.AuthorityFenceGlobal {
		return selected, kaname.ErrSourceUnconfirmed
	}
	return i.stage.readChildGrantProjection(ctx, p, w, i.parents.source.remainingBytes, false)
}

func (s *resourceChildStage) readChildGrantProjection(ctx context.Context, p *resourceDecisionProposal, w *authorityWriteTx,
	remaining *int, runtime bool,
) (childRegistrationGrantProjection, error) {
	var selected childRegistrationGrantProjection
	if s == nil || s.authorization == nil || p == nil || p.prepared != w || p.lifetime == nil ||
		!p.lifetime.valid(w, p.lifetime.bundle) || s.source.lifetime != p.lifetime || w.fence.mode != kaname.AuthorityFenceGlobal {
		return selected, kaname.ErrSourceUnconfirmed
	}
	principal, ok := operations.PrincipalFromContextOK(ctx)
	if !ok || principal != s.authorization.principal {
		return selected, domain.ErrUserChildRegistrationRefused
	}
	budget := s.authorization.native.budget
	work := granteffect.NewProofBudget()
	if s.grant != nil {
		remaining, work = s.grant.parents.source.remainingBytes, s.grant.work
	}
	if remaining == nil {
		limit := granteffect.MaxInputBytes
		remaining = &limit
	}
	if budget == nil || work == nil {
		return selected, kaname.ErrSourceUnconfirmed
	}
	if budget.RemainingRows() == 0 || budget.RemainingReads() < 2 || *remaining == 0 {
		return selected, kaname.ErrSourceReadLimit
	}
	if err := chargeNativePolicyBudget(budget, 0, 1); err != nil {
		return selected, err
	}
	var raw []byte
	if runtime {
		request := struct {
			Intent json.RawMessage `json:"intent"`
			Rows   int             `json:"rows"`
			Reads  int             `json:"reads"`
			Bytes  int             `json:"bytes"`
		}{p.intent, budget.RemainingRows(), budget.RemainingReads(), *remaining}
		if err := w.tx.QueryRow(ctx, childRegistrationEntryQuery, map[string]any{"child_grant_projection": request}).Scan(&raw); err != nil {
			return selected, err
		}
	} else if err := w.tx.QueryRow(ctx, `SELECT kaname._authority_child_registration_grant_projection_v1($1::jsonb,$2,$3,$4)`,
		p.intent, budget.RemainingRows(), budget.RemainingReads(), *remaining).Scan(&raw); err != nil {
		return selected, err
	}
	if len(raw) > *remaining || !work.Charge(1+len(raw)/64) {
		return selected, kaname.ErrSourceReadLimit
	}
	*remaining -= len(raw)
	if err := json.Unmarshal(raw, &selected); err != nil {
		return childRegistrationGrantProjection{}, childRegistrationInventoryError(err)
	}
	identity := p.lifetime.bundle.Identity()
	if !selected.DecisionAt.Equal(p.lifetime.at) || selected.ModelID != identity.ModelID || selected.CatalogID != identity.CatalogID ||
		selected.ProjectorVersion != identity.ProjectorVersion || selected.Reads != 1 {
		return childRegistrationGrantProjection{}, kaname.ErrSourceUnconfirmed
	}
	rows := 1
	switch selected.Outcome {
	case "create":
		var intent resourceChildRegistrationIntent
		if selected.Certificate == nil || json.Unmarshal(p.intent, &intent) != nil {
			return childRegistrationGrantProjection{}, kaname.ErrSourceUnconfirmed
		}
		if err := s.checkCreateCertificate(*selected.Certificate, intent, selected.SourceVersion); err != nil {
			return childRegistrationGrantProjection{}, err
		}
		rows += len(selected.Certificate.Hierarchies) + len(selected.Certificate.OldScopes) + len(selected.Certificate.NewScopes)
	case "replay", "parent_missing", "parent_closed", "child_occupied", "capacity", "rate":
		if selected.Certificate != nil {
			return childRegistrationGrantProjection{}, kaname.ErrSourceUnconfirmed
		}
	default:
		return childRegistrationGrantProjection{}, kaname.ErrSourceUnconfirmed
	}
	if selected.Rows != rows {
		return childRegistrationGrantProjection{}, kaname.ErrSourceUnconfirmed
	}
	if err := chargeNativePolicyBudget(budget, rows, selected.Reads); err != nil {
		return childRegistrationGrantProjection{}, err
	}
	return selected, ctx.Err()
}
