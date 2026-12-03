// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"errors"
	"time"

	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/grantpolicy"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
)

func (d *initialRegistrationDecision) authorizeAndApply(ctx context.Context, gate *authzguard.RelationWriteGate, stage *resourceRegistrationStage, proposal *resourceDecisionProposal, w *authorityWriteTx, budget *relverdict.AdministrativeReadBudget) (kaname.ResourceDecisionResult, error) {
	if stage == nil || stage.source == nil || stage.source.budget != budget {
		return kaname.ResourceDecisionResult{}, kaname.ErrSourceUnconfirmed
	}
	if err := d.authorize(ctx, gate, stage, proposal, w); err != nil {
		// Enrolled registration has already checked the complete producer
		// cohort. Repeating the same capture cannot supply a missing Grant.
		if errors.Is(err, kaname.ErrCapturedProducerInsufficient) {
			return kaname.ResourceDecisionResult{}, iamerr.Wrapf(iamerr.ErrPermissionDenied, "Grant authority denied")
		}
		return kaname.ResourceDecisionResult{}, err
	}
	if err := chargeNativePolicyBudget(budget, 0, 1); err != nil {
		return kaname.ResourceDecisionResult{}, err
	}
	var applied struct {
		DecisionAt time.Time                     `json:"decision_at"`
		Result     kaname.ResourceDecisionResult `json:"result"`
		Rows       int                           `json:"rows"`
		Reads      int                           `json:"reads"`
	}
	if err := w.tx.QueryRow(ctx, `SELECT kaname.authority_resource_first_registration_execute_v1($1,$2)`,
		budget.RemainingRows(), budget.RemainingReads()).Scan(&applied); err != nil {
		return kaname.ResourceDecisionResult{}, err
	}
	if !applied.DecisionAt.Equal(stage.source.lifetime.at) || applied.Result.CatalogType != stage.registration.row.ObjectType ||
		!applied.Result.Changed || applied.Result.ProjectionUnchanged || applied.Rows < 1 || applied.Reads < 1 {
		return kaname.ResourceDecisionResult{}, kaname.ErrSourceUnconfirmed
	}
	if err := chargeNativePolicyBudget(budget, applied.Rows, applied.Reads); err != nil {
		return kaname.ResourceDecisionResult{}, err
	}
	return applied.Result, ctx.Err()
}

func (d *initialRegistrationDecision) authorize(ctx context.Context, gate *authzguard.RelationWriteGate, stage *resourceRegistrationStage, proposal *resourceDecisionProposal, w *authorityWriteTx) error {
	if d == nil || d.capture == nil || d.issuer == nil || stage == nil || stage.source == nil ||
		stage.registration != d.capture.registration || stage.source != d.capture.source || proposal == nil ||
		d.issuer.checked != proposal || w == nil || d.projectionWriter != w || w.nativeRead != nil {
		return kaname.ErrSourceUnconfirmed
	}
	// The ordinary account gate uses its own captured questions. Release that
	// view before attaching the issuer questions to the same final clock.
	err := stage.authorize(ctx, gate, w)
	w.nativeRead = nil
	if err != nil {
		return err
	}
	semantic, err := d.issuer.bindForGrant(ctx, proposal, w)
	if err != nil {
		return err
	}
	return d.requireGrant(ctx, semantic)
}

func (d *initialRegistrationDecision) holdGrantProjections(ctx context.Context, proposal *resourceDecisionProposal, w *authorityWriteTx) error {
	if d == nil || d.capture == nil || d.issuer == nil || proposal == nil || !proposal.enrolled ||
		d.issuer.checked != proposal || proposal.prepared != w || d.projectionWriter != nil {
		return kaname.ErrSourceUnconfirmed
	}
	projections, err := d.capture.observeRoleProjections(ctx, w)
	if err != nil {
		return err
	}
	d.projectionWriter, d.projections = w, projections
	return nil
}

// The only proposed input is the RR-derived NEW effect for this attempt.
// The writer has already rechecked sources and selected the one final clock.
func (d *initialRegistrationDecision) requireGrant(ctx context.Context, w *plannedSemanticWriteTx) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if d == nil || d.capture == nil || d.capture.registration == nil || d.capture.source == nil || d.issuer == nil ||
		d.issuer.policyPlan == nil || d.issuer.checked == nil || d.issuer.registration != d.capture || !w.validActor(d.capture.actor) {
		return kaname.ErrSourceUnconfirmed
	}
	lifetime := d.capture.source.lifetime
	if d.issuer.checked.lifetime != lifetime || !lifetime.valid(w.authorityWriteTx, w.bundle) ||
		d.projectionWriter != w.authorityWriteTx || w.nativeRead == nil ||
		w.nativeRead.boundary != d.issuer.native || w.producerBudget != d.capture.source.budget {
		return kaname.ErrSourceUnconfirmed
	}

	effects := &d.effects
	changes := make([]grantpolicy.InitialRegistrationGrant, 0,
		1+len(effects.bindings)+len(effects.clusterAdmins)+len(effects.scopeRelations))
	changes = append(changes, grantpolicy.InitialRegistrationGrant{
		Recipient: d.capture.accountOwner.Recipient, Authored: effects.accountOwner,
	})
	for _, grant := range effects.clusterAdmins {
		changes = append(changes, grantpolicy.InitialRegistrationGrant{
			Recipient: grant.source.Recipient, Authored: grant.effects, ExpiresAt: grant.expiresAt,
		})
	}
	for _, grant := range effects.scopeRelations {
		if grant.binding.Status == domain.AccessBindingStatusRevoked {
			continue
		}
		changes = append(changes, grantpolicy.InitialRegistrationGrant{
			Recipient: grant.source.Recipient, Authored: grant.effects, ExpiresAt: grant.binding.ExpiresAt,
		})
	}
	for _, grant := range effects.bindings {
		if (grant.expiresAt == nil || grant.expiresAt.After(lifetime.at)) && !d.projections[grant.binding.Role.ID] {
			return kaname.ErrSourceUnconfirmed
		}
		change := grantpolicy.InitialRegistrationGrant{
			Recipient: grant.binding.Recipient, Binding: &grant.binding,
			Authored: grant.authored, ExpiresAt: grant.expiresAt,
		}
		if grant.differentProjection {
			change.Materialized = &grant.materialized
		}
		changes = append(changes, change)
	}
	if err := d.checkFoldedGrantSources(ctx, lifetime.at, d.work); err != nil {
		return err
	}
	project := domain.ScopeAnchor{Type: "project", ID: d.capture.registration.row.ParentProjectID}
	return grantpolicy.RequireInitialRegistrationGrant(ctx, w, d.capture.actor, project, d.work, changes)
}
