// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"time"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/grantcapability"
	"github.com/PRO-Robotech/kaname/internal/grantpolicy"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
)

type userUnblockApplyPort string

const (
	userUnblockOwnerApply userUnblockApplyPort = "SELECT kaname._authority_user_unblock_apply_source_v1(" + heldRestoreApplyCoordinates + ",$19::text,$20::text,$21::text)"
	userUnblockGen1Apply  userUnblockApplyPort = "SELECT kaname.authority_user_unblock_gen1_apply_source_v1(" + heldRestoreApplyCoordinates + ",$19::text,$20::text,$21::text)"
	userUnblockFullApply  userUnblockApplyPort = "SELECT kaname.authority_user_unblock_full_apply_source_v1(" + heldRestoreApplyCoordinates + ",$19::text,$20::text,$21::text)"
)

type userUnblockApplyReader struct {
	*plannedSemanticWriteTx
	held        *userUnblockHeldSources
	plan        *policyPlan
	definitions map[grantcapability.Coordinate]userUnblockApplyDemand
	scopes      map[domain.ScopeAnchor]grantpolicy.UserUnblockScope
}

type userUnblockApplyDemand struct {
	binding domain.AccessBindingID
	role    domain.RoleID
	origin  string
}

// Augment only the finalized User.Unblock decision. An actor's own apply
// roles cannot introduce another question beyond the blocked target's roles.
func newUserUnblockApplyReader(w *plannedSemanticWriteTx, held *userUnblockHeldSources, plan *policyPlan,
	sources *userUnblockDecisionSources,
) (kaname.SemanticAuthorityWriter, error) {
	definitions := make(map[grantcapability.Coordinate]userUnblockApplyDemand)
	for _, source := range sources.bindings {
		if source.Role == nil || source.CapabilityVersion != 1 {
			continue
		}
		_, caps, err := domain.SplitGrantCapabilityRules(source.Role.Rules)
		if err != nil {
			return nil, err
		}
		scope := domain.ScopeAnchor{Type: string(source.Binding.ResourceType), ID: source.Binding.ResourceID}
		for _, cap := range caps {
			if cap.Kind != domain.GrantCapabilityApplyAccessLabel {
				continue
			}
			c := grantcapability.Coordinate{Kind: cap.Kind, Anchor: scope, DefinitionID: cap.DefinitionID}
			ref, err := grantcapability.Encode(c)
			if err != nil {
				return nil, err
			}
			if err = w.nativeRead.boundary.requireQuestion(w.bundle, subjectPolicyKey(w.actor), ref.Relation, ref.Object()); err != nil {
				return nil, err
			}
			definitions[c] = userUnblockApplyDemand{source.Binding.ID, source.Role.ID, cap.RuleFP}
		}
	}
	reader := &userUnblockApplyReader{plannedSemanticWriteTx: w, held: held, plan: plan, definitions: definitions,
		scopes: make(map[domain.ScopeAnchor]grantpolicy.UserUnblockScope)}
	if !reader.holdsUnblockDecision() {
		return nil, kaname.ErrSourceUnconfirmed
	}
	return reader, nil
}

func (w *userUnblockApplyReader) canReadAccessLabelSource() bool {
	return w != nil && len(w.definitions) != 0 && w.holdsUnblockDecision()
}

func (w *userUnblockApplyReader) holdsUnblockDecision() bool {
	if w == nil || w.plannedSemanticWriteTx == nil || w.held == nil ||
		w.plan == nil || w.plan.request.kind != kaname.AuthorityIdentity || w.plan.request.actor != w.actor ||
		w.plan.native == nil || w.plan.nativeBudget != w.held.budget {
		return false
	}
	return w.held.protectsEvaluation(w.plannedSemanticWriteTx) && w.nativeRead.boundary == w.plan.native &&
		w.population != nil && w.plan.population != nil && *w.population == *w.plan.population
}

func (w *userUnblockApplyReader) accessLabelBindingTransaction() *authorityWriteTx {
	return w.authorityWriteTx
}

func (w *userUnblockApplyReader) accessLabelBindingPlan() *policyPlan { return w.plan }

func (w *userUnblockApplyReader) AccessLabelBindingSourcesEnabled() bool {
	return w.canReadAccessLabelSource()
}

func (w *userUnblockApplyReader) CaptureAccessLabelBindingSource(ctx context.Context, actor domain.Subject, at time.Time, wanted domain.AccessBinding, version int) (kaname.CapturedAccessLabelBindingSource, kaname.SourceReadCost, error) {
	if err := ctx.Err(); err != nil {
		return nil, kaname.SourceReadCost{}, err
	}
	if !w.canReadAccessLabelSource() || actor != w.actor || actor == w.held.target {
		return nil, kaname.SourceReadCost{}, kaname.ErrSourceUnconfirmed
	}
	return captureAccessLabelBindingSource(ctx, w, actor, at, wanted, version)
}

func (w *userUnblockApplyReader) RoleProjectionCheckpointSource(ctx context.Context, id domain.RoleID) (kaname.RoleProjectionSourceSnapshot, kaname.SourceReadCost, error) {
	if err := ctx.Err(); err != nil {
		return kaname.RoleProjectionSourceSnapshot{}, kaname.SourceReadCost{}, err
	}
	if !w.canReadAccessLabelSource() || !w.policyGuards["role:"+string(id)] {
		return kaname.RoleProjectionSourceSnapshot{}, kaname.SourceReadCost{}, kaname.ErrSourceUnconfirmed
	}
	return readAccessLabelRoleProjectionSource(ctx, w.semanticAuthorityWriteTx, id)
}

func (w *userUnblockApplyReader) CheckAccessLabelSource(ctx context.Context, actor domain.Subject, at time.Time, c kaname.AccessLabelSourceCandidate) (bool, kaname.SourceReadCost, error) {
	if err := ctx.Err(); err != nil {
		return false, kaname.SourceReadCost{}, err
	}
	if w == nil || w.held == nil {
		return false, kaname.SourceReadCost{}, kaname.ErrSourceUnconfirmed
	}
	key := grantcapability.Coordinate{Kind: domain.GrantCapabilityApplyAccessLabel, Anchor: c.Scope, DefinitionID: c.DefinitionID}
	demand, ok := w.definitions[key]
	if !ok {
		return false, kaname.SourceReadCost{}, kaname.ErrSourceUnconfirmed
	}
	switch w.held.applyPort {
	case userUnblockOwnerApply, userUnblockGen1Apply, userUnblockFullApply:
		return checkHeldRestoreApplySource(ctx, w, w.held.target, string(w.held.applyPort), actor, at, c,
			string(demand.binding), string(demand.role), demand.origin)
	default:
		return false, kaname.SourceReadCost{}, kaname.ErrSourceUnconfirmed
	}
}

var _ kaname.RoleProjectionSourceReader = (*userUnblockApplyReader)(nil)
var _ kaname.AccessLabelBindingSourceReader = (*userUnblockApplyReader)(nil)
var _ kaname.AccessLabelSourceReader = (*userUnblockApplyReader)(nil)
