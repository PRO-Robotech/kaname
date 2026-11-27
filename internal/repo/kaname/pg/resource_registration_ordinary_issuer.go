// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"cmp"
	"context"
	"encoding/json"
	"maps"
	"slices"

	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	"github.com/PRO-Robotech/kaname/internal/grantpolicy"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
)

type ordinaryRegistrationIssuer struct {
	stage        *resourceRegistrationStage
	plan         *policyPlan
	proposal     *resourceDecisionProposal
	writer       *authorityWriteTx
	rechecked    bool
	receiptBytes int
}

// captureOrdinaryRegistrationIssuer derives the issuer from the verified module
// identity already attached to the attempt. The complete recipient census
// belongs to the same snapshot. This issuer path requires a separately
// classified global resource fence.
func (s *resourceRegistrationStage) captureOrdinaryRegistrationIssuer(ctx context.Context, repo *Repository, held *ordinaryRegistrationRecipients) (*ordinaryRegistrationIssuer, error) {
	if s == nil || s.registration == nil || s.registration.parents == nil || s.source == nil ||
		s.registration.parents.source != s.source || s.source.sealed || repo == nil ||
		s.registration.input.Action != kaname.ResourceDecisionRegister || !s.registration.module.valid() ||
		s.installation == nil || s.installation.actor != s.registration.module.actor ||
		s.installation.serviceName != s.registration.module.serviceName || held == nil ||
		held.initialRegistrationCapture == nil || held.initialRegistrationBindingCensus == nil || held.source != s.source ||
		held.registration != s.registration || len(held.scopes) == 0 || !slices.Contains(held.scopes, held.ownerScope) {
		return nil, kaname.ErrSourceUnconfirmed
	}
	if s.footprint.plan.Mode != kaname.AuthorityFenceGlobal || s.footprint.sourceWrite {
		return nil, kaname.ErrSourceUnconfirmed
	}
	actor := domain.Subject{Type: domain.SubjectTypeServiceAccount, ID: domain.SubjectID(s.registration.module.actor)}
	if held.actor != actor {
		return nil, kaname.ErrSourceUnconfirmed
	}
	questions := newNativePolicyQuestions()
	for _, scope := range held.scopes {
		if err := questions.createBinding(actor, scope); err != nil {
			return nil, err
		}
	}
	issuer := &ordinaryRegistrationIssuer{stage: s, receiptBytes: granteffect.MaxInputBytes}
	plan, err := held.captureInitialObjectIssuer(ctx, repo, held.scopes, held.ownerScope, policyWriteRequest{
		kind: kaname.AuthorityResource, actor: actor, global: true, nativeQuestions: questions,
		remainingReceiptBytes: &issuer.receiptBytes,
	})
	if err != nil {
		return nil, err
	}
	issuer.plan = plan
	return issuer, ctx.Err()
}

func ordinaryRegistrationGrantScopes(old, next []domain.ContainerScope) ([]domain.ScopeAnchor, domain.ScopeAnchor, error) {
	var owner domain.ScopeAnchor
	if len(next) == 0 {
		return nil, owner, kaname.ErrSourceUnconfirmed
	}
	scopes := map[domain.ScopeAnchor]bool{{Type: "cluster", ID: domain.ClusterSingletonID}: true}
	for _, population := range [][]domain.ContainerScope{next, old} {
		for _, scope := range population {
			if !scope.Registered || domain.ScopeAccount.ValidateAgainst("account", scope.AccountID) != nil ||
				(scope.ProjectID != "" && domain.ScopeProject.ValidateAgainst("project", scope.ProjectID) != nil) {
				return nil, owner, kaname.ErrSourceUnconfirmed
			}
			account := domain.ScopeAnchor{Type: "account", ID: scope.AccountID}
			scopes[account] = true
			anchor := account
			if scope.ProjectID != "" {
				anchor = domain.ScopeAnchor{Type: "project", ID: scope.ProjectID}
				scopes[anchor] = true
			}
			if owner == (domain.ScopeAnchor{}) {
				owner = anchor
			}
		}
	}
	ordered := slices.Collect(maps.Keys(scopes))
	slices.SortFunc(ordered, func(a, b domain.ScopeAnchor) int {
		if a.Type != b.Type {
			return cmp.Compare(a.Type, b.Type)
		}
		return cmp.Compare(a.ID, b.ID)
	})
	return ordered, owner, nil
}

// confirmBeforePrewait compares the complete OLD policy population while the
// global coordinator is held and before prewait can create new write epochs.
func (i *ordinaryRegistrationIssuer) confirmBeforePrewait(ctx context.Context, proposal *resourceDecisionProposal, w *authorityWriteTx) error {
	if i == nil || i.stage == nil || i.stage.source == nil || i.plan == nil || i.plan.population == nil ||
		!i.plan.population.valid() || i.plan.nativeBudget != i.stage.source.budget || !i.stage.source.sealed ||
		i.proposal != nil || i.writer != nil || proposal == nil || proposal.enrolled || proposal.prepared != nil ||
		proposal.lifetime != i.stage.source.lifetime || !proposal.lifetime.beforeDecision(w) ||
		w.fence.mode != kaname.AuthorityFenceGlobal || len(w.fence.accounts) != 0 {
		return kaname.ErrSourceUnconfirmed
	}
	actual, err := readPolicyPopulationToken(ctx, w.tx, i.plan.nativeBudget)
	if err != nil {
		return err
	}
	if actual != *i.plan.population {
		return kaname.ErrAuthorityClassificationChanged
	}
	i.proposal, i.writer = proposal, w
	return ctx.Err()
}

// recheck confirms exact epochs and the complete receipt population, including
// absence past the last page, after the signed prewait and before final clock.
func (i *ordinaryRegistrationIssuer) recheck(ctx context.Context, proposal *resourceDecisionProposal, w *authorityWriteTx) error {
	if i == nil || i.plan == nil || i.plan.producers == nil || i.plan.native == nil || i.rechecked ||
		i.proposal != proposal || i.writer != w || proposal == nil || proposal.prepared != w ||
		!proposal.lifetime.beforeDecision(w) || i.plan.producers.owner != nil ||
		i.plan.producers.actor != i.plan.request.actor || i.plan.producers.conn != w.tx.Conn() ||
		i.plan.producers.bundle != proposal.lifetime.bundle || i.plan.producers.budget != i.plan.nativeBudget ||
		!i.plan.global || w.fence.mode != kaname.AuthorityFenceGlobal {
		return kaname.ErrSourceUnconfirmed
	}
	keys := slices.Sorted(maps.Keys(i.plan.guards))
	if len(keys) == 0 || len(keys) > policyDiscoveryGuards || !i.plan.guards["*"] || !i.plan.guards[subjectPolicyKey(i.plan.request.actor)] {
		return kaname.ErrSourceUnconfirmed
	}
	if err := chargeNativePolicyBudget(i.plan.nativeBudget, len(keys), 1); err != nil {
		return err
	}
	var expected, actual map[string][2]json.Number
	if err := json.Unmarshal(i.plan.epochs, &expected); err != nil || len(expected) != len(keys) {
		return kaname.ErrSourceUnconfirmed
	}
	var encoded json.RawMessage
	if err := w.tx.QueryRow(ctx, `SELECT kaname.authority_policy_epoch_read($1::text[])`, keys).Scan(&encoded); err != nil {
		return err
	}
	if err := json.Unmarshal(encoded, &actual); err != nil || len(actual) != len(keys) {
		return kaname.ErrSourceUnconfirmed
	}
	if !maps.Equal(expected, actual) {
		return kaname.ErrAuthorityClassificationChanged
	}
	offset := 0
	err := visitActorReceiptPopulation(ctx, w.tx, i.plan.request.actor, i.plan.nativeBudget, &i.receiptBytes, func(row producerReceiptWitness) error {
		receipts := i.plan.producers.receipts
		if offset >= len(receipts) || row != receipts[offset] {
			return kaname.ErrAuthorityClassificationChanged
		}
		offset++
		return nil
	})
	if err != nil {
		return err
	}
	if offset != len(i.plan.producers.receipts) {
		return kaname.ErrAuthorityClassificationChanged
	}
	i.rechecked = true
	return ctx.Err()
}

// require evaluates the standard account registration gate and the held
// Grant on the same final clock. The effects must come from the independently
// confirmed recipient census and the exact signed physical program.
func (i *ordinaryRegistrationIssuer) require(ctx context.Context, gate *authzguard.RelationWriteGate, proposal *resourceDecisionProposal, w *authorityWriteTx, work *granteffect.ProofBudget, effects []grantpolicy.RegistrationGrantEffect) error {
	if i == nil || !i.rechecked || i.stage == nil || i.plan == nil || i.plan.native == nil || i.stage.native == nil ||
		i.writer != w || i.proposal != proposal || proposal == nil || proposal.prepared != w ||
		!proposal.lifetime.valid(w, i.plan.native.bundle) || i.plan.nativeBudget != i.stage.source.budget ||
		w.nativeRead != nil || w.policyGuards != nil || w.producerCaptures != nil || w.producerBudget != nil || work == nil {
		return kaname.ErrSourceUnconfirmed
	}
	err := i.stage.authorize(ctx, gate, w)
	w.nativeRead = nil
	if err != nil {
		return err
	}
	if err := i.plan.producers.bind(w, proposal.lifetime.bundle, i.plan.nativeBudget); err != nil {
		return err
	}
	w.policyGuards = maps.Clone(i.plan.guards)
	w.nativeRead = &protectedNativeRead{boundary: i.plan.native, global: true, budget: i.plan.nativeBudget}
	issuer := &plannedSemanticWriteTx{
		semanticAuthorityWriteTx: newSemanticAuthorityWriter(w, i.plan.native.bundle),
		actor:                    i.plan.request.actor,
		nativeDeclared:           true,
	}
	return grantpolicy.RequireResourceRegistrationGrant(ctx, issuer, i.plan.request.actor, work, effects)
}
