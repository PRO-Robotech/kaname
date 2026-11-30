// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"slices"

	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	"github.com/PRO-Robotech/kaname/internal/grantpolicy"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
)

func (s *userUnblockHeldSources) protectsEvaluation(w *plannedSemanticWriteTx) bool {
	if s == nil || w == nil || w.semanticAuthorityWriteTx == nil || w.authorityWriteTx == nil || w.writeTx == nil ||
		w.closed || w.tx == nil || w.tx != s.tx || w.bundle != s.bundle || w.nativeRead == nil || !w.nativeRead.global ||
		w.nativeRead.boundary == nil || w.nativeRead.boundary.bundle != s.bundle ||
		s.budget == nil || w.nativeRead.budget != s.budget || w.producerBudget != s.budget || w.fence.mode != kaname.AuthorityFenceGlobal {
		return false
	}
	actor := domain.Subject{Type: s.scope.ActorType, ID: s.scope.Actor}
	return w.validActor(actor) && w.actor == actor && w.policyGuards[subjectPolicyKey(actor)] &&
		w.policyGuards[subjectPolicyKey(s.target)]
}

func requireUserUnblockCaller(ctx context.Context, actor domain.Subject) error {
	// The catalog's ACR2 floor is for a verified human. The common public
	// principal gate recognizes a verified machine's normal exemption.
	caller, err := authzguard.RequirePublicPrincipalACR(ctx, "2")
	if err != nil {
		return err
	}
	if caller.Type != string(actor.Type) || caller.ID != string(actor.ID) {
		return iamerr.ErrPermissionDenied
	}
	return nil
}

// Only the prepared owner transaction can hand this reader its held inputs.
// The check grants no runtime entry and performs no business effect.
func (s *userUnblockHeldSources) evaluate(ctx context.Context, w *plannedSemanticWriteTx, plan *policyPlan, work *granteffect.ProofBudget) error {
	if !s.protectsEvaluation(w) {
		return kaname.ErrSourceUnconfirmed
	}
	actor := w.actor
	if err := requireUserUnblockCaller(ctx, actor); err != nil {
		return err
	}
	if s.scope.Status == domain.InviteStatusActive {
		return s.evaluateActive(ctx, w)
	}
	if s.scope.Status != domain.InviteStatusBlocked {
		return kaname.ErrSourceUnconfirmed
	}
	out, err := s.decisionSources(ctx)
	if err != nil {
		return err
	}
	if !out.at.Equal(w.fence.decisionAt) {
		return kaname.ErrSourceUnconfirmed
	}
	if err = s.sharedClasses.verify(ctx, w.bundle, actor, s.target, out.at, work); err != nil {
		return err
	}
	implicit, err := userUnblockImplicitAccountEffects(out.scope, s.disclosedAccounts)
	if err != nil {
		return err
	}
	folded, err := s.namedEffects(out)
	if err != nil {
		return err
	}
	reader, err := newUserUnblockApplyReader(w, s, plan, out)
	if err != nil {
		return err
	}
	return grantpolicy.RequireUserUnblockGrant(ctx, reader, actor, s.target, out.bindings, s.staticRoles, out.direct, out.owned, folded, implicit, work)
}

// The native ancestry and user-selector paths use membership existence;
// the mirror preserves the keys. Account discovery also reads ACTIVE state,
// so held ACTIVE and mirror-promoted home rows have a separate Grant effect.
func userUnblockImplicitAccountEffects(scope userUnblockPhysicalScope, disclosed []domain.AccountID) ([]domain.AccountID, error) {
	var accounts []domain.AccountID
	seen := make(map[domain.AccountID]bool, len(scope.Memberships))
	for _, member := range scope.Memberships {
		if !nativeQuestionToken(string(member.Account)) || seen[member.Account] ||
			(member.HomeSync && member.Account != scope.Home) {
			return nil, kaname.ErrSourceUnconfirmed
		}
		seen[member.Account] = true
		switch member.State {
		case domain.MembershipStateActive:
			accounts = append(accounts, member.Account)
		case domain.MembershipStatePending:
			if member.HomeSync {
				accounts = append(accounts, member.Account)
			}
		default:
			return nil, kaname.ErrSourceUnconfirmed
		}
	}
	accounts = append(accounts, disclosed...)
	slices.Sort(accounts)
	return slices.Compact(accounts), nil
}

func (s *userUnblockHeldSources) namedEffects(out *userUnblockDecisionSources) ([]grantpolicy.UserUnblockFoldedGrant, error) {
	speaker := domain.FGASubjectRef(string(s.target.Type), string(s.target.ID))
	if !slices.Contains(s.standing, restoreStandingFact{"iam_user", string(s.target.ID), "subject", speaker}) {
		return nil, kaname.ErrSourceUnconfirmed
	}

	type coordinate struct {
		binding domain.AccessBindingID
		speaker string
	}
	type carrier struct {
		scope     domain.ScopeAnchor
		recipient domain.Subject
	}
	byBinding := make(map[coordinate]carrier, len(out.bindings))
	for _, source := range out.bindings {
		b := source.Binding
		key := coordinate{b.ID, domain.FGASubjectRef(string(source.Recipient.Type), string(source.Recipient.ID))}
		byBinding[key] = carrier{domain.ScopeAnchor{Type: string(b.ResourceType), ID: b.ResourceID}, source.Recipient}
	}
	folded := make([]grantpolicy.UserUnblockFoldedGrant, 0, len(out.folded))
	for _, row := range out.folded {
		c, ok := byBinding[coordinate{row.binding, row.subject}]
		if !ok {
			return nil, kaname.ErrSourceUnconfirmed
		}
		folded = append(folded, grantpolicy.UserUnblockFoldedGrant{
			Scope: c.scope,
			Source: granteffect.Direct{
				SourceID: string(row.binding), ObjectType: row.objectType, ObjectID: row.objectID,
				Relation: row.relation, Recipient: c.recipient,
			},
		})
	}
	return folded, nil
}
