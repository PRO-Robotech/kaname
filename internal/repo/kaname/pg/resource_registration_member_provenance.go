// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"encoding/json"
	"slices"
	"time"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding/reconcile"
	"github.com/PRO-Robotech/kaname/internal/catalog"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/grantcoverage"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
)

// The source cache already holds the native account/project and its complete
// target-member predicate. Reading only these rows keeps the proof inside the
// same RR/RC comparison used by all three creation paths.
type registrationMemberProof struct {
	capture       *initialRegistrationCapture
	work          *granteffect.ProofBudget
	facts         *catalog.Facts
	accountOwners map[domain.MembershipTuple]granteffect.Direct
}

func (p *registrationMemberProof) confirm(ctx context.Context, h initialRegistrationLedgerHolder, g *initialRegistrationBindingGrant, at time.Time) error {
	_, err := p.confirmWithScopeSelf(ctx, h, g, at)
	return err
}

// The boolean records that the confirmed tuple was produced by a scope-self member.
func (p *registrationMemberProof) confirmWithScopeSelf(ctx context.Context, h initialRegistrationLedgerHolder, g *initialRegistrationBindingGrant, at time.Time) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if at.IsZero() || g == nil || h.member.ID == "" || (h.member.Type != "iam.account" && h.member.Type != "iam.project") ||
		h.role.ID == "" || h.role.ID != h.binding.RoleID || h.role.ID != g.binding.Role.ID ||
		h.role.Lifecycle.State != domain.RoleLifecycleDeclared || g.binding.Role.Lifecycle.State != domain.RoleLifecycleDeclared ||
		len(h.role.Rules) == 0 || len(g.binding.Role.Rules) == 0 || h.recipient != g.binding.Recipient || !slices.Contains(h.binding.Subjects, h.recipient) ||
		g.binding.SourceID != string(h.binding.ID) || scopeAnchorFor(h.binding) != g.binding.Scope {
		return false, kaname.ErrSourceUnconfirmed
	}
	source := p.capture.source
	bundle := source.lifetime.bundle
	if p.facts == nil {
		raw := bundle.CanonicalCatalog()
		if !p.work.Charge(1 + len(raw)/64) {
			return false, kaname.ErrSourceReadLimit
		}
		var halves catalog.Halves
		if err := json.Unmarshal(raw, &halves); err != nil {
			return false, kaname.ErrSourceUnconfirmed
		}
		var err error
		p.facts, err = catalog.NewFacts(halves)
		if err != nil {
			return false, kaname.ErrSourceUnconfirmed
		}
	}
	objectRows := source.entries[resourceSourceKey{kind: resourceSourceIAMObject, typ: h.member.Type, id: h.member.ID}]
	if len(objectRows) != 1 {
		return false, kaname.ErrSourceUnconfirmed
	}
	var obj struct {
		ID           string            `json:"id"`
		AccountID    string            `json:"account_id"`
		Labels       map[string]string `json:"labels"`
		AccessLabels map[string]string `json:"access_labels"`
	}
	if !p.work.Charge(1 + len(objectRows[0].value)/64) {
		return false, kaname.ErrSourceReadLimit
	}
	if json.Unmarshal(objectRows[0].value, &obj) != nil || obj.ID != h.member.ID || obj.Labels == nil || obj.AccessLabels == nil {
		return false, kaname.ErrSourceUnconfirmed
	}
	object := domain.MirrorObject{ObjectType: h.member.Type, ObjectID: h.member.ID, Labels: obj.Labels, AccessLabels: obj.AccessLabels}
	if h.member.Type == "iam.account" {
		object.ParentAccountIDs = []string{obj.ID}
	} else {
		if !nativeQuestionToken(obj.AccountID) {
			return false, kaname.ErrSourceUnconfirmed
		}
		object.ParentAccountIDs = []string{obj.AccountID}
		object.ParentProjectID = obj.ID
	}
	rows, held := source.entries[resourceSourceKey{kind: resourceSourceObjectMembers, typ: h.member.Type, id: h.member.ID}]
	if !held {
		return false, kaname.ErrSourceUnconfirmed
	}
	projected := bindingScopeFrom(p.facts, h.binding, h.role)
	matched, scopeSelf := false, false
	for _, row := range rows {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		if !p.work.Charge(1 + len(row.value)/64) {
			return false, kaname.ErrSourceReadLimit
		}
		var m struct {
			Binding domain.AccessBindingID    `json:"binding_id"`
			Role    domain.RoleID             `json:"role_id"`
			FP      string                    `json:"rule_fp"`
			Type    string                    `json:"object_type"`
			ID      string                    `json:"object_id"`
			Status  domain.VerificationStatus `json:"verification_status"`
		}
		if json.Unmarshal(row.value, &m) != nil || m.Type != h.member.Type || m.ID != h.member.ID {
			return false, kaname.ErrSourceUnconfirmed
		}
		if m.Binding != h.binding.ID {
			continue
		}
		if !p.work.Charge(1 + len(h.binding.Subjects)*(1+len(projected.Selectors))) {
			return false, kaname.ErrSourceReadLimit
		}
		member := domain.TargetMember{BindingID: m.Binding, RoleID: m.Role, RuleFP: m.FP, ObjectType: m.Type, ObjectID: m.ID, VerificationStatus: m.Status}
		ok, err := reconcile.ProducesTargetMemberTuple(p.facts, projected, object, nil, member, h.tuple)
		if err != nil {
			return false, kaname.ErrSourceUnconfirmed
		}
		matched = matched || ok
		scopeSelf = scopeSelf || (ok && member.RuleFP == "scope_self")
	}
	if !matched {
		return false, kaname.ErrSourceUnconfirmed
	}

	// A matching physical projection is necessary but cannot justify a
	// stronger grant than the authored role, including inherited effects.
	if scopeSelf && h.binding.Scope == domain.ScopeAccount && registrationActiveBinding(h.binding, at) &&
		h.binding.Target.AllInScope && len(h.binding.Target.Resources) == 0 {
		owner := p.accountOwners[domain.MembershipTuple{Object: h.tuple.Object, Relation: "owner", User: h.tuple.User}]
		var proof grantcoverage.Result
		switch {
		case h.binding.RoleID == domain.ClusterAdminRoleID:
			proof = bundle.ProveBuiltinAdminAccountScopeSelf(g.binding, h.role, object, h.tuple, p.work)
		case len(h.binding.Subjects) == 1 && owner.Recipient == h.recipient && owner.Recipient.Type == domain.SubjectTypeUser:
			proof = bundle.ProveAccountOwnerScopeSelf(g.binding, h.role, object, owner.Recipient, h.tuple, p.work)
		}
		if proof.Reason == grantcoverage.ReasonWorkLimit || proof.Reason == grantcoverage.ReasonLimit {
			return false, kaname.ErrSourceReadLimit
		}
		if proof.Status == grantcoverage.Proved {
			return scopeSelf, ctx.Err()
		}
	}
	physical := bundle.CompileScopedMaterializedTuple(h.binding.ID, object, g.binding.Scope, h.recipient, h.tuple)
	if !physical.Complete() {
		return false, kaname.ErrSourceUnconfirmed
	}
	n, _, steps := physical.Cost()
	if n == 0 {
		return false, kaname.ErrSourceUnconfirmed
	}
	if !p.work.Charge(1 + steps) {
		return false, kaname.ErrSourceReadLimit
	}
	for _, role := range []domain.Role{g.binding.Role, h.role} {
		b := g.binding
		b.Role = role
		effect := bundle.Compile(b)
		if !effect.Complete() {
			return false, kaname.ErrSourceUnconfirmed
		}
		_, _, steps = effect.Cost()
		if !p.work.Charge(1 + steps) {
			return false, kaname.ErrSourceReadLimit
		}
		proof := p.work.Prove(effect, physical)
		if proof.Reason == grantcoverage.ReasonWorkLimit || proof.Reason == grantcoverage.ReasonLimit {
			return false, kaname.ErrSourceReadLimit
		}
		if proof.Status != grantcoverage.Proved {
			return false, kaname.ErrSourceUnconfirmed
		}
	}
	return scopeSelf, ctx.Err()
}
