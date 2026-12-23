// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package relverdict

import (
	"context"
	"encoding/json"
	"slices"

	"github.com/PRO-Robotech/kaname/internal/authzmap"
	"github.com/PRO-Robotech/kaname/internal/authzsnapshot"
	"github.com/PRO-Robotech/kaname/internal/catalog"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/resourceeffect"
)

// Role edits and target-member reconciliation need not commit together.
// Verify the current holder, not the role that used to own a ledger row.
// The query supplies all inputs in the same statement as the fact. No
// additional reads per user, recipient or binding are needed.
type membershipHolder struct {
	BindingID    domain.AccessBindingID
	Role         domain.Role
	Rules        json.RawMessage
	Recipient    domain.Subject
	Anchor       domain.ScopeAnchor
	Scope        domain.Scope
	Target       json.RawMessage
	Account      domain.MirrorObject
	Tuple        domain.MembershipTuple
	AccountVerbs []string
}

type membershipProof struct {
	facts *catalog.Facts
}

func (p *membershipProof) confirm(ctx context.Context, plans PlanSource, raw []byte) (bool, error) {
	var h membershipHolder
	if err := json.Unmarshal(raw, &h); err != nil {
		return false, err
	}
	rules, err := domain.DecodeRules(h.Rules)
	if err != nil {
		return false, err
	}
	h.Role.Rules = rules
	return p.produces(ctx, plans, h)
}

func (p *membershipProof) produces(ctx context.Context, plans PlanSource, h membershipHolder) (bool, error) {
	target, err := DecodeTarget(h.Target)
	if err != nil {
		return false, err
	}
	if domain.FGASubjectRef(string(h.Recipient.Type), string(h.Recipient.ID)) != h.Tuple.User {
		return false, nil
	}
	if len(h.Role.Rules) == 0 {
		return h.Tuple.Object == h.Anchor.Type+":"+h.Anchor.ID && len(target.Resources) == 0 &&
			slices.Contains(authzmap.BindingScopeRelations(h.Anchor.Type, h.Role), authzmap.Relation(h.Tuple.Relation)), nil
	}
	if h.Account.ObjectID == "" || h.Tuple.Object != "account:"+h.Account.ObjectID || !h.Account.IsContainedIn(h.Anchor) {
		return false, nil
	}
	if p.facts == nil {
		p.facts, err = membershipFacts(ctx, plans, h.AccountVerbs)
		if err != nil {
			return false, err
		}
	}
	binding := resourceeffect.ObjectBinding{
		BindingID: h.BindingID, Scope: h.Anchor, Subjects: []domain.Subject{h.Recipient}, RoleID: string(h.Role.ID),
		Policy:         domain.PolicyOfRole(h.Role.IsSystem, h.Role.OwnerModule),
		Selectors:      p.facts.MaterializingSelectorsInScope(h.Role.Rules, h.Scope),
		ScopeSelfVerbs: h.Role.Rules.ScopeSelfVerbs(h.Anchor.Type, p.facts.VerbsOfType(h.Anchor.Type)),
		Target:         target, Active: true,
	}
	desired, err := resourceeffect.CompileObjectDesired(p.facts, binding, h.Account, nil)
	if err != nil {
		return false, err
	}
	for _, member := range desired {
		if member.Status == domain.VerificationActive && slices.Contains(member.Tuples, h.Tuple) {
			return true, nil
		}
	}
	return false, nil
}

func membershipFacts(ctx context.Context, plans PlanSource, verbs []string) (*catalog.Facts, error) {
	if bundle, ok := plans.(interface{ CanonicalCatalog() []byte }); ok {
		var halves catalog.Halves
		if err := json.Unmarshal(bundle.CanonicalCatalog(), &halves); err != nil {
			return nil, err
		}
		return catalog.NewFacts(halves)
	}
	if snapshot, ok := authzsnapshot.FromContext(ctx); ok {
		return snapshot.Facts, nil
	}
	// Before the first publication the native account is the only
	// materializable ancestor. Use its live per-object verbs from this read.
	rows := catalog.Rows{Modules: []string{"iam"}, Resources: []catalog.ResourceRow{{Module: "iam", Resource: "account", ObjectType: "account"}}}
	for _, verb := range verbs {
		rows.Verbs = append(rows.Verbs, catalog.VerbRow{Module: "iam", Resource: "account", Verb: verb, PerObject: true})
	}
	return catalog.NewFacts(catalog.Halves{Live: rows})
}
