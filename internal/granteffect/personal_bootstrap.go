// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package granteffect

import (
	"errors"
	"maps"
	"slices"

	"github.com/PRO-Robotech/kaname/internal/domain"
)

// PersonalBootstrapEffects compares held sources across personal registration.
// The writer proves absence of the four new resource coordinates and their
// incoming references, and captures sources for both the objects and the
// newly admitted speaker (including groups, both system classes and restores).
// This calculation does not establish admission or exempt a self-grant.
type PersonalBootstrapEffects struct {
	resources              *AccountCreationEffects
	person                 *InviteMembershipEffects
	subject                domain.Subject
	groupMembershipsAbsent bool
}

// PreparePersonalBootstrap takes the prospective ACTIVE row for a fresh
// identity or the held PENDING row for an invitation. For an invitation,
// previous must enumerate the user's native membership accounts; the writer
// must establish that every OLD model pointer agrees with that enumeration.
// Both the exact emitted path and the native selector scope are significant.
// Set groupMembershipsAbsent only when the writer holds the absence of all
// group memberships for this person through the entire admission.
// Set serviceOrigin only after proving the pending user and previous account
// against the private ordinary service invitation origin.
func (b *Bundle) PreparePersonalBootstrap(user domain.User, existing, groupMembershipsAbsent, serviceOrigin bool, previous []domain.Account, account domain.Account, project domain.ProjectID, owner, admin domain.AccessBindingID) (*PersonalBootstrapEffects, error) {
	invalid := errors.New("unconfirmed native personal bootstrap image")
	if !domain.IsPersonalAccountName(account.Name) || len(account.Labels) != 0 || len(account.AccessLabels) != 0 ||
		user.ID != account.OwnerUserID || admin == "" {
		return nil, invalid
	}
	if len(previous) >= maxInitialRegistrationAncestorPaths {
		return nil, ErrUnionLimit
	}
	if existing {
		validOrigin := metadataUserID.MatchString(string(user.InvitedBy)) && !serviceOrigin || user.InvitedBy == "" && serviceOrigin
		if user.InviteStatus != domain.InviteStatusPending || !validOrigin || user.ExternalID != "" ||
			user.AccountID == account.ID || !slices.ContainsFunc(previous, func(a domain.Account) bool { return a.ID == user.AccountID }) ||
			slices.ContainsFunc(previous, func(a domain.Account) bool { return a.ID == account.ID }) {
			return nil, invalid
		}
	} else if user.InviteStatus != domain.InviteStatusActive || user.InvitedBy != "" || serviceOrigin || user.AccountID != account.ID || len(previous) != 0 {
		return nil, invalid
	}
	subject := domain.Subject{Type: domain.SubjectTypeUser, ID: domain.SubjectID(user.ID)}
	resources, err := b.prepareAccountCreation(account, project, owner, admin, subject)
	if err != nil {
		return nil, err
	}
	// The account INSERT has known empty ordinary and protected labels.
	account.Labels, account.AccessLabels = domain.Labels{}, domain.Labels{}
	person, err := b.PrepareInviteMembership(user, existing, previous, account, domain.ClusterSingletonID)
	if err != nil {
		return nil, err
	}
	if existing {
		// Activation updates the states of existing memberships. It does not
		// insert a membership in the personal account or move the primary
		// account. bootstrapTuples nevertheless emits the personal account
		// pointer on iam_user. Keep that model hop, with the native scope
		// of every user image still taken only from the actual memberships.
		memberships := person.before[0][""].ParentAccountIDs
		for _, path := range person.after {
			root := path[""]
			root.ParentAccountIDs = memberships
			path[""] = root
		}
	}
	return &PersonalBootstrapEffects{resources: resources, person: person, subject: subject, groupMembershipsAbsent: groupMembershipsAbsent}, nil
}

// PreservesInviteUserProjection compares the held native materializer input
// with the root of every before and after effect path for the invitation.
func (p *PersonalBootstrapEffects) PreservesInviteUserProjection(object domain.MirrorObject) bool {
	if p == nil || p.person == nil || object.ObjectType != "iam.user" ||
		len(p.person.before) == 0 || len(p.person.after) == 0 {
		return false
	}
	for _, paths := range [][]map[string]domain.MirrorObject{p.person.before, p.person.after} {
		for _, path := range paths {
			root := path[""]
			if root.ObjectType != object.ObjectType || root.ObjectID != object.ObjectID ||
				root.ParentProjectID != object.ParentProjectID || root.CreatedBy != object.CreatedBy ||
				!slices.Equal(root.ParentAccountIDs, object.ParentAccountIDs) ||
				!maps.Equal(root.Labels, object.Labels) || !maps.Equal(root.AccessLabels, object.AccessLabels) {
				return false
			}
		}
	}
	return true
}

// mayAdmit includes both classes of an authenticated person. Without a held
// absence, group grants can also become usable by that person. Regardless of
// that absence, the compiler checks groups' effects on the changed objects.
func (p *PersonalBootstrapEffects) mayAdmit(holder domain.Subject) bool {
	return holder == p.subject || holder.IsSystemClass() || (!p.groupMembershipsAbsent && holder.Type == domain.SubjectTypeGroup)
}

// Binding compares one held binding for one typed recipient. A source that
// may become usable by the person requires its full effect at its original
// scope, even if none of the five object coordinates falls inside it.
func (p *PersonalBootstrapEffects) Binding(src Binding, work *ProofBudget) MetadataDelta {
	if p == nil || p.resources == nil || p.person == nil {
		return MetadataDelta{}
	}
	resources := p.resources.Binding(src)
	if !resources.After.Complete() {
		return resources
	}
	person := p.person.Binding(src, work)
	var admission *Set
	if p.mayAdmit(src.Recipient) {
		whole := p.resources.compiler.Compile(src)
		admission = &whole
	}
	return p.combine(resources, person, admission, work)
}

// Direct compares a source-backed fact. A globally captured fact for the
// person, a group or a class can be outside the new resource hierarchy.
func (p *PersonalBootstrapEffects) Direct(src Direct, work *ProofBudget) MetadataDelta {
	if p == nil || p.resources == nil || p.person == nil {
		return MetadataDelta{}
	}
	c := p.resources.compiler
	if !materializedToken(string(src.Recipient.ID)) || !materializedToken(src.ObjectID) {
		return c.initialRegistrationFailure("invalid personal bootstrap direct source")
	}
	admitted := p.mayAdmit(src.Recipient)
	if !admitted && !p.containsCoordinate(src) {
		return c.initialRegistrationFailure("direct source outside held personal bootstrap hierarchy")
	}
	source := c.CompileDirect(src)
	if !source.Complete() {
		return MetadataDelta{Before: source, After: source}
	}
	var admission *Set
	if admitted {
		admission = &source
	}
	return p.combine(p.resources.delta(source), p.person.delta(source, work), admission, work)
}

func (p *PersonalBootstrapEffects) containsCoordinate(src Direct) bool {
	c := p.resources.compiler
	for _, root := range p.resources.roots {
		if c.nativeAccountChildCreationCoordinate(src, root.nodes) {
			return true
		}
	}
	for _, nodes := range p.person.after {
		if c.nativeAccountChildCreationCoordinate(src, nodes) {
			return true
		}
	}
	return false
}

func (p *PersonalBootstrapEffects) combine(resources, person MetadataDelta, admission *Set, work *ProofBudget) MetadataDelta {
	for _, delta := range []MetadataDelta{resources, person} {
		if !delta.Before.Complete() || !delta.After.Complete() {
			return delta
		}
	}
	after := []Set{resources.After, person.After}
	before := person.Before
	if admission != nil {
		if !admission.Complete() {
			return MetadataDelta{Before: *admission, After: *admission}
		}
		// The source may newly benefit this speaker on existing objects.
		// OLD rights of a previous group member, or of a pending account's
		// unauthenticated identity, cannot cover the speaker's delta.
		before = resources.Before
		after = append(after, *admission)
	}
	for _, set := range after {
		if !work.Charge(1 + set.steps + len(set.effects)) {
			limit := p.person.limit()
			return MetadataDelta{Before: limit, After: limit}
		}
	}
	return MetadataDelta{Before: before, After: Union(after...)}
}
