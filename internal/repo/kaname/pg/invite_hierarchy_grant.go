// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"maps"
	"reflect"

	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	"github.com/PRO-Robotech/kaname/internal/grantpolicy"
	"github.com/PRO-Robotech/kaname/internal/hierarchy"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
)

// One RR image of the global person and its old and proposed membership
// ancestry. A prospective identity must never be used as an issuer source.
type inviteHierarchyGrant struct {
	held     *initialRegistrationCapture
	user     domain.User
	account  domain.Account
	previous []domain.Account
	existing bool
	scopes   []domain.ScopeAnchor
	image    *granteffect.InviteMembershipEffects
	effects  initialRegistrationGrantEffects
	work     *granteffect.ProofBudget
}

func stageInviteHierarchyGrant(ctx context.Context, parents *resourceParentCapture, in kaname.InviteDecisionIntent, identity inviteIdentityPlan, work *granteffect.ProofBudget) (*inviteHierarchyGrant, error) {
	bundle := parents.source.lifetime.bundle
	g := &inviteHierarchyGrant{held: &initialRegistrationCapture{actor: in.Actor}, existing: identity.existing, work: work}
	previousIDs, err := g.capturePerson(ctx, parents, in, identity)
	if err != nil {
		return nil, err
	}
	g.scopes = []domain.ScopeAnchor{{Type: "account", ID: string(in.AccountID)}}
	for _, id := range previousIDs {
		if id == string(in.AccountID) {
			return nil, kaname.ErrAuthorityClassificationChanged
		}
		g.scopes = append(g.scopes, domain.ScopeAnchor{Type: "account", ID: id})
	}
	cluster := domain.ScopeAnchor{Type: "cluster", ID: domain.ClusterSingletonID}
	g.scopes = append(g.scopes, cluster)
	for i, scope := range g.scopes {
		ancestor, err := captureInitialRegistrationAncestorSources(ctx, parents, scope)
		if err != nil {
			return nil, err
		}
		g.held.ancestors = append(g.held.ancestors, ancestor)
		if scope == cluster {
			continue
		}
		if err = parents.captureInitialAccountClusterPath(ctx, ancestor, cluster); err != nil {
			return nil, err
		}
		account, owner, err := captureInviteAccount(ctx, parents, ancestor)
		if err != nil {
			return nil, err
		}
		if i == 0 {
			g.account, g.held.accountOwner = account, owner
		} else {
			g.previous = append(g.previous, account)
			g.held.additionalAccountOwners = append(g.held.additionalAccountOwners, owner)
		}
	}
	g.image, err = bundle.PrepareInviteMembership(g.user, g.existing, g.previous, g.account, domain.ClusterSingletonID)
	if err != nil {
		return nil, kaname.ErrSourceUnconfirmed
	}
	g.held.ledgerHolders, err = parents.captureInitialRegistrationLedgerHolders(ctx, g.held.ancestors)
	if err != nil {
		return nil, err
	}
	if err := captureInitialObjectRelationBindings(ctx, parents, g.held, g.scopes); err != nil {
		return nil, err
	}
	g.held.initialRegistrationBindingCensus, err = captureInitialObjectRoleBindings(ctx, parents, domain.ResourceRef{Type: "iam.user", ID: string(g.user.ID)}, g.scopes)
	if err != nil {
		return nil, err
	}
	if err := g.held.captureRoleProjectionChildren(ctx); err != nil {
		return nil, err
	}
	g.effects, err = g.held.compileHeldObjectGrants(ctx, g.work, g.direct, func(b granteffect.Binding) granteffect.MetadataDelta { return g.image.Binding(b, g.work) }, !g.existing)
	if err != nil {
		return nil, err
	}
	return g, nil
}

func captureAbsentInviteObject(ctx context.Context, parents *resourceParentCapture, id string) error {
	for _, predicate := range []struct {
		typ   string
		kinds []resourceSourceKind
	}{
		{"iam.user", []resourceSourceKind{resourceSourceIAMObject, resourceSourceUserMemberships, resourceSourceMirror, resourceSourceObjectMembers, resourceSourceObjectLedger, resourceSourceInviteIdentityResidue}},
		{"iam_user", []resourceSourceKind{resourceSourceParentEdges, resourceSourceDescendantEdges, resourceSourceRegistrationScopes, resourceSourceProjectBinding, resourceSourceRegistrationPointers, resourceSourcePointerFacts, resourceSourceFactLedgerHolders, resourceSourceObjectReceipts, resourceSourceObjectPublication, resourceSourceObjectRetirement}},
	} {
		for _, kind := range predicate.kinds {
			rows, err := parents.source.read(ctx, parents.tx, resourceSourceKey{kind: kind, typ: predicate.typ, id: id})
			if err != nil {
				return err
			}
			if len(rows) > 0 {
				return kaname.ErrSourceUnconfirmed
			}
		}
	}
	return nil
}

func (g *inviteHierarchyGrant) capturePerson(ctx context.Context, parents *resourceParentCapture, in kaname.InviteDecisionIntent, identity inviteIdentityPlan) ([]string, error) {
	id := string(identity.recipient)
	if !identity.existing {
		g.user = domain.User{ID: identity.recipient, AccountID: in.AccountID}
		return nil, captureAbsentInviteObject(ctx, parents, id)
	}
	rows, err := parents.source.read(ctx, parents.tx, resourceSourceKey{kind: resourceSourceIAMObject, typ: "iam.user", id: id})
	if err != nil {
		return nil, err
	}
	users, err := resourceDecodeRows[struct {
		ID           domain.UserID `json:"id"`
		Labels       domain.Labels `json:"labels"`
		AccessLabels domain.Labels `json:"access_labels"`
	}](rows)
	if err != nil || len(users) != 1 || users[0].ID != identity.recipient || users[0].Labels == nil || users[0].AccessLabels == nil {
		return nil, kaname.ErrSourceUnconfirmed
	}
	g.user = domain.User{ID: identity.recipient, Labels: users[0].Labels, AccessLabels: users[0].AccessLabels}
	g.previous = []domain.Account{}
	ids, err := parents.userMembershipAccounts(ctx, id)
	if err != nil {
		return nil, err
	}
	if len(ids) >= hierarchy.MaxImmediateParents {
		return nil, kaname.ErrSourceReadLimit
	}
	native := make(map[domain.ScopeAnchor]int, len(ids))
	for _, id := range ids {
		native[domain.ScopeAnchor{Type: "account", ID: id}] = 1
	}
	raw, err := parents.source.read(ctx, parents.tx, resourceSourceKey{kind: resourceSourceParentEdges, typ: "iam_user", id: id})
	if err != nil {
		return nil, err
	}
	if len(raw) != 0 {
		return nil, kaname.ErrSourceUnconfirmed
	}
	actual, err := parents.initialRegistrationParents(ctx, domain.ScopeAnchor{Type: "iam_user", ID: id}, native)
	if err != nil {
		return nil, err
	}
	if !maps.Equal(actual, native) {
		return nil, kaname.ErrSourceUnconfirmed
	}
	return ids, nil
}

func captureInviteAccount(ctx context.Context, parents *resourceParentCapture, ancestor initialRegistrationAncestorSources) (domain.Account, granteffect.Direct, error) {
	account := ancestor.coordinate
	rows, err := parents.source.read(ctx, parents.tx, resourceSourceKey{kind: resourceSourceIAMObject, typ: "iam.account", id: account.ID})
	if err != nil {
		return domain.Account{}, granteffect.Direct{}, err
	}
	if len(rows) == 0 {
		return domain.Account{}, granteffect.Direct{}, iamerr.Wrapf(iamerr.ErrReferenceMissing, "Account %s not found", account.ID)
	}
	accounts, err := resourceDecodeRows[struct {
		ID           domain.AccountID `json:"id"`
		Labels       domain.Labels    `json:"labels"`
		AccessLabels domain.Labels    `json:"access_labels"`
	}](rows)
	if err != nil || len(accounts) != 1 || string(accounts[0].ID) != account.ID {
		return domain.Account{}, granteffect.Direct{}, kaname.ErrSourceUnconfirmed
	}
	owner, err := captureInitialRegistrationAccountOwner(ctx, parents, ancestor)
	if err != nil {
		return domain.Account{}, granteffect.Direct{}, err
	}
	return domain.Account{ID: accounts[0].ID, OwnerUserID: domain.UserID(owner.Recipient.ID), Labels: accounts[0].Labels, AccessLabels: accounts[0].AccessLabels}, owner, nil
}

func (g *inviteHierarchyGrant) direct(source granteffect.Direct) granteffect.MetadataDelta {
	return g.image.Direct(source, g.work)
}

func (g *inviteHierarchyGrant) require(ctx context.Context, w *plannedSemanticWriteTx, projections map[domain.RoleID]bool) error {
	if g == nil || !g.held.source.lifetime.valid(w.authorityWriteTx, w.bundle) || !w.validActor(g.held.actor) || w.producerBudget != g.held.source.budget {
		return kaname.ErrSourceUnconfirmed
	}
	account := g.scopes[0]
	// Creating the pair also lets the invited person read the membership and
	// discover the account once active. These account-scoped effects are
	// independent of who already has rights on the iam.user object. They have
	// no named role, so require held administration of the destination.
	if err := grantpolicy.RequireScopeAdministration(ctx, w, g.held.actor, account); err != nil {
		return err
	}
	at := w.AuthorityFence().DecisionAt()
	pointers := map[domain.MembershipTuple]bool{}
	for _, scope := range g.scopes {
		if scope.Type == "account" {
			pointers[domain.MembershipTuple{Object: "account:" + scope.ID, Relation: "cluster", User: "cluster:" + domain.ClusterSingletonID}] = true
		}
	}
	image := struct {
		User    domain.User
		Account domain.Account
	}{g.user, g.account}
	if err := checkInitialObjectAncestorFacts(ctx, g.held, &g.effects, at, g.work, g.scopes, account, pointers, image, g.direct); err != nil {
		return err
	}
	sources := []grantpolicy.InviteMembershipSource{{Direct: &g.held.accountOwner}}
	for i := range g.held.additionalAccountOwners {
		sources = append(sources, grantpolicy.InviteMembershipSource{Direct: &g.held.additionalAccountOwners[i]})
	}
	for i := range g.effects.clusterAdmins {
		row := &g.effects.clusterAdmins[i]
		sources = append(sources, grantpolicy.InviteMembershipSource{Direct: &row.source, ExpiresAt: row.expiresAt})
	}
	for i := range g.effects.scopeRelations {
		row := &g.effects.scopeRelations[i]
		if row.binding.Status != domain.AccessBindingStatusRevoked {
			sources = append(sources, grantpolicy.InviteMembershipSource{Direct: &row.source, ExpiresAt: row.binding.ExpiresAt, Pending: row.binding.Status == domain.AccessBindingStatusPending})
		}
	}
	for _, carrier := range g.held.bindings {
		if (carrier.expiresAt == nil || carrier.expiresAt.After(at)) && !projections[carrier.binding.Role.ID] {
			return kaname.ErrSourceUnconfirmed
		}
		b := carrier.binding
		b.Role.Rules = carrier.authoredRules
		src := grantpolicy.InviteMembershipSource{Binding: &b, ExpiresAt: carrier.expiresAt, Pending: carrier.pending}
		if !reflect.DeepEqual(carrier.authoredRules, carrier.binding.Role.Rules) {
			src.ProjectedRules = &carrier.binding.Role.Rules
		}
		sources = append(sources, src)
	}
	return grantpolicy.RequireInviteMembershipGrant(ctx, w, g.held.actor, g.user, g.existing, g.previous, g.account, domain.ClusterSingletonID, sources, g.work)
}

// Recheck the complete RR predicates, including empty ones, after the
// invitation writer's table and epoch waits. A new actor receipt or carrier
// invalidates the attempt even if all previously observed rows survived.
func recheckInviteGrantCapture(ctx context.Context, source *resourceSourceCapture, actor domain.Subject, w *authorityWriteTx, plan *policyPlan) error {
	if source == nil || plan == nil || plan.producers == nil || plan.nativeBudget != source.budget || plan.request.actor != actor {
		return kaname.ErrSourceUnconfirmed
	}
	if err := source.lifetime.prepare(w); err != nil {
		return err
	}
	if err := source.recheck(ctx, w); err != nil {
		return err
	}
	i := 0
	err := visitActorReceiptPopulation(ctx, w.tx, actor, source.budget, source.remainingBytes, func(row producerReceiptWitness) error {
		if i >= len(plan.producers.receipts) || row != plan.producers.receipts[i] {
			return kaname.ErrAuthorityClassificationChanged
		}
		i++
		return nil
	})
	if err != nil {
		return err
	}
	if i != len(plan.producers.receipts) {
		return kaname.ErrAuthorityClassificationChanged
	}
	return nil
}
