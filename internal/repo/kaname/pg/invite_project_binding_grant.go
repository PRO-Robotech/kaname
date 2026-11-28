// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"maps"
	"reflect"
	"slices"

	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	"github.com/PRO-Robotech/kaname/internal/grantpolicy"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
)

const (
	inviteBindingCatalogType = "iam.accessBinding"
	inviteBindingModelType   = "iam_access_binding"
)

// The prospective role is a NEW grant carrier. held describes only the
// sources that exist before the invite and can be used to plan OLD questions.
type inviteProjectBindingGrant struct {
	held     *initialRegistrationCapture
	scopes   []domain.ScopeAnchor
	inputs   inviteProjectBindingInputs
	image    *granteffect.InviteProjectBindingEffects
	effects  initialRegistrationGrantEffects
	proposed initialRegistrationBindingGrant
	work     *granteffect.ProofBudget
}

type inviteProjectBindingInputs struct {
	Project              domain.Project
	Account              domain.Account
	DirectProjectCluster bool
}

func captureInviteProjectBindingGrant(
	ctx context.Context,
	parents *resourceParentCapture,
	binding domain.AccessBinding,
	recipientID domain.UserID,
	oldRole domain.Role,
	actor domain.Subject,
	accountID domain.AccountID,
	work *granteffect.ProofBudget,
) (*inviteProjectBindingGrant, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	recipient := domain.Subject{Type: domain.SubjectTypeUser, ID: domain.SubjectID(recipientID)}
	exactBinding := inviteBinding(kaname.InviteDecisionIntent{
		BindingID: binding.ID, ProjectID: domain.ProjectID(binding.ResourceID), RoleID: oldRole.ID, GrantedBy: binding.GrantedByUserID,
	}, recipientID)
	if parents == nil || parents.source == nil || parents.source.lifetime == nil || work == nil || recipient.Validate() != nil ||
		!nativeQuestionToken(string(binding.ID)) || !nativeQuestionToken(string(oldRole.ID)) || !nativeQuestionToken(string(recipient.ID)) ||
		!reflect.DeepEqual(binding, exactBinding) || domain.ScopeProject.ValidateAgainst("project", binding.ResourceID) != nil ||
		domain.ScopeAccount.ValidateAgainst("account", string(accountID)) != nil {
		return nil, kaname.ErrSourceUnconfirmed
	}
	ref := domain.ResourceRef{Type: inviteBindingCatalogType, ID: string(binding.ID)}
	if err := captureAbsentNativeBinding(ctx, parents, ref.ID); err != nil {
		return nil, err
	}
	g := &inviteProjectBindingGrant{
		held:   &initialRegistrationCapture{actor: actor},
		scopes: initialRegistrationBindingScopes(binding.ResourceID, string(accountID)),
		work:   work,
	}
	var err error
	g.inputs, err = captureNativeProjectBindingAncestors(ctx, parents, g.held, g.scopes)
	if err != nil {
		return nil, err
	}
	bundle := parents.source.lifetime.bundle
	g.image, err = bundle.PrepareInviteProjectBinding(binding, g.inputs.Project, g.inputs.Account, domain.ClusterSingletonID, g.inputs.DirectProjectCluster)
	if err != nil {
		return nil, kaname.ErrSourceUnconfirmed
	}
	g.held.ledgerHolders, err = parents.captureInitialRegistrationLedgerHolders(ctx, g.held.ancestors)
	if err != nil {
		return nil, err
	}
	if err = captureInitialObjectRelationBindings(ctx, parents, g.held, g.scopes); err != nil {
		return nil, err
	}
	g.held.initialRegistrationBindingCensus, err = captureInitialObjectRoleBindings(ctx, parents, ref, g.scopes)
	if err != nil {
		return nil, err
	}
	proposed, err := captureInviteProposedRole(ctx, parents, binding, oldRole, recipient, g.scopes[0], g.scopes[1])
	if err != nil {
		return nil, err
	}
	if err = g.held.captureRoleProjectionChildren(ctx, proposed.binding.Role.ID); err != nil {
		return nil, err
	}
	// Compile the proposed and existing carriers together against the same
	// byte, effect and work limits. The folded OLD proof sees only held sources.
	capture, census := *g.held, *g.held.initialRegistrationBindingCensus
	census.bindings = append(slices.Clone(census.bindings), proposed)
	capture.initialRegistrationBindingCensus = &census
	g.effects, err = capture.compileInitialObjectGrants(ctx, work, g.image.Direct, g.image.Binding)
	if err != nil {
		return nil, err
	}
	last := len(g.effects.bindings) - 1
	if last < 0 || g.effects.bindings[last].binding.SourceID != ref.ID || g.effects.bindings[last].binding.Recipient != recipient {
		return nil, kaname.ErrSourceUnconfirmed
	}
	g.proposed = g.effects.bindings[last]
	g.effects.bindings = g.effects.bindings[:last:last]
	return g, ctx.Err()
}

func captureAbsentNativeBinding(ctx context.Context, parents *resourceParentCapture, id string) error {
	for _, predicate := range []struct {
		typ   string
		kinds []resourceSourceKind
	}{
		{inviteBindingCatalogType, []resourceSourceKind{resourceSourceIAMObject, resourceSourceMirror, resourceSourceObjectMembers, resourceSourceObjectLedger}},
		{inviteBindingModelType, []resourceSourceKind{resourceSourceParentEdges, resourceSourceDescendantEdges, resourceSourceRegistrationScopes, resourceSourceProjectBinding, resourceSourceRegistrationPointers, resourceSourcePointerFacts, resourceSourceFactLedgerHolders, resourceSourceObjectReceipts, resourceSourceObjectPublication, resourceSourceObjectRetirement}},
		{"binding", []resourceSourceKind{resourceSourceBindingSubjects, resourceSourceBindingMembers, resourceSourceBindingLedger}},
	} {
		for _, kind := range predicate.kinds {
			rows, err := parents.source.read(ctx, parents.tx, resourceSourceKey{kind: kind, typ: predicate.typ, id: id})
			if err != nil {
				return err
			}
			if len(rows) != 0 {
				return kaname.ErrSourceUnconfirmed
			}
		}
	}
	return nil
}

func captureNativeProjectBindingAncestors(ctx context.Context, parents *resourceParentCapture, held *initialRegistrationCapture,
	scopes []domain.ScopeAnchor,
) (inviteProjectBindingInputs, error) {
	project, account, cluster := scopes[0], scopes[1], scopes[2]
	var inputs inviteProjectBindingInputs
	rows, err := parents.source.read(ctx, parents.tx, resourceSourceKey{kind: resourceSourceIAMObject, typ: domain.ScopeTypeProjectDotted, id: project.ID})
	if err != nil {
		return inputs, err
	}
	projects, err := resourceDecodeRows[struct {
		ID           domain.ProjectID `json:"id"`
		AccountID    domain.AccountID `json:"account_id"`
		Labels       domain.Labels    `json:"labels"`
		AccessLabels domain.Labels    `json:"access_labels"`
	}](rows)
	if err != nil || len(projects) != 1 || string(projects[0].ID) != project.ID || string(projects[0].AccountID) != account.ID {
		return inputs, kaname.ErrSourceUnconfirmed
	}
	p := projects[0]
	inputs.Project = domain.Project{ID: p.ID, AccountID: p.AccountID, Labels: p.Labels, AccessLabels: p.AccessLabels}
	for _, scope := range scopes {
		ancestor, err := captureInitialRegistrationAncestorSources(ctx, parents, scope)
		if err != nil {
			return inputs, err
		}
		held.ancestors = append(held.ancestors, ancestor)
	}
	projectSources, accountSources := held.ancestors[0], held.ancestors[1]
	inputs.Account, held.accountOwner, err = captureInviteAccount(ctx, parents, accountSources)
	if err != nil {
		return inputs, err
	}
	inputs.DirectProjectCluster, err = captureInviteProjectBindingPaths(ctx, parents, projectSources, accountSources, cluster)
	return inputs, err
}

func captureInviteProjectBindingPaths(ctx context.Context, parents *resourceParentCapture, project, account initialRegistrationAncestorSources, cluster domain.ScopeAnchor) (bool, error) {
	owns, err := project.hasPointer("account", account.coordinate)
	if err != nil || !owns {
		return false, kaname.ErrSourceUnconfirmed
	}
	direct, err := project.hasPointer("cluster", cluster)
	if err != nil {
		return false, err
	}
	projectParents := map[domain.ScopeAnchor]int{account.coordinate: 1}
	if direct {
		projectParents[cluster] = 1
	}
	actual, err := parents.initialRegistrationParents(ctx, project.coordinate, projectParents)
	if err != nil {
		return false, err
	}
	if !maps.Equal(actual, projectParents) {
		return false, kaname.ErrSourceUnconfirmed
	}
	if err = parents.captureInitialAccountClusterPath(ctx, account, cluster); err != nil {
		return false, err
	}
	accountParents := map[domain.ScopeAnchor]int{cluster: 1}
	actual, err = parents.initialRegistrationParents(ctx, account.coordinate, accountParents)
	if err != nil {
		return false, err
	}
	if !maps.Equal(actual, accountParents) {
		return false, kaname.ErrSourceUnconfirmed
	}
	return direct, nil
}

func captureInviteProposedRole(ctx context.Context, parents *resourceParentCapture, binding domain.AccessBinding, oldRole domain.Role, recipient domain.Subject, project, account domain.ScopeAnchor) (initialRegistrationBinding, error) {
	rows, err := parents.source.read(ctx, parents.tx, resourceSourceKey{kind: resourceSourceRole, typ: "role", id: string(oldRole.ID)})
	if err != nil {
		return initialRegistrationBinding{}, err
	}
	authored, err := selectorMoveGrantRole(parents.source, oldRole.ID)
	if err != nil {
		return initialRegistrationBinding{}, err
	}
	if authored.Lifecycle.State != domain.RoleLifecycleDeclared || !domain.IsRoleAssignableInAccount(authored, project.Type, project.ID, account.ID) {
		return initialRegistrationBinding{}, iamerr.ErrFailedPrecondition
	}
	if authored.ClusterID != oldRole.ClusterID || authored.AccountID != oldRole.AccountID || authored.ProjectID != oldRole.ProjectID ||
		authored.IsSystem != oldRole.IsSystem || authored.OwnerModule != oldRole.OwnerModule ||
		!slices.Equal(authored.Permissions, oldRole.Permissions) || !reflect.DeepEqual(authored.Rules, oldRole.Rules) {
		return initialRegistrationBinding{}, kaname.ErrSourceUnconfirmed
	}
	selectors, err := parents.source.read(ctx, parents.tx, resourceSourceKey{kind: resourceSourceRoleSelectors, typ: "role", id: string(authored.ID)})
	if err != nil {
		return initialRegistrationBinding{}, err
	}
	materialized, err := resourceCapturedMaterializingRole(rows[0].value, selectors)
	if err != nil {
		return initialRegistrationBinding{}, err
	}
	return initialRegistrationBinding{
		binding: granteffect.Binding{
			SourceID: string(binding.ID), Role: materialized, Scope: project, Target: binding.Target,
			Recipient: recipient, Subjects: slices.Clone(binding.Subjects), CapabilityVersion: 1,
		},
		authoredRules: authored.Rules,
	}, nil
}

func (g *inviteProjectBindingGrant) observeRoleProjections(ctx context.Context, w *authorityWriteTx) (map[domain.RoleID]bool, error) {
	return g.held.observeRoleProjections(ctx, w, g.proposed.binding.Role.ID)
}

func (g *inviteProjectBindingGrant) require(ctx context.Context, w *plannedSemanticWriteTx, projections map[domain.RoleID]bool) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if g == nil || w == nil || !g.held.source.lifetime.valid(w.authorityWriteTx, w.bundle) ||
		!w.validActor(g.held.actor) || w.producerBudget != g.held.source.budget {
		return kaname.ErrSourceUnconfirmed
	}
	project, account, cluster := g.scopes[0], g.scopes[1], g.scopes[2]
	clusterRef := cluster.Type + ":" + cluster.ID
	pointers := map[domain.MembershipTuple]bool{
		{Object: project.Type + ":" + project.ID, Relation: "account", User: account.Type + ":" + account.ID}: true,
		{Object: account.Type + ":" + account.ID, Relation: "cluster", User: clusterRef}:                      true,
	}
	if g.inputs.DirectProjectCluster {
		pointers[domain.MembershipTuple{Object: project.Type + ":" + project.ID, Relation: "cluster", User: clusterRef}] = true
	}
	at := w.AuthorityFence().DecisionAt()
	if err := checkInitialObjectAncestorFacts(ctx, g.held, &g.effects, at, g.work, g.scopes, account, pointers, g.inputs, g.image.Direct); err != nil {
		return err
	}
	changes := make([]grantpolicy.InitialRegistrationGrant, 0, 2+len(g.effects.clusterAdmins)+len(g.effects.scopeRelations)+len(g.effects.bindings))
	changes = append(changes, grantpolicy.InitialRegistrationGrant{Recipient: g.held.accountOwner.Recipient, Authored: g.effects.accountOwner})
	for _, grant := range g.effects.clusterAdmins {
		changes = append(changes, grantpolicy.InitialRegistrationGrant{Recipient: grant.source.Recipient, Authored: grant.effects, ExpiresAt: grant.expiresAt})
	}
	for _, grant := range g.effects.scopeRelations {
		if grant.binding.Status != domain.AccessBindingStatusRevoked {
			changes = append(changes, grantpolicy.InitialRegistrationGrant{Recipient: grant.source.Recipient, Authored: grant.effects, ExpiresAt: grant.binding.ExpiresAt})
		}
	}
	for _, grant := range append(g.effects.bindings, g.proposed) {
		if (grant.expiresAt == nil || grant.expiresAt.After(at)) && !projections[grant.binding.Role.ID] {
			return kaname.ErrSourceUnconfirmed
		}
		change := grantpolicy.InitialRegistrationGrant{
			Recipient: grant.binding.Recipient, Binding: &grant.binding, Authored: grant.authored, ExpiresAt: grant.expiresAt,
		}
		if grant.differentProjection {
			change.Materialized = &grant.materialized
		}
		changes = append(changes, change)
	}
	return grantpolicy.RequireInviteProjectBindingGrant(ctx, w, g.held.actor, project, g.work, changes)
}
