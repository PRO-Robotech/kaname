// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"slices"

	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	"github.com/PRO-Robotech/kaname/internal/grantpolicy"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/jackc/pgx/v5"
)

type bindingObjectCreationGrant struct {
	held        *initialRegistrationCapture
	catalog     *resourceCatalogCapture
	binding     domain.AccessBinding
	ancestors   inviteProjectBindingInputs
	image       *granteffect.AccountChildCreationEffects
	effects     initialRegistrationGrantEffects
	work        *granteffect.ProofBudget
	scopes      []domain.ScopeAnchor
	projections map[domain.RoleID]bool
}

func (p *GrantPolicyWriters) captureBindingObjectCreationGrant(ctx context.Context, tx pgx.Tx, binding domain.AccessBinding, request *policyWriteRequest) (*bindingObjectCreationGrant, error) {
	life, err := newResourceAttemptLifetime(tx.Conn(), p.bundle)
	if err != nil {
		return nil, err
	}
	result, err := captureBindingObjectCreationGrant(ctx, tx, life, binding, request)
	if err != nil {
		life.close()
	}
	return result, err
}

func captureBindingObjectCreationGrant(ctx context.Context, tx pgx.Tx, life *resourceAttemptLifetime, binding domain.AccessBinding, request *policyWriteRequest) (*bindingObjectCreationGrant, error) {
	source, err := newResourceSourceCapture(tx, preparedAdministrativeReadBudget(ctx), life)
	if err != nil {
		return nil, err
	}
	remaining := granteffect.MaxInputBytes
	source.remainingBytes = &remaining
	parents, err := newResourceParentCapture(tx, source)
	if err != nil {
		return nil, err
	}
	ref := domain.ResourceRef{Type: "iam.accessBinding", ID: string(binding.ID)}
	catalog, err := parents.catalog(ctx, ref.Type)
	if err != nil {
		return nil, err
	}
	entry, found := catalog.selected()
	if !found || !entry.live || entry.identity.Dotted != ref.Type || entry.identity.ObjectType != "iam_access_binding" {
		return nil, kaname.ErrSourceUnconfirmed
	}
	if err := captureAbsentNativeBinding(ctx, parents, ref.ID); err != nil {
		return nil, err
	}
	g := &bindingObjectCreationGrant{held: &initialRegistrationCapture{actor: request.actor}, catalog: catalog,
		binding: binding, work: granteffect.NewProofBudget()}
	if err := g.captureSources(ctx, parents, ref); err != nil {
		return nil, err
	}
	g.image, err = life.bundle.PrepareBindingObjectCreation(binding, g.ancestors.Project, g.ancestors.Account,
		domain.ClusterSingletonID, g.ancestors.DirectProjectCluster)
	if err != nil {
		return nil, kaname.ErrSourceUnconfirmed
	}
	g.effects, err = g.held.compileInitialObjectGrants(ctx, g.work, g.image.Direct, g.image.Binding)
	if err != nil {
		return nil, err
	}
	if err = g.held.declareInitialObjectIssuer(ctx, request.actor, g.scopes, g.scopes[0], request.nativeQuestions); err != nil {
		return nil, err
	}
	request.readRoles = append(request.readRoles, g.held.projectionRoleIDs()...)
	slices.Sort(request.readRoles)
	request.readRoles = slices.Compact(request.readRoles)
	request.remainingReceiptBytes = source.remainingBytes
	if err = source.seal(); err != nil {
		return nil, err
	}
	return g, ctx.Err()
}

func (g *bindingObjectCreationGrant) captureSources(ctx context.Context, parents *resourceParentCapture, ref domain.ResourceRef) error {
	cluster := domain.ScopeAnchor{Type: "cluster", ID: domain.ClusterSingletonID}
	anchor := g.binding.ResourceID
	var err error
	switch g.binding.Scope {
	case domain.ScopeAccount:
		g.scopes = []domain.ScopeAnchor{{Type: "account", ID: anchor}, cluster}
		g.ancestors.Account, g.held, err = captureNativeInitialAccountSources(ctx, parents, ref, domain.AccountID(anchor), g.held.actor)
		return err
	case domain.ScopeProject:
		rows, err := parents.source.read(ctx, parents.tx, resourceSourceKey{kind: resourceSourceIAMObject, typ: "iam.project", id: anchor})
		if err != nil {
			return err
		}
		if len(rows) == 0 {
			return iamerr.Wrapf(iamerr.ErrReferenceMissing, "Project %s not found", anchor)
		}
		projects, err := resourceDecodeRows[struct {
			ID        string `json:"id"`
			AccountID string `json:"account_id"`
		}](rows)
		if err != nil || len(projects) != 1 || projects[0].ID != anchor ||
			domain.ScopeAccount.ValidateAgainst("account", projects[0].AccountID) != nil {
			return kaname.ErrSourceUnconfirmed
		}
		g.scopes = initialRegistrationBindingScopes(anchor, projects[0].AccountID)
		g.ancestors, err = captureNativeProjectBindingAncestors(ctx, parents, g.held, g.scopes)
		if err != nil {
			return err
		}
	case domain.ScopeCluster:
		g.scopes = []domain.ScopeAnchor{cluster}
		held, err := captureInitialRegistrationAncestorSources(ctx, parents, cluster)
		if err != nil {
			return err
		}
		g.held.ancestors = []initialRegistrationAncestorSources{held}
	default:
		return kaname.ErrSourceUnconfirmed
	}
	g.held.ledgerHolders, err = parents.captureInitialRegistrationLedgerHolders(ctx, g.held.ancestors)
	if err != nil {
		return err
	}
	if err = captureInitialObjectRelationBindings(ctx, parents, g.held, g.scopes); err != nil {
		return err
	}
	g.held.initialRegistrationBindingCensus, err = captureInitialObjectRoleBindings(ctx, parents, ref, g.scopes)
	if err != nil {
		return err
	}
	return g.held.captureRoleProjectionChildren(ctx)
}

func (g *bindingObjectCreationGrant) recheck(ctx context.Context, w *authorityWriteTx, plan *policyPlan) error {
	source := g.held.source
	if w.fence.mode != kaname.AuthorityFenceGlobal || plan.request.actor != g.held.actor ||
		plan.producers == nil || plan.nativeBudget != source.budget {
		return kaname.ErrSourceUnconfirmed
	}
	if err := source.lifetime.prepare(w); err != nil {
		return err
	}
	if err := g.catalog.recheck(ctx, w.tx, source.budget); err != nil {
		return err
	}
	if err := source.recheck(ctx, w); err != nil {
		return err
	}
	var err error
	g.projections, err = g.held.observeRoleProjections(ctx, w)
	if err != nil {
		return err
	}
	index := 0
	err = visitActorReceiptPopulation(ctx, w.tx, g.held.actor, source.budget, source.remainingBytes, func(row producerReceiptWitness) error {
		if index >= len(plan.producers.receipts) || row != plan.producers.receipts[index] {
			return kaname.ErrAuthorityClassificationChanged
		}
		index++
		return nil
	})
	if err != nil {
		return err
	}
	if index != len(plan.producers.receipts) {
		return kaname.ErrAuthorityClassificationChanged
	}
	return ctx.Err()
}

func (g *bindingObjectCreationGrant) authorize(ctx context.Context, w *semanticAuthorityWriteTx) error {
	life := g.held.source.lifetime
	if err := life.bind(w.authorityWriteTx); err != nil {
		return err
	}
	if !life.valid(w.authorityWriteTx, w.bundle) || g.projections == nil || w.producerBudget != g.held.source.budget {
		return kaname.ErrSourceUnconfirmed
	}
	account := domain.ScopeAnchor{Type: "account", ID: string(g.ancestors.Account.ID)}
	cluster := domain.ScopeAnchor{Type: "cluster", ID: domain.ClusterSingletonID}
	pointers := make(map[domain.MembershipTuple]bool)
	var owners []granteffect.Direct
	if g.binding.Scope != domain.ScopeCluster {
		pointers[domain.MembershipTuple{Object: "account:" + account.ID, Relation: "cluster", User: "cluster:" + cluster.ID}] = true
		owners = []granteffect.Direct{g.held.accountOwner}
	} else {
		account = cluster
	}
	if g.binding.Scope == domain.ScopeProject {
		project := "project:" + string(g.ancestors.Project.ID)
		pointers[domain.MembershipTuple{Object: project, Relation: "account", User: "account:" + account.ID}] = true
		if g.ancestors.DirectProjectCluster {
			pointers[domain.MembershipTuple{Object: project, Relation: "cluster", User: "cluster:" + cluster.ID}] = true
		}
	}
	image, err := g.image.AncestorProofImage()
	if err != nil {
		return kaname.ErrSourceUnconfirmed
	}
	if err := checkHeldObjectAncestorFacts(ctx, g.held, &g.effects, life.at, g.work, g.scopes, account, pointers, image, g.image.Direct, owners); err != nil {
		return err
	}
	sources, err := g.held.nativeCreationSources(&g.effects, life.at, g.projections)
	if err != nil {
		return err
	}
	if g.binding.Scope == domain.ScopeCluster && len(sources) == 0 {
		return ctx.Err()
	}
	return grantpolicy.RequireBindingObjectCreationGrant(ctx, w, g.held.actor, g.binding, g.ancestors.Project,
		g.ancestors.Account, domain.ClusterSingletonID, g.ancestors.DirectProjectCluster, sources, g.work)
}
