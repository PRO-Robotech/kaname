// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"errors"
	"fmt"

	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	"github.com/PRO-Robotech/kaname/internal/grantpolicy"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	"github.com/jackc/pgx/v5"
)

type projectCreationGrant struct {
	held    *initialRegistrationCapture
	plan    *policyPlan
	image   *granteffect.AccountChildCreationEffects
	effects initialRegistrationGrantEffects
	scopes  []domain.ScopeAnchor
	work    *granteffect.ProofBudget
}

func captureProjectCreationGrant(ctx context.Context, repo *Repository, tx pgx.Tx, life *resourceAttemptLifetime,
	project domain.Project, actor domain.Subject, budget *relverdict.AdministrativeReadBudget, questions *nativePolicyQuestions,
) (*projectCreationGrant, error) {
	source, err := newResourceSourceCapture(tx, budget, life)
	if err != nil {
		return nil, err
	}
	remaining := granteffect.MaxInputBytes
	source.remainingBytes = &remaining
	parents, err := newResourceParentCapture(tx, source)
	if err != nil {
		return nil, err
	}

	ref := domain.ResourceRef{Type: "iam.project", ID: string(project.ID)}
	// No native row, projected incarnation, or source can belong to this
	// future scope. Bindings naming it from existing scopes are captured below.
	for _, predicate := range []struct {
		typ   string
		kinds []resourceSourceKind
	}{
		{ref.Type, []resourceSourceKind{resourceSourceIAMObject, resourceSourceMirror, resourceSourceObjectMembers, resourceSourceObjectLedger}},
		{"project", []resourceSourceKind{resourceSourceParentEdges, resourceSourceDescendantEdges, resourceSourceRegistrationScopes, resourceSourceProjectBinding,
			resourceSourceRegistrationPointers, resourceSourcePointerFacts, resourceSourceFactLedgerHolders, resourceSourceObjectReceipts,
			resourceSourceObjectPublication, resourceSourceObjectRetirement, resourceSourceRegistrationScopeBindings, resourceSourceRegistrationScopeRelations}},
	} {
		for _, kind := range predicate.kinds {
			rows, err := source.read(ctx, tx, resourceSourceKey{kind: kind, typ: predicate.typ, id: ref.ID})
			if err != nil {
				return nil, fmt.Errorf("capture future project source %d: %w", kind, err)
			}
			if len(rows) != 0 {
				return nil, fmt.Errorf("future project source %d is present: %w", kind, kaname.ErrSourceUnconfirmed)
			}
		}
	}
	account, held, err := captureNativeInitialAccountSources(ctx, parents, ref, project.AccountID, actor)
	if err != nil {
		return nil, projectCreationSourceCause("capture project account sources", err)
	}
	image, err := life.bundle.PrepareProjectCreation(project, account, domain.ClusterSingletonID)
	if err != nil {
		return nil, errors.Join(kaname.ErrSourceUnconfirmed, err)
	}
	g := &projectCreationGrant{held: held, image: image, work: granteffect.NewProofBudget(), scopes: []domain.ScopeAnchor{
		{Type: "account", ID: string(account.ID)}, {Type: "cluster", ID: domain.ClusterSingletonID},
	}}
	g.effects, err = held.compileInitialObjectGrants(ctx, g.work, image.Direct, image.Binding)
	if err != nil {
		return nil, projectCreationSourceCause("compile project grant effects", err)
	}
	g.plan, err = held.captureInitialObjectIssuer(ctx, repo, g.scopes, g.scopes[0], policyWriteRequest{
		kind: kaname.AuthorityResource, actor: actor, global: true,
		owners:          []kaname.AuthorityOwnerRef{{Kind: "account", ID: string(account.ID)}},
		nativeQuestions: questions, remainingReceiptBytes: source.remainingBytes,
	})
	if err != nil {
		return nil, projectCreationSourceCause("capture project grant issuer", err)
	}
	if err := source.seal(); err != nil {
		return nil, err
	}
	return g, ctx.Err()
}

func (g *projectCreationGrant) confirmPopulation(ctx context.Context, w *authorityWriteTx) error {
	source := g.held.source
	if !source.sealed || !source.lifetime.beforeDecision(w) || w.fence.mode != kaname.AuthorityFenceGlobal ||
		g.plan.population == nil || !g.plan.population.valid() || g.plan.nativeBudget != source.budget {
		return kaname.ErrSourceUnconfirmed
	}
	current, err := readPolicyPopulationToken(ctx, w.tx, source.budget)
	if err != nil {
		return err
	}
	if current != *g.plan.population {
		return kaname.ErrAuthorityClassificationChanged
	}
	return nil
}

func (g *projectCreationGrant) recheck(ctx context.Context, w *authorityWriteTx) (map[domain.RoleID]bool, error) {
	source := g.held.source
	if err := source.recheck(ctx, w); err != nil {
		return nil, projectCreationSourceCause("recheck project sources", err)
	}
	projections, err := g.held.observeRoleProjections(ctx, w)
	if err != nil {
		return nil, projectCreationSourceCause("observe project grant role projections", err)
	}
	// Compare every page including the empty tail. Looking up the captured
	// keys alone would miss a newly appearing producer of the actor's rights.
	index := 0
	err = visitActorReceiptPopulation(ctx, w.tx, g.held.actor, source.budget, source.remainingBytes, func(row producerReceiptWitness) error {
		if index >= len(g.plan.producers.receipts) || row != g.plan.producers.receipts[index] {
			return kaname.ErrAuthorityClassificationChanged
		}
		index++
		return nil
	})
	if err != nil {
		return nil, err
	}
	if index != len(g.plan.producers.receipts) {
		return nil, kaname.ErrAuthorityClassificationChanged
	}
	return projections, ctx.Err()
}

func (g *projectCreationGrant) authorize(ctx context.Context, w *plannedSemanticWriteTx, projections map[domain.RoleID]bool) error {
	c, plan, effects := g.held, g.plan, &g.effects
	life := c.source.lifetime
	if !life.valid(w.authorityWriteTx, w.bundle) || !w.validActor(c.actor) || projections == nil ||
		w.fence.mode != kaname.AuthorityFenceGlobal || w.nativeRead == nil || w.nativeRead.boundary != plan.native ||
		w.producerBudget != c.source.budget {
		return kaname.ErrSourceUnconfirmed
	}
	account := g.scopes[0]
	pointers := map[domain.MembershipTuple]bool{{
		Object: "account:" + account.ID, Relation: "cluster", User: "cluster:" + domain.ClusterSingletonID,
	}: true}
	image, err := g.image.AncestorProofImage()
	if err != nil {
		return errors.Join(kaname.ErrSourceUnconfirmed, err)
	}
	if err := checkInitialObjectAncestorFacts(ctx, c, effects, life.at, g.work, g.scopes, account, pointers, image, g.image.Direct); err != nil {
		return projectCreationSourceCause("confirm project ancestor facts", err)
	}
	changes := []grantpolicy.InitialRegistrationGrant{{Recipient: c.accountOwner.Recipient, Authored: effects.accountOwner}}
	for _, admin := range effects.clusterAdmins {
		changes = append(changes, grantpolicy.InitialRegistrationGrant{Recipient: admin.source.Recipient, Authored: admin.effects, ExpiresAt: admin.expiresAt})
	}
	for _, relation := range effects.scopeRelations {
		if relation.binding.Status != domain.AccessBindingStatusRevoked {
			changes = append(changes, grantpolicy.InitialRegistrationGrant{
				Recipient: relation.source.Recipient, Authored: relation.effects, ExpiresAt: relation.binding.ExpiresAt,
			})
		}
	}
	for _, grant := range effects.bindings {
		if (grant.expiresAt == nil || grant.expiresAt.After(life.at)) && !projections[grant.binding.Role.ID] {
			return fmt.Errorf("project grant role projection differs: %w", kaname.ErrSourceUnconfirmed)
		}
		change := grantpolicy.InitialRegistrationGrant{
			Recipient: grant.binding.Recipient, Binding: &grant.binding, Authored: grant.authored, ExpiresAt: grant.expiresAt,
		}
		if grant.differentProjection {
			change.Materialized = &grant.materialized
		}
		changes = append(changes, change)
	}
	err = grantpolicy.RequireProjectCreationGrant(ctx, w, c.actor, domain.AccountID(account.ID), g.work, changes)
	if errors.Is(err, kaname.ErrCapturedProducerInsufficient) {
		return iamerr.Wrapf(iamerr.ErrPermissionDenied, "Grant authority denied")
	}
	return projectCreationSourceCause("evaluate project grant", err)
}

// Keep public refusals verbatim. Source errors are mapped to an opaque status
// while their stage and cause remain available to the repository log.
func projectCreationSourceCause(stage string, err error) error {
	if errors.Is(err, iamerr.ErrUnavailable) || errors.Is(err, kaname.ErrSourceUnconfirmed) || errors.Is(err, kaname.ErrSourceReadLimit) ||
		errors.Is(err, kaname.ErrSemanticIdentityUnavailable) {
		return fmt.Errorf("%s: %w", stage, err)
	}
	return err
}
