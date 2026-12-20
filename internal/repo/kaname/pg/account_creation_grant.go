// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"encoding/json"
	"maps"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/grantcoverage"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	"github.com/PRO-Robotech/kaname/internal/grantpolicy"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	"github.com/jackc/pgx/v5"
)

type accountCreationReview struct {
	occupied  *resourceSourceCapture
	request   kaname.AccountCreateAuthority
	held      *initialRegistrationCapture
	image     *granteffect.AccountCreationEffects
	effects   initialRegistrationGrantEffects
	plan      *policyPlan
	work      *granteffect.ProofBudget
	projected map[domain.RoleID]bool
}

// Захват CRUD уже содержит точный срез реестра по запрошенному ID.
// После удаления аккаунта запись в реестре остаётся, а связи с дочерними
// объектами могут ещё сводиться. Такому ID не готовим новые выдачи.
// SQL повторно проверяет срез под блокировками, затем после проверки
// полномочий конфликт определяет обычное ограничение при вставке.
func capturedAccountIDIssued(sources json.RawMessage, id domain.AccountID) (bool, error) {
	type entry struct {
		Row struct {
			ID domain.AccountID `json:"id"`
		} `json:"row"`
	}
	var image struct {
		Tables struct {
			Issued []entry `json:"issued_account_ids"`
		} `json:"tables"`
	}
	if err := json.Unmarshal(sources, &image); err != nil {
		return false, kaname.ErrSourceUnconfirmed
	}
	issued := image.Tables.Issued
	if issued == nil || len(issued) > 1 || (len(issued) == 1 && issued[0].Row.ID != id) {
		return false, kaname.ErrSourceUnconfirmed
	}
	return len(issued) == 1, nil
}

func (p *CRUDWriters) captureAccountCreation(ctx context.Context, rr pgx.Tx, life *resourceAttemptLifetime, request kaname.AccountCreateAuthority,
	actor domain.Subject, budget *relverdict.AdministrativeReadBudget, sources json.RawMessage) (*accountCreationReview, error) {
	image, err := p.runner.bundle.PrepareAccountCreation(request.Account, request.DefaultProjectID, request.OwnerBindingID, actor)
	if err != nil {
		return nil, kaname.ErrSourceUnconfirmed
	}
	source, err := newResourceSourceCapture(rr, budget, life)
	if err != nil {
		return nil, err
	}
	remaining := granteffect.MaxInputBytes
	source.remainingBytes = &remaining
	parents, err := newResourceParentCapture(rr, source)
	if err != nil {
		return nil, err
	}
	issued, err := capturedAccountIDIssued(sources, request.Account.ID)
	if err != nil {
		return nil, err
	}
	refs := []domain.ResourceRef{{Type: "iam.account", ID: string(request.Account.ID)}, {Type: "iam.project", ID: string(request.DefaultProjectID)}, {Type: "iam.accessBinding", ID: string(request.OwnerBindingID)}}
	models := []string{"account", "project", "iam_access_binding"}
	for i, ref := range refs {
		rows, err := source.read(ctx, rr, resourceSourceKey{kind: resourceSourceIAMObject, typ: ref.Type, id: ref.ID})
		if err != nil {
			return nil, err
		}
		if len(rows) != 0 || (i == 0 && issued) {
			if err := source.seal(); err != nil {
				return nil, err
			}
			return &accountCreationReview{occupied: source}, nil
		}
		for _, spec := range []struct {
			typ   string
			kinds []resourceSourceKind
		}{
			{ref.Type, []resourceSourceKind{resourceSourceMirror, resourceSourceObjectMembers, resourceSourceObjectLedger}},
			{models[i], []resourceSourceKind{resourceSourcePointerFacts, resourceSourceFactLedgerHolders, resourceSourceParentEdges, resourceSourceDescendantEdges, resourceSourceRegistrationScopes, resourceSourceProjectBinding, resourceSourceRegistrationPointers, resourceSourceObjectReceipts, resourceSourceObjectPublication, resourceSourceObjectRetirement}},
		} {
			for _, kind := range spec.kinds {
				rows, err := source.read(ctx, rr, resourceSourceKey{kind: kind, typ: spec.typ, id: ref.ID})
				if err != nil {
					return nil, err
				}
				if len(rows) != 0 {
					return nil, kaname.ErrSourceUnconfirmed
				}
			}
		}
	}
	if err = accountCreationChildrenAbsent(ctx, rr, request, budget); err != nil {
		return nil, err
	}
	account := domain.ScopeAnchor{Type: "account", ID: refs[0].ID}
	project := domain.ScopeAnchor{Type: "project", ID: refs[1].ID}
	cluster := domain.ScopeAnchor{Type: "cluster", ID: domain.ClusterSingletonID}
	scopes := []domain.ScopeAnchor{account, project, cluster}
	held := &initialRegistrationCapture{actor: actor, accountOwner: granteffect.Direct{SourceID: "account.create.owner", ObjectType: "account", ObjectID: account.ID, Relation: "owner", Recipient: actor}}
	ancestor, err := captureInitialRegistrationAncestorSources(ctx, parents, cluster)
	if err != nil {
		return nil, err
	}
	held.ancestors = []initialRegistrationAncestorSources{ancestor}
	held.ledgerHolders, err = parents.captureInitialRegistrationLedgerHolders(ctx, held.ancestors)
	if err != nil {
		return nil, err
	}
	if err = captureInitialObjectRelationBindings(ctx, parents, held, scopes); err != nil {
		return nil, err
	}
	held.initialRegistrationBindingCensus, err = captureInitialObjectRoleBindings(ctx, parents, refs[0], scopes)
	if err != nil {
		return nil, err
	}
	// All roles in each admissible scope were captured above, independently
	// of their projection. Also retain exact watches for each subordinate ID.
	for _, ref := range refs[1:] {
		if _, err = source.read(ctx, rr, resourceSourceKey{kind: resourceSourceBindingsNamingObject, typ: ref.Type, id: ref.ID}); err != nil {
			return nil, err
		}
	}
	if err = held.captureRoleProjectionChildren(ctx); err != nil {
		return nil, err
	}
	out := &accountCreationReview{request: request, held: held, image: image, work: granteffect.NewProofBudget()}
	out.effects, err = held.compileInitialObjectGrants(ctx, out.work, image.Direct, image.Binding)
	if err != nil {
		return nil, err
	}
	questions := newNativePolicyQuestions()
	if request.IDSource == "supplied" {
		if err = questions.add(actor, "system_admin", "cluster", domain.ClusterSingletonID); err != nil {
			return nil, err
		}
	}
	out.plan, err = held.captureInitialObjectIssuer(ctx, p.runner.repo, []domain.ScopeAnchor{cluster}, cluster, policyWriteRequest{kind: kaname.AuthorityResource, global: true, actor: actor, nativeQuestions: questions, remainingReceiptBytes: &remaining})
	if err != nil {
		return nil, err
	}
	if err = source.seal(); err != nil {
		return nil, err
	}
	return out, nil
}

// The resource prewait can create previously absent NEW write epochs. Compare
// the complete OLD issuer population under the global fence first.
func (c *accountCreationReview) hold(ctx context.Context, w *authorityWriteTx) error {
	if w.fence.mode != kaname.AuthorityFenceGlobal {
		return kaname.ErrSourceUnconfirmed
	}
	if c.occupied != nil {
		return nil
	}
	if !c.held.source.lifetime.beforeDecision(w) {
		return kaname.ErrSourceUnconfirmed
	}
	if err := chargeNativePolicyBudget(c.held.source.budget, 1, 1); err != nil {
		return err
	}
	var locked bool
	if err := w.tx.QueryRow(ctx, `SELECT pg_try_advisory_xact_lock(hashtextextended('kaname.resource_registration_writers',0))`).Scan(&locked); err != nil {
		return err
	}
	if !locked {
		return kaname.ErrAuthorityClassificationChanged
	}
	token, err := readPolicyPopulationToken(ctx, w.tx, c.held.source.budget)
	if err != nil {
		return err
	}
	if c.plan.population == nil || *c.plan.population != token {
		return kaname.ErrAuthorityClassificationChanged
	}
	return nil
}
func (c *accountCreationReview) recheck(ctx context.Context, w *authorityWriteTx) error {
	if w.fence.mode != kaname.AuthorityFenceGlobal {
		return kaname.ErrSourceUnconfirmed
	}
	if c.occupied != nil {
		return c.occupied.recheck(ctx, w)
	}
	if err := accountCreationChildrenAbsent(ctx, w.tx, c.request, c.held.source.budget); err != nil {
		return err
	}
	if err := c.held.source.recheck(ctx, w); err != nil {
		return err
	}
	var err error
	c.projected, err = c.held.observeRoleProjections(ctx, w)
	if err != nil {
		return err
	}
	i := 0
	err = visitActorReceiptPopulation(ctx, w.tx, c.held.actor, c.held.source.budget, c.held.source.remainingBytes, func(row producerReceiptWitness) error {
		if i >= len(c.plan.producers.receipts) || c.plan.producers.receipts[i] != row {
			return kaname.ErrAuthorityClassificationChanged
		}
		i++
		return nil
	})
	if err != nil {
		return err
	}
	if i != len(c.plan.producers.receipts) {
		return kaname.ErrAuthorityClassificationChanged
	}
	return ctx.Err()
}

func (c *accountCreationReview) authorize(ctx context.Context, w *semanticAuthorityWriteTx) error {
	if c.occupied != nil {
		// Подтверждена занятая строка объекта или бессрочная запись ID.
		if !c.occupied.lifetime.valid(w.authorityWriteTx, w.bundle) {
			return kaname.ErrSourceUnconfirmed
		}
		return nil
	}
	held := c.held
	life := held.source.lifetime
	if !life.valid(w.authorityWriteTx, w.bundle) || w.nativeRead == nil || w.nativeRead.boundary != c.plan.native || !c.plan.global {
		return kaname.ErrSourceUnconfirmed
	}
	w.policyGuards = maps.Clone(c.plan.guards)
	if err := c.plan.producers.bind(w.authorityWriteTx, w.bundle, held.source.budget); err != nil {
		return err
	}
	actor := held.actor
	issuer := &plannedSemanticWriteTx{semanticAuthorityWriteTx: w, actor: actor, nativeDeclared: true}
	account := domain.ScopeAnchor{Type: "account", ID: string(c.request.Account.ID)}
	cluster := domain.ScopeAnchor{Type: "cluster", ID: domain.ClusterSingletonID}
	// The owner is a prospective system effect. The OLD cluster ledger must
	// balance on its own, without borrowing that future owner as provenance.
	if err := checkHeldObjectAncestorFacts(ctx, held, &c.effects, life.at, c.work, []domain.ScopeAnchor{cluster}, account, nil, c.request, c.image.Direct, nil); err != nil {
		return err
	}
	var changes []grantpolicy.InitialRegistrationGrant
	standing := make(map[domain.MembershipTuple]initialRegistrationClusterAdmin)
	for _, g := range c.effects.clusterAdmins {
		// A live, already folded canonical platform administrator covers
		// future tenants through the mandatory cluster pointers. Subtract
		// only its own unconditional OLD authority, at the same expiry.
		// All requests create the same pointers, irrespective of labels.
		if g.folded && (g.expiresAt == nil || g.expiresAt.After(life.at)) {
			old := w.bundle.CompileDirect(g.source)
			if !old.Complete() {
				return kaname.ErrSourceUnconfirmed
			}
			coverage := c.work.Prove(old, g.effects)
			if coverage.Status == grantcoverage.Proved {
				standing[initialRelationTuple(g.source)] = g
				continue
			}
			if coverage.Reason == grantcoverage.ReasonWorkLimit {
				return kaname.ErrSourceReadLimit
			}
		}
		changes = append(changes, grantpolicy.InitialRegistrationGrant{Recipient: g.source.Recipient, Authored: g.effects, ExpiresAt: g.expiresAt})
	}
	for _, g := range c.effects.scopeRelations {
		if g.binding.Status != domain.AccessBindingStatusRevoked {
			// The bootstrap installation may have an additional roleless
			// carrier for the same system_admin tuple. Its residual is empty
			// only within the already-held administrator's exact lifetime.
			prior, ok := standing[initialRelationTuple(g.source)]
			if ok && (prior.expiresAt == nil || (g.binding.ExpiresAt != nil && !g.binding.ExpiresAt.After(*prior.expiresAt))) {
				covers := c.work.Prove(prior.effects, g.effects)
				if covers.Status == grantcoverage.Proved {
					continue
				}
				if covers.Reason == grantcoverage.ReasonWorkLimit {
					return kaname.ErrSourceReadLimit
				}
			}
			changes = append(changes, grantpolicy.InitialRegistrationGrant{Recipient: g.source.Recipient, Authored: g.effects, ExpiresAt: g.binding.ExpiresAt})
		}
	}
	for _, g := range c.effects.bindings {
		if (g.expiresAt == nil || g.expiresAt.After(life.at)) && !c.projected[g.binding.Role.ID] {
			return kaname.ErrSourceUnconfirmed
		}
		change := grantpolicy.InitialRegistrationGrant{Recipient: g.binding.Recipient, Binding: &g.binding, Authored: g.authored, ExpiresAt: g.expiresAt}
		if g.differentProjection {
			change.Materialized = &g.materialized
		}
		changes = append(changes, change)
	}
	return grantpolicy.RequireAccountCreationGrant(ctx, issuer, actor, c.request, c.work, changes)
}

// A pre-existing child can name a future ID through a structural tuple or a
// registration pointer even if the parent has no row or materialized edge.
// The bootstrap projection describes exactly its three new objects.
func accountCreationChildrenAbsent(ctx context.Context, tx pgx.Tx, request kaname.AccountCreateAuthority, budget *relverdict.AdministrativeReadBudget) error {
	if err := chargeNativePolicyBudget(budget, 1, 4); err != nil {
		return err
	}
	subjects := []string{"account:" + string(request.Account.ID), "project:" + string(request.DefaultProjectID), "iam_access_binding:" + string(request.OwnerBindingID)}
	var exists bool
	err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM ONLY kaname.relation_fact WHERE subject=ANY($1::text[]))
		 OR EXISTS(SELECT FROM ONLY kaname.resource_registration_pointer WHERE subject=ANY($1::text[]))
		 OR EXISTS(SELECT FROM ONLY kaname.resource_mirror WHERE parent_account_id=$2 OR parent_project_id=$3)`, subjects, request.Account.ID, request.DefaultProjectID).Scan(&exists)
	if err != nil {
		return err
	}
	if exists {
		return kaname.ErrSourceUnconfirmed
	}
	return nil
}
