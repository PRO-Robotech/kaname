// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"maps"
	"slices"

	"github.com/PRO-Robotech/kaname/internal/domain"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
)

const childRegistrationEntryQuery = `SELECT kaname.authority_child_registration_begin_body_v1($1::jsonb)`

type childGrantHoldRequest struct {
	Intent  json.RawMessage          `json:"intent"`
	Sources []resourceProposalSource `json:"sources"`
	Epochs  json.RawMessage          `json:"epochs"`
	Rows    int                      `json:"rows"`
	Reads   int                      `json:"reads"`
}

func (i *childRegistrationGrantInventory) captureIssuer(ctx context.Context, repo *Repository) error {
	a := i.stage.authorization
	source := i.parents.source
	actor := domain.Subject{Type: domain.SubjectTypeUser, ID: domain.SubjectID(a.principal.ID)}
	typ, id, named := resourceFoldCoordinate(a.target.ParentObject)
	if !named || !source.sealed || i.issuer != nil {
		return kaname.ErrSourceUnconfirmed
	}
	questions := newNativePolicyQuestions()
	if err := questions.add(actor, a.target.ParentAction, typ, id); err != nil {
		return err
	}
	scopes := map[domain.ScopeAnchor]bool{{Type: "cluster", ID: domain.ClusterSingletonID}: true}
	for _, ref := range i.topology.flat {
		if domain.IsScopeAnchorKind(ref.Type) {
			scopes[domain.ScopeAnchor{Type: ref.Type, ID: ref.ID}] = true
		}
	}
	for _, scope := range i.stage.newScopes {
		scopes[childRegistrationScope(scope)] = true
	}
	for _, id := range slices.Sorted(maps.Keys(i.carriers.bindings)) {
		b := i.carriers.bindings[id]
		if b.Status == domain.AccessBindingStatusRevoked {
			continue
		}
		scope := scopeAnchorFor(b)
		scopes[scope] = true
		if b.RoleID == "" {
			continue
		}
		role, err := selectorMoveGrantRole(source, b.RoleID)
		if err != nil {
			return err
		}
		if role.Lifecycle.State != domain.RoleLifecycleDeclared {
			continue
		}
		if err := chargeNativePolicyBudget(source.budget, len(role.Rules), 0); err != nil {
			return err
		}
		if err := questions.bindingRole(actor, scope, role); err != nil {
			return err
		}
		_, caps, err := domain.SplitGrantCapabilityRules(i.carriers.roles[string(b.RoleID)].Rules)
		if err != nil {
			return err
		}
		if err := questions.accessLabelCapabilities(actor, scope, caps); err != nil {
			return err
		}
	}
	ordered := slices.SortedFunc(maps.Keys(scopes), func(a, b domain.ScopeAnchor) int {
		return compareChildRegistrationRefs(domain.ResourceRef(a), domain.ResourceRef(b))
	})
	for _, scope := range ordered {
		if err := questions.scopeAdmin(actor, scope); err != nil {
			return err
		}
		if err := questions.createBinding(actor, scope); err != nil {
			return err
		}
	}
	ids := make([]domain.RoleID, 0, len(i.carriers.roles))
	for _, id := range slices.Sorted(maps.Keys(i.carriers.roles)) {
		ids = append(ids, domain.RoleID(id))
	}
	policy := &GrantPolicyWriters{repo: repo, bundle: source.lifetime.bundle}
	policy, err := policy.WithCapturedProducerSources()
	if err != nil {
		return err
	}
	plan, err := policy.discoverPolicyPlanWithRows(ctx, source.stageTX, policyWriteRequest{
		actor: actor, kind: kaname.AuthorityResource, global: true, nativeQuestions: questions,
		readRoles: ids, remainingReceiptBytes: source.remainingBytes,
	}, 0, source.budget)
	if err != nil {
		return err
	}
	if plan == nil || plan.native == nil || plan.producers == nil || !plan.global || len(plan.guards) >= policyDiscoveryGuards {
		return kaname.ErrSourceUnconfirmed
	}
	// The existing child SQL prewait takes the union once, in its canonical
	// order. The original parent question remains in the native boundary.
	i.issuer = plan
	a.native.boundary = plan.native
	a.native.guards, a.native.epochs = slices.Sorted(maps.Keys(plan.guards)), slices.Clone(plan.epochs)
	return ctx.Err()
}

func childRegistrationScope(scope domain.ContainerScope) domain.ScopeAnchor {
	if scope.ProjectID != "" {
		return domain.ScopeAnchor{Type: "project", ID: scope.ProjectID}
	}
	return domain.ScopeAnchor{Type: "account", ID: scope.AccountID}
}

func (i *childRegistrationGrantInventory) hold(ctx context.Context, p *resourceDecisionProposal, w *authorityWriteTx) error {
	if i == nil || i.held || i.issuer == nil || i.issuer.producers == nil || p == nil || p.prepared != w ||
		!p.lifetime.beforeDecision(w) || i.parents.source.lifetime != p.lifetime {
		return kaname.ErrSourceUnconfirmed
	}
	source := i.parents.source
	budget := source.budget
	if err := chargeNativePolicyBudget(budget, 0, 1); err != nil {
		return err
	}
	keys := slices.SortedFunc(maps.Keys(source.entries), func(a, b resourceSourceKey) int {
		if a.kind != b.kind {
			return cmp.Compare(a.kind, b.kind)
		}
		if a.projection != b.projection {
			return cmp.Compare(a.projection, b.projection)
		}
		return compareChildRegistrationRefs(domain.ResourceRef{Type: a.typ, ID: a.id}, domain.ResourceRef{Type: b.typ, ID: b.id})
	})
	request := childGrantHoldRequest{
		Intent: p.intent, Epochs: i.issuer.epochs, Rows: budget.RemainingRows(), Reads: budget.RemainingReads(),
		Sources: make([]resourceProposalSource, 0, len(keys)),
	}
	for _, key := range keys {
		request.Sources = append(request.Sources, resourceSourceProposal(key, source.entries[key]))
	}
	var reply struct {
		Held  bool `json:"held"`
		Rows  int  `json:"rows"`
		Reads int  `json:"reads"`
	}
	if err := w.tx.QueryRow(ctx, childRegistrationEntryQuery, map[string]childGrantHoldRequest{"child_grant_hold": request}).Scan(&reply); err != nil {
		return err
	}
	if reply.Reads < 1 || reply.Rows < 0 || (reply.Held && reply.Rows < len(keys)) ||
		(!reply.Held && (reply.Reads != 1 || reply.Rows != 0)) {
		return kaname.ErrSourceUnconfirmed
	}
	if err := chargeNativePolicyBudget(budget, reply.Rows, reply.Reads); err != nil {
		return err
	}
	if !reply.Held {
		return ctx.Err()
	}
	for _, typ := range slices.Sorted(maps.Keys(i.parents.catalogs)) {
		if err := i.parents.catalogs[typ].recheck(ctx, w.tx, budget); err != nil {
			return err
		}
	}
	// The producer receipt table and its source relations are already held.
	// Compare the full actor cohort, including the absence of further pages.
	producers := i.issuer.producers
	index := 0
	err := visitActorReceiptPopulation(ctx, w.tx, producers.actor, budget, source.remainingBytes, func(row producerReceiptWitness) error {
		if index >= len(producers.receipts) || row != producers.receipts[index] {
			return kaname.ErrAuthorityClassificationChanged
		}
		index++
		return nil
	})
	if err != nil {
		return err
	}
	if index != len(producers.receipts) {
		return kaname.ErrAuthorityClassificationChanged
	}

	bundle := p.lifetime.bundle
	i.roles = make(map[domain.RoleID]bool, len(i.carriers.roles))
	for _, id := range slices.Sorted(maps.Keys(i.carriers.roles)) {
		roleID := domain.RoleID(id)
		role, err := selectorMoveGrantRole(source, roleID)
		if err != nil {
			return err
		}
		if role.Lifecycle.State != domain.RoleLifecycleDeclared {
			continue
		}
		want, err := bundle.Projection(role)
		if err != nil {
			return childRegistrationInventoryError(err)
		}
		got, cost, err := readRoleProjectionCheckpoint(ctx, w.tx, bundle, roleID, budget, nil)
		if costErr := chargeNativePolicyBudget(budget, cost.Rows, cost.Reads); costErr != nil {
			return costErr
		}
		if err != nil && !errors.Is(err, kaname.ErrSourceUnconfirmed) {
			return err
		}
		i.roles[roleID] = err == nil && got == want.Checkpoint
	}
	i.held = true
	return ctx.Err()
}
