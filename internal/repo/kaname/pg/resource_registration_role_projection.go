// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"bytes"
	"context"
	"errors"
	"maps"
	"slices"

	"github.com/PRO-Robotech/kaname/internal/domain"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
)

type initialRegistrationRoleHoldSources struct {
	Bindings []resourceProposalSource   `json:"bindings"`
	Roles    [][]resourceProposalSource `json:"roles"`
}

func registrationRoleSourceKeys(id domain.RoleID, live bool) []resourceSourceKey {
	keys := []resourceSourceKey{{kind: resourceSourceRole, typ: "role", id: string(id)}}
	if live {
		for _, kind := range []resourceSourceKind{
			resourceSourceRoleSelectors, resourceSourceRoleVerbs, resourceSourceRoleCreateRules,
			resourceSourceRoleBindRules, resourceSourceRolePendingVerbs,
		} {
			keys = append(keys, resourceSourceKey{kind: kind, typ: "role", id: string(id)})
		}
	}
	return keys
}

// Include revoked ledger carriers and withdrawn scope-only roles. The signed
// compiler independently derives and checks both ID sets.
func (c *initialRegistrationCapture) roleHoldSources(ctx context.Context) (initialRegistrationRoleHoldSources, error) {
	var out initialRegistrationRoleHoldSources
	if c == nil || c.initialRegistrationBindingCensus == nil || c.source == nil {
		return out, kaname.ErrSourceUnconfirmed
	}
	bindingIDs := make(map[string]bool, len(c.scopeIDs))
	for _, id := range c.scopeIDs {
		bindingIDs[id] = true
	}
	for _, holder := range c.ledgerHolders {
		bindingIDs[string(holder.binding.ID)] = true
	}
	keys := make([]resourceSourceKey, 0, len(bindingIDs))
	roleIDs := make(map[domain.RoleID]bool)
	for _, id := range slices.Sorted(maps.Keys(bindingIDs)) {
		if err := ctx.Err(); err != nil {
			return out, err
		}
		key := resourceSourceKey{kind: resourceSourceBinding, typ: "binding", id: id}
		rows := c.source.entries[key]
		if len(rows) != 1 {
			return out, kaname.ErrSourceUnconfirmed
		}
		binding, err := resourceCapturedBinding(rows[0].value)
		if err != nil || string(binding.ID) != id {
			return out, kaname.ErrSourceUnconfirmed
		}
		if binding.RoleID != "" {
			roleIDs[binding.RoleID] = true
		}
		keys = append(keys, key)
	}
	bindings, err := c.capturedHoldSources(keys)
	if err != nil {
		return out, err
	}
	out.Bindings = bindings
	out.Roles = make([][]resourceProposalSource, 0, len(roleIDs))
	for _, id := range slices.Sorted(maps.Keys(roleIDs)) {
		if err := ctx.Err(); err != nil {
			return out, err
		}
		role, err := selectorMoveGrantRole(c.source, id)
		if err != nil {
			return out, err
		}
		group, err := c.capturedHoldSources(registrationRoleSourceKeys(id, role.Lifecycle.State == domain.RoleLifecycleDeclared))
		if err != nil {
			return out, err
		}
		out.Roles = append(out.Roles, group)
	}
	return out, ctx.Err()
}

// Both RR and RC start from roles named by the captured bindings, including
// binding holders which appear only in the ancestor ledger.
func (c *initialRegistrationCapture) projectionRoleIDs(extra ...domain.RoleID) []domain.RoleID {
	ids := make(map[domain.RoleID]bool)
	for _, id := range extra {
		ids[id] = true
	}
	for _, carrier := range c.bindings {
		ids[carrier.binding.Role.ID] = true
	}
	for _, holder := range c.ledgerHolders {
		if holder.binding.RoleID != "" {
			ids[holder.binding.RoleID] = true
		}
	}
	return slices.Sorted(maps.Keys(ids))
}

// Remember the invoker-readable, direct role predicates in the RR source
// cache, including empty sets. The RC source recheck compares physical row
// generations. Catalog joins and private Apply still require separate proof.
func (c *initialRegistrationCapture) captureRoleProjectionChildren(ctx context.Context, extra ...domain.RoleID) error {
	for _, id := range c.projectionRoleIDs(extra...) {
		if err := ctx.Err(); err != nil {
			return err
		}
		role, err := selectorMoveGrantRole(c.source, id)
		if err != nil {
			return err
		}
		if role.Lifecycle.State != domain.RoleLifecycleDeclared {
			continue
		}
		rows := 1 // authored role
		for _, key := range registrationRoleSourceKeys(id, true)[1:] {
			children, err := c.source.read(ctx, c.source.stageTX, key)
			if err != nil {
				return err
			}
			rows += len(children)
			if rows > maxProjectionRows {
				return kaname.ErrSourceReadLimit
			}
		}
	}
	return ctx.Err()
}

// Observe the canonical projections for every role in this attempt. The
// resulting booleans are not a role lock or a Grant decision. A later decision
// must hold the sources and reject any relevant carrier lacking a proof.
func (c *initialRegistrationCapture) observeRoleProjections(ctx context.Context, writer *authorityWriteTx, extra ...domain.RoleID) (map[domain.RoleID]bool, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if c == nil || c.initialRegistrationBindingCensus == nil || c.source == nil || !c.source.sealed ||
		c.source.budget == nil || !c.source.lifetime.beforeDecision(writer) || c.source.lifetime.bundle == nil {
		return nil, kaname.ErrSourceUnconfirmed
	}
	bundle := c.source.lifetime.bundle
	roles := make(map[domain.RoleID]bool)
	for _, id := range c.projectionRoleIDs(extra...) {
		roles[id] = false
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		role, err := selectorMoveGrantRole(c.source, id)
		if err != nil {
			return nil, err
		}
		if role.Lifecycle.State != domain.RoleLifecycleDeclared {
			continue
		}
		want, err := bundle.Projection(role)
		if err != nil {
			continue
		}
		got, cost, checkErr := readRoleProjectionCheckpoint(ctx, writer.tx, bundle, id, c.source.budget, nil)
		if err = chargeNativePolicyBudget(c.source.budget, cost.Rows, cost.Reads); err != nil {
			return nil, err
		}
		if checkErr != nil && !errors.Is(checkErr, kaname.ErrSourceUnconfirmed) {
			return nil, checkErr
		}

		key := resourceSourceKey{kind: resourceSourceRole, typ: "role", id: string(id)}
		before := c.source.entries[key]
		after, err := readResourceSourceRows(ctx, writer.tx, key, c.source.budget, c.source.remainingBytes)
		if err != nil {
			return nil, err
		}
		if len(after) != 1 || after[0].state != before[0].state || !bytes.Equal(after[0].value, before[0].value) {
			return nil, kaname.ErrAuthorityClassificationChanged
		}
		roles[id] = checkErr == nil && got == want.Checkpoint
	}
	return roles, nil
}
