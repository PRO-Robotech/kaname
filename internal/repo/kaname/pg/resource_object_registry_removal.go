// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"cmp"
	"context"
	"maps"
	"slices"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding/reconcile"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
)

func prepareResourceRegistryRemoval(ctx context.Context, parents *resourceParentCapture, typ, id string) (*resourceObjectPreparation, error) {
	if !shared.IsExternalRemovalType(typ) {
		return nil, kaname.ErrInvalidAuthorityFencePlan
	}
	capture, err := parents.catalog(ctx, typ)
	if err != nil {
		return nil, err
	}
	cat, ok := capture.selected()
	if !ok || cat.identity.Dotted != typ {
		return nil, kaname.ErrSourceUnconfirmed
	}
	rows, err := parents.source.read(ctx, parents.tx, resourceSourceKey{kind: resourceSourceMirror, typ: typ, id: id})
	if err != nil {
		return nil, err
	}
	if len(rows) > 1 {
		return nil, kaname.ErrSourceUnconfirmed
	}
	generation, err := captureResourceGeneration(ctx, parents, cat.identity.ObjectType, id, false)
	if err != nil {
		return nil, err
	}
	coord := domain.ResourceRef{Type: typ, ID: id}
	if generation.fingerprint != nil {
		if len(rows) == 1 || !slices.Contains(generation.externalRoots, coord) {
			return nil, kaname.ErrAccessLabelReconcilePending
		}
		scopes, err := parents.source.read(ctx, parents.tx, resourceSourceKey{
			kind: resourceSourceRegistrationScopes, typ: cat.identity.ObjectType, id: id,
		})
		if err != nil {
			return nil, err
		}
		if len(scopes) == 0 {
			return nil, kaname.ErrAccessLabelReconcilePending
		}
	}
	if len(rows) == 1 {
		// The signed prewait confirms the physical row under GLOBAL. A live
		// coordinate doesn't need an output census or a decision write.
		return newResourceRemovalPreparation(parents, &resourceOutputCapture{object: coord, modelType: cat.identity.ObjectType}, generation), ctx.Err()
	}
	root, err := captureResourceOutput(ctx, parents, cat, id)
	if err != nil {
		return nil, err
	}
	return prepareCapturedResourceRemoval(ctx, parents, root, generation)
}

func newResourceRemovalPreparation(parents *resourceParentCapture, root *resourceOutputCapture, generation resourceGenerationProjection) *resourceObjectPreparation {
	return &resourceObjectPreparation{
		lifetime: parents.source.lifetime, source: parents.source, route: resourceObjectRegistryRemoval,
		root: root, generation: generation,
		effects: &resourceObjectEffectProposal{
			AuditIDs: []string{}, Bindings: []resourceObjectBindingProposal{}, Parents: []resourceEffectSourceRef{},
		},
	}
}

func prepareCapturedResourceRemoval(ctx context.Context, parents *resourceParentCapture, root *resourceOutputCapture, generation resourceGenerationProjection) (*resourceObjectPreparation, error) {
	prepared := newResourceRemovalPreparation(parents, root, generation)
	prepared.outputs = []*resourceOutputCapture{root}
	if err := prepared.compileRegistryRemoval(ctx); err != nil {
		return nil, err
	}
	if err := prepared.captureFoldOutputs(ctx, parents); err != nil {
		return nil, err
	}
	return prepared, ctx.Err()
}

func (p *resourceObjectPreparation) compileRegistryRemoval(ctx context.Context) error {
	coord := reconcile.MemberCoord{ObjectType: p.root.object.Type, ObjectID: p.root.object.ID}
	members, err := registryRemovalMemberRows(p.source, coord)
	if err != nil {
		return err
	}
	ledger, err := registryRemovalLedgerRows(p.source, coord)
	if err != nil {
		return err
	}
	effects := make(map[string][]reconcile.BindingCommand)
	deleteKeys := make(map[[2]string]bool)
	for _, row := range members {
		if err := ctx.Err(); err != nil {
			return err
		}
		binding, ok := p.root.bindings[row.Binding]
		if !ok || row.Type != coord.ObjectType || row.ID != coord.ObjectID || row.RuleFP == "" {
			return kaname.ErrSourceUnconfirmed
		}
		if !registryRemovalActive(binding) || row.Status != domain.VerificationActive {
			continue
		}
		key := [2]string{row.Binding, row.RuleFP}
		if row.Role != binding.RoleID || deleteKeys[key] {
			return kaname.ErrSourceUnconfirmed
		}
		deleteKeys[key] = true
		effects[row.Binding] = append(effects[row.Binding], reconcile.BindingCommand{
			Kind: "member_delete", Binding: binding.ID, Member: coord, RuleFP: row.RuleFP,
		})
	}
	// The existing member DELETE key omits role_id. Reject any OLD row
	// outside this subtraction that would match one of those physical keys.
	for _, row := range members {
		if row.Status != domain.VerificationActive && deleteKeys[[2]string{row.Binding, row.RuleFP}] {
			return kaname.ErrSourceUnconfirmed
		}
	}
	claims := make(map[string][]reconcile.LedgerRow)
	for _, row := range ledger {
		if err := ctx.Err(); err != nil {
			return err
		}
		binding, ok := p.root.bindings[row.Binding]
		if !ok || row.Type != coord.ObjectType || row.ID != coord.ObjectID ||
			row.User == "" || row.Relation == "" || row.Object == "" {
			return kaname.ErrSourceUnconfirmed
		}
		if registryRemovalActive(binding) && row.Source == "member" {
			claims[row.Binding] = append(claims[row.Binding], reconcile.LedgerRow{
				Member: coord, Tuple: domain.MembershipTuple{User: row.User, Relation: row.Relation, Object: row.Object},
			})
			if _, ok := effects[row.Binding]; !ok {
				effects[row.Binding] = nil
			}
		}
	}
	seen := make(map[domain.MembershipTuple]bool)
	for _, id := range slices.Sorted(maps.Keys(effects)) {
		binding, commands := p.root.bindings[id], effects[id]
		slices.SortFunc(commands, func(a, b reconcile.BindingCommand) int { return cmp.Compare(a.RuleFP, b.RuleFP) })
		rows := claims[id]
		slices.SortFunc(rows, func(a, b reconcile.LedgerRow) int {
			if order := cmp.Compare(a.Tuple.User, b.Tuple.User); order != 0 {
				return order
			}
			if order := cmp.Compare(a.Tuple.Relation, b.Tuple.Relation); order != 0 {
				return order
			}
			return cmp.Compare(a.Tuple.Object, b.Tuple.Object)
		})
		var tuples []domain.MembershipTuple
		if len(rows) > 0 {
			commands = append(commands, reconcile.BindingCommand{Kind: "forget", Binding: binding.ID, Rows: rows})
			for _, row := range rows {
				if !seen[row.Tuple] {
					tuples = append(tuples, row.Tuple)
					seen[row.Tuple] = true
				}
			}
		}
		if len(tuples) > 0 {
			commands = append(commands, reconcile.BindingCommand{Kind: "delete", Tuples: tuples})
		}
		if err = p.source.budget.Charge(2*(len(commands)+len(rows)+len(tuples)), 0); err != nil {
			return err
		}
		proposal := resourceObjectBindingProposal{
			Binding: binding.ID, Active: true, ExpiresAt: binding.ExpiresAt, Desired: []resourceDesiredEffectWitness{},
			Live: commands, Expired: commands,
		}
		p.effects.Bindings = append(p.effects.Bindings, proposal)
	}
	return ctx.Err()
}

func registryRemovalActive(b domain.AccessBinding) bool {
	// Unlike materialization, an ACTIVE holder's persisted claims must be
	// retired even if the TTL passed before the removal was processed.
	return b.Status == domain.AccessBindingStatusActive && b.RevokedAt == nil
}

type registryRemovalMemberRow struct {
	Binding string                    `json:"binding_id"`
	Role    domain.RoleID             `json:"role_id"`
	RuleFP  string                    `json:"rule_fp"`
	Type    string                    `json:"object_type"`
	ID      string                    `json:"object_id"`
	Status  domain.VerificationStatus `json:"verification_status"`
}

type registryRemovalLedgerRow struct {
	Binding  string `json:"binding_id"`
	Type     string `json:"member_object_type"`
	ID       string `json:"member_object_id"`
	Source   string `json:"source"`
	User     string `json:"fga_user"`
	Relation string `json:"relation"`
	Object   string `json:"object"`
}

func registryRemovalMemberRows(source *resourceSourceCapture, coord reconcile.MemberCoord) ([]registryRemovalMemberRow, error) {
	rows, ok := source.entries[resourceSourceKey{kind: resourceSourceObjectMembers, typ: coord.ObjectType, id: coord.ObjectID}]
	if !ok {
		return nil, kaname.ErrSourceUnconfirmed
	}
	return resourceDecodeRows[registryRemovalMemberRow](rows)
}

func registryRemovalLedgerRows(source *resourceSourceCapture, coord reconcile.MemberCoord) ([]registryRemovalLedgerRow, error) {
	rows, ok := source.entries[resourceSourceKey{kind: resourceSourceObjectLedger, typ: coord.ObjectType, id: coord.ObjectID}]
	if !ok {
		return nil, kaname.ErrSourceUnconfirmed
	}
	return resourceDecodeRows[registryRemovalLedgerRow](rows)
}
