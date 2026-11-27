// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"encoding/json"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding/reconcile"
	"github.com/PRO-Robotech/kaname/internal/catalog"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/resourceeffect"
)

// The signed compiler checks both complete contribution sets at each held
// coordinate. Only the database derives member and ledger deletions from them.
type resourceWithdrawalRegistryProposal struct {
	Binding string                               `json:"binding"`
	Type    string                               `json:"type"`
	ID      string                               `json:"id"`
	Before  []resourceeffect.ObjectDesiredMember `json:"before"`
	After   []resourceeffect.ObjectDesiredMember `json:"after"`
}

func compileWithdrawalRegistryProposals(ctx context.Context, p *resourceParentCapture, facts *catalog.Facts, plan resourceeffect.WithdrawalPlan, outputs []*resourceOutputCapture) ([]resourceWithdrawalRegistryProposal, error) {
	finalRoles := make(map[domain.RoleID]resourceeffect.RoleWithdrawal)
	finalBindings := make(map[domain.AccessBindingID]resourceeffect.BindingWithdrawal)
	removed := make(map[domain.ResourceRef]bool)
	for _, step := range plan.Steps {
		removed[step.Key] = true
		for _, change := range step.Roles {
			finalRoles[change.ID] = change
		}
		for _, change := range step.Bindings {
			finalBindings[change.ID] = change
		}
	}
	if len(finalRoles) == 0 && len(finalBindings) == 0 {
		return nil, nil
	}

	var proposals []resourceWithdrawalRegistryProposal
	for _, output := range outputs {
		key := output.object
		if domain.FeedSourceForType(key.Type) != domain.FeedMirror || removed[key] {
			continue
		}
		coord := reconcile.MemberCoord{ObjectType: key.Type, ObjectID: key.ID}
		members, err := registryRemovalMemberRows(p.source, coord)
		if err != nil {
			return nil, err
		}
		ledger, err := registryRemovalLedgerRows(p.source, coord)
		if err != nil {
			return nil, err
		}
		holders := make(map[string]bool)
		for _, member := range members {
			if member.Status == domain.VerificationActive {
				holders[member.Binding] = true
			}
		}
		for _, claim := range ledger {
			if claim.Source == "member" {
				holders[claim.Binding] = true
			}
		}
		var ids []string
		for _, id := range resourceSortedSet(holders) {
			binding := output.bindings[id]
			_, roleChanged := finalRoles[binding.RoleID]
			bindingAction := finalBindings[binding.ID].Action
			if (roleChanged || bindingAction == resourceeffect.BindingNarrow) && registryRemovalActive(binding) &&
				bindingAction != resourceeffect.BindingRevoke {
				ids = append(ids, id)
			}
		}
		if len(ids) == 0 {
			continue
		}
		object, present, err := p.captureObjectProjection(ctx, key.Type, key.ID)
		if err != nil {
			return nil, err
		}
		if !present {
			continue
		}
		ancestors, err := p.captureObjectAncestors(ctx, key.Type, key.ID, true)
		if err != nil {
			return nil, err
		}
		var remainingAncestors []domain.MirrorObject
		for _, ancestor := range ancestors {
			if !removed[domain.ResourceRef{Type: ancestor.ObjectType, ID: ancestor.ObjectID}] {
				remainingAncestors = append(remainingAncestors, ancestor)
			}
		}

		for _, id := range ids {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			binding := output.bindings[id]
			role := output.roles[string(binding.RoleID)]
			before, err := resourceeffect.CompileObjectDesired(facts, resourceEffectBinding(bindingScopeFrom(facts, binding, role)), object, ancestors)
			if err != nil {
				return nil, err
			}
			if change, changed := finalRoles[binding.RoleID]; changed {
				fingerprints := make([]string, 0, len(change.Selectors))
				for _, selector := range change.Selectors {
					if len(selector.ObjectTypes) != 0 {
						fingerprints = append(fingerprints, selector.RuleFP)
					}
				}
				role.Rules = domain.RulesForStoredSelectorLayout(change.Rules, fingerprints)
			}
			if change := finalBindings[binding.ID]; change.Action == resourceeffect.BindingNarrow {
				binding.Target = change.Target
			}
			after, err := resourceeffect.CompileObjectDesired(facts, resourceEffectBinding(bindingScopeFrom(facts, binding, role)), object, remainingAncestors)
			if err != nil {
				return nil, err
			}
			cost := 1 + len(before) + len(after)
			for _, members := range [][]resourceeffect.ObjectDesiredMember{before, after} {
				for _, member := range members {
					cost += len(member.Tuples)
				}
			}
			if err := p.source.budget.Charge(cost, 0); err != nil {
				return nil, err
			}
			proposals = append(proposals, resourceWithdrawalRegistryProposal{
				Binding: id, Type: key.Type, ID: key.ID,
				Before: append([]resourceeffect.ObjectDesiredMember{}, before...),
				After:  append([]resourceeffect.ObjectDesiredMember{}, after...),
			})
		}
	}
	return proposals, nil
}

func applyResourceWithdrawalRegistrySubtraction(ctx context.Context, tx *resourceDecisionTx, command resourceRegistrationCommand) error {
	var v struct {
		Images []struct {
			Old json.RawMessage `json:"old"`
		} `json:"images"`
	}
	if err := json.Unmarshal(command.Encoded, &v); err != nil {
		return err
	}
	if len(v.Images) == 0 || len(v.Images) > 100000 {
		return kaname.ErrSourceUnconfirmed
	}
	var query string
	switch command.Kind {
	case "withdrawal_registry_members":
		query = `DELETE FROM ONLY kaname.access_binding_target_members m
USING jsonb_array_elements($1::jsonb->'images') x
CROSS JOIN LATERAL jsonb_populate_record(NULL::kaname.access_binding_target_members,x->'old') old
WHERE (m.binding_id,m.role_id,m.rule_fp,m.object_type,m.object_id) =
 (old.binding_id,old.role_id,old.rule_fp,old.object_type,old.object_id)
AND m.verification_status='ACTIVE'`
	case "withdrawal_registry_ledger":
		query = `DELETE FROM ONLY kaname.access_binding_emitted_tuples l
USING jsonb_array_elements($1::jsonb->'images') x
CROSS JOIN LATERAL jsonb_populate_record(NULL::kaname.access_binding_emitted_tuples,x->'old') old
WHERE (l.binding_id,l.member_object_type,l.member_object_id,l.fga_user,l.relation,l.object) =
 (old.binding_id,old.member_object_type,old.member_object_id,old.fga_user,old.relation,old.object)
AND l.source='member'`
	default:
		return kaname.ErrSourceUnconfirmed
	}
	tag, err := tx.Exec(ctx, query, command.Encoded)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != int64(len(v.Images)) {
		return kaname.ErrAuthorityClassificationChanged
	}
	return nil
}
