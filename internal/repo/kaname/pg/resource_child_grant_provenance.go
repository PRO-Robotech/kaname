// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"encoding/json"
	"slices"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding/reconcile"
	"github.com/PRO-Robotech/kaname/internal/catalog"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/grantcoverage"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
)

func (i *childRegistrationGrantInventory) confirmsChildHolder(ctx context.Context, facts *catalog.Facts,
	node childRegistrationSourceNode, captured childRegistrationFactHolder,
) (bool, error) {
	h := captured.row
	if h.recipient == (domain.Subject{}) || !slices.Contains(h.binding.Subjects, h.recipient) {
		return false, nil
	}
	if captured.roleless {
		direct, ok := initialSystemRelation(h.binding, h.recipient)
		return ok && initialRelationTuple(direct) == h.tuple, nil
	}
	authored, projected, version, err := i.bindingRoles(h.binding)
	if err != nil {
		return false, err
	}
	if authored.Lifecycle.State != domain.RoleLifecycleDeclared || !i.roles[authored.ID] {
		return false, nil
	}
	scope := scopeAnchorFor(h.binding)
	binding := granteffect.Binding{
		SourceID: string(h.binding.ID), Scope: scope, Role: authored, Target: h.binding.Target,
		Recipient: h.recipient, Subjects: h.binding.Subjects, CapabilityVersion: version,
	}
	if h.member == (domain.ResourceRef{}) {
		return len(authored.Rules) == 0 && registrationLegacyScopeHolder(h, &initialRegistrationBindingGrant{binding: binding}), nil
	}
	rows, ok := i.parents.source.entries[resourceSourceKey{kind: resourceSourceObjectMembers, typ: h.member.Type, id: h.member.ID}]
	if !ok {
		return false, kaname.ErrSourceUnconfirmed
	}
	var ancestors []domain.MirrorObject
	if domain.FeedSourceForType(node.object.ObjectType) != domain.FeedIAMDirect {
		for _, ref := range node.serving {
			parent, ok := i.topology.ancestors[ref]
			if !ok {
				return false, kaname.ErrSourceUnconfirmed
			}
			// The reconcile reader takes exactly the stored mirror edges.
			// Native account/project objects do not appear in that JOIN.
			if domain.FeedSourceForType(parent.object.ObjectType) == domain.FeedMirror {
				ancestors = append(ancestors, parent.object)
			}
		}
	}
	materializer := bindingScopeFrom(facts, h.binding, projected)
	bundle := i.parents.source.lifetime.bundle
	for _, row := range rows {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		if !i.work.Charge(1 + len(row.value)/64) {
			return false, kaname.ErrSourceReadLimit
		}
		var member struct {
			Binding domain.AccessBindingID    `json:"binding_id"`
			Role    domain.RoleID             `json:"role_id"`
			FP      string                    `json:"rule_fp"`
			Type    string                    `json:"object_type"`
			ID      string                    `json:"object_id"`
			Status  domain.VerificationStatus `json:"verification_status"`
		}
		if json.Unmarshal(row.value, &member) != nil || member.Type != h.member.Type || member.ID != h.member.ID {
			return false, kaname.ErrSourceUnconfirmed
		}
		if member.Binding != h.binding.ID {
			continue
		}
		if !i.work.Charge(1 + len(h.binding.Subjects)*(1+len(materializer.Selectors)) + len(ancestors)) {
			return false, kaname.ErrSourceReadLimit
		}
		want := domain.TargetMember{
			BindingID: member.Binding, RoleID: member.Role, RuleFP: member.FP,
			ObjectType: member.Type, ObjectID: member.ID, VerificationStatus: member.Status,
		}
		emitted, err := reconcile.ProducesTargetMemberTuple(facts, materializer, node.object, ancestors, want, h.tuple)
		if err != nil {
			return false, childRegistrationInventoryError(err)
		}
		if !emitted {
			continue
		}
		if member.FP == "scope_self" && h.binding.Scope == domain.ScopeAccount && h.binding.Target.AllInScope &&
			len(h.binding.Target.Resources) == 0 && len(h.binding.Subjects) == 1 {
			owner := i.owners[domain.MembershipTuple{Object: h.tuple.Object, Relation: "owner", User: h.tuple.User}]
			if owner.Recipient == h.recipient {
				proof := bundle.ProveAccountOwnerScopeSelf(binding, projected, node.object, owner.Recipient, h.tuple, i.work)
				if proof.Reason == grantcoverage.ReasonWorkLimit || proof.Reason == grantcoverage.ReasonLimit {
					return false, kaname.ErrSourceReadLimit
				}
				if proof.Status == grantcoverage.Proved {
					return true, nil
				}
			}
		}
		// The actual held materialization is necessary. For an external
		// nested selector, exact ancestors establish the concrete labels.
		// A successful canonical checkpoint above binds these selectors
		// to the authored role used for its independent effect proof.
		return true, nil
	}
	return false, ctx.Err()
}

func (i *childRegistrationGrantInventory) childProducerScopes(ctx context.Context, w *authorityWriteTx,
	f initialRegistrationFact,
) ([]domain.ScopeAnchor, error) {
	if *f.Condition != "" || (f.Relation != "owner" && (f.Relation != domain.PublicationRelation || f.Subject != domain.PublicationSubject)) {
		return nil, nil
	}
	actor, ok := registrationFoldSubject(f.Subject)
	if !ok {
		return nil, kaname.ErrSourceUnconfirmed
	}
	if actor.Type == domain.SubjectTypeSystemClass {
		actor = i.issuer.request.actor
	}
	budget := i.parents.source.budget
	at := i.parents.source.lifetime.at
	semantic := &nativeAdministrativeSources{w: w, bundle: i.parents.source.lifetime.bundle}
	fact := &relverdict.AdministrativeFact{ObjectType: f.ObjectType, ObjectID: f.ObjectID, Relation: f.Relation, Subject: f.Subject}
	cursor := ""
	var out []domain.ScopeAnchor
	for {
		if err := chargeNativePolicyBudget(budget, 0, 1); err != nil {
			return nil, err
		}
		page, next, err := readProducerSources(ctx, w.tx, semantic.bundle, semantic.requireAccountCoverage,
			kaname.CanonicalSourceFilter{Actor: actor, After: cursor, Limit: kaname.MaxCanonicalSourcePage},
			nil, fact, true)
		if err != nil {
			return nil, err
		}
		if err := chargeNativePolicyBudget(budget, page.Cost.Rows, page.Cost.Reads-1); err != nil {
			return nil, err
		}
		for _, producer := range page.Sources {
			receipt := producer.Receipt
			if producer.Identity != semantic.bundle.Identity() || receipt.Validate() != nil ||
				receipt.ObjectType != f.ObjectType || receipt.ObjectID != f.ObjectID || receipt.Relation != f.Relation ||
				domain.FGASubjectRef(string(receipt.Subject.Type), string(receipt.Subject.ID)) != f.Subject {
				return nil, kaname.ErrSourceUnconfirmed
			}
			if producer.Issue != "" || (!producer.Versionless && receipt.SourceVersion.After(at)) {
				continue
			}
			for _, scope := range receipt.Scopes {
				out = append(out, childRegistrationScope(scope))
			}
		}
		if next == "" {
			return out, ctx.Err()
		}
		if next == cursor {
			return nil, kaname.ErrSourceUnconfirmed
		}
		cursor = next
	}
}
