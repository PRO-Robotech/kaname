// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"cmp"
	"context"
	"maps"
	"slices"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
)

type ordinaryRegistrationRecipients struct {
	*initialRegistrationCapture
	topology          *ordinaryRegistrationTopology
	scopes            []domain.ScopeAnchor
	ownerScope        domain.ScopeAnchor
	objects           map[domain.ResourceRef]domain.MirrorObject
	members           map[domain.ResourceRef][]domain.MirrorObject
	projections       map[domain.RoleID]bool
	noIncomingEdges   bool
	heldBy            *authorityWriteTx
	withdrawalCustody *registrationWithdrawalCustody
}

func (p *resourceRegistrationPreparation) captureOrdinaryRegistrationRecipients(ctx context.Context) (*ordinaryRegistrationRecipients, error) {
	topology, err := p.captureOrdinaryRegistrationTopology(ctx)
	if err != nil {
		return nil, err
	}
	scopes, ownerScope, err := p.ordinaryRegistrationScopeInventory(ctx, topology)
	if err != nil {
		return nil, err
	}
	census, err := captureInitialObjectRoleBindings(ctx, p.parents, topology.root, scopes)
	if err != nil {
		return nil, err
	}
	census.registration = p
	held := &initialRegistrationCapture{
		actor:                            domain.Subject{Type: domain.SubjectTypeServiceAccount, ID: domain.SubjectID(p.module.actor)},
		initialRegistrationBindingCensus: census,
	}
	capture := &ordinaryRegistrationRecipients{
		initialRegistrationCapture: held, topology: topology, scopes: scopes, ownerScope: ownerScope,
		objects: make(map[domain.ResourceRef]domain.MirrorObject), members: make(map[domain.ResourceRef][]domain.MirrorObject),
	}
	if err := capture.captureOrdinaryRegistrationCensus(ctx, p.parents); err != nil {
		return nil, err
	}
	return capture, ctx.Err()
}

// A named pointer can reach a holder anchored outside the resource's own
// registration scopes. Read the holder's actual scope rather than changing the
// registration account fence or relying on the module's home account.
func (p *resourceRegistrationPreparation) ordinaryRegistrationScopeInventory(ctx context.Context, topology *ordinaryRegistrationTopology) ([]domain.ScopeAnchor, domain.ScopeAnchor, error) {
	scopes, ownerScope, err := ordinaryRegistrationGrantScopes(p.oldScopes, p.newScopes)
	if err != nil {
		return nil, ownerScope, err
	}
	union := make(map[domain.ScopeAnchor]bool, len(scopes))
	for _, scope := range scopes {
		union[scope] = true
	}
	for _, key := range topology.ordered {
		if err := ctx.Err(); err != nil {
			return nil, ownerScope, err
		}
		obj := topology.nodes[key].object
		for _, account := range obj.ParentAccountIDs {
			if domain.ScopeAccount.ValidateAgainst("account", account) != nil {
				return nil, ownerScope, kaname.ErrSourceUnconfirmed
			}
			union[domain.ScopeAnchor{Type: "account", ID: account}] = true
		}
		if obj.ParentProjectID == "" {
			continue
		}
		project := obj.ParentProjectID
		if domain.ScopeProject.ValidateAgainst("project", project) != nil {
			return nil, ownerScope, kaname.ErrSourceUnconfirmed
		}
		actual, err := p.parents.project(ctx, project)
		if err != nil {
			return nil, ownerScope, err
		}
		if !actual.Registered || !slices.Contains(obj.ParentAccountIDs, actual.AccountID) {
			return nil, ownerScope, kaname.ErrSourceUnconfirmed
		}
		union[domain.ScopeAnchor{Type: "project", ID: project}] = true
		union[domain.ScopeAnchor{Type: "account", ID: actual.AccountID}] = true
	}
	if len(union) > kaname.MaxAuthorityOwnershipRefs {
		return nil, ownerScope, kaname.ErrSourceReadLimit
	}
	ordered := slices.Collect(maps.Keys(union))
	slices.SortFunc(ordered, func(a, b domain.ScopeAnchor) int {
		if a.Type != b.Type {
			return cmp.Compare(a.Type, b.Type)
		}
		return cmp.Compare(a.ID, b.ID)
	})
	return ordered, ownerScope, ctx.Err()
}

func (c *ordinaryRegistrationRecipients) captureOrdinaryRegistrationCensus(ctx context.Context, parents *resourceParentCapture) error {
	keys := make(map[domain.ScopeAnchor]bool)
	for _, key := range append(slices.Clone(c.scopes), c.topology.ordered...) {
		if err := ctx.Err(); err != nil {
			return err
		}
		if keys[key] {
			continue
		}
		keys[key] = true
		var ancestor initialRegistrationAncestorSources
		if node := c.topology.nodes[key]; node != nil {
			ancestor = node.sources
			if node.object.ObjectID != "" {
				ref := domain.ResourceRef{Type: node.object.ObjectType, ID: node.object.ObjectID}
				c.objects[ref] = node.object
			}
		} else {
			var err error
			ancestor, err = captureInitialRegistrationAncestorSources(ctx, parents, key)
			if err != nil {
				return err
			}
		}
		c.ancestors = append(c.ancestors, ancestor)
		if key.Type == "account" {
			owner, err := captureInitialRegistrationAccountOwner(ctx, parents, ancestor)
			if err != nil {
				return err
			}
			if c.accountOwner == (granteffect.Direct{}) {
				c.accountOwner = owner
			} else {
				c.additionalAccountOwners = append(c.additionalAccountOwners, owner)
			}
		}
		if node := c.topology.nodes[key]; key == c.topology.coordinate ||
			(node != nil && domain.FeedSourceForType(node.object.ObjectType) == domain.FeedMirror) {
			// A standing public carrier may propagate along a newly attached
			// path. Capture its independently stored source predicates.
			if _, err := parents.source.read(ctx, parents.tx, resourceSourceKey{kind: resourceSourceObjectPublication, typ: key.Type, id: key.ID}); err != nil {
				return err
			}
		}
	}
	var err error
	c.ledgerHolders, err = parents.captureInitialRegistrationLedgerHolders(ctx, c.ancestors)
	if err != nil {
		return err
	}
	if err := captureInitialObjectRelationBindings(ctx, parents, c.initialRegistrationCapture, c.scopes); err != nil {
		return err
	}
	if err := c.captureRoleProjectionChildren(ctx); err != nil {
		return err
	}
	for _, holder := range c.ledgerHolders {
		if err := ctx.Err(); err != nil {
			return err
		}
		if holder.member == (domain.ResourceRef{}) {
			continue
		}
		if _, captured := c.members[holder.member]; captured {
			continue
		}
		object, present, err := parents.captureObjectProjection(ctx, holder.member.Type, holder.member.ID)
		if err != nil {
			return err
		}
		if present {
			c.objects[holder.member] = object
		}
		ancestors, err := parents.captureObjectAncestors(ctx, holder.member.Type, holder.member.ID, present)
		if err != nil {
			return err
		}
		c.members[holder.member] = ancestors
	}
	return ctx.Err()
}

// Role checkpoints can wait. Confirm them only after the writer's source
// guards are installed and before the one final clock.
func (c *ordinaryRegistrationRecipients) holdProjections(ctx context.Context, proposal *resourceDecisionProposal, w *authorityWriteTx,
	program registrationSemanticProgram,
) error {
	if c == nil || c.topology == nil || c.initialRegistrationCapture == nil || c.source == nil ||
		c.topology.source != c.source || c.heldBy != nil || proposal == nil || proposal.enrolled ||
		proposal.prepared != w || proposal.lifetime != c.source.lifetime || !proposal.lifetime.beforeDecision(w) {
		return kaname.ErrSourceUnconfirmed
	}
	projections, err := c.observeRoleProjections(ctx, w)
	if err != nil {
		return err
	}
	if program.absentGrantDestinationEligible() || c.withdrawalCustody != nil {
		if err := c.holdIncomingEdgeAbsence(ctx, w); err != nil {
			return err
		}
	}
	if c.withdrawalCustody != nil && !c.noIncomingEdges {
		return kaname.ErrSourceUnconfirmed
	}
	c.projections, c.heldBy = projections, w
	return ctx.Err()
}

// The signed GLOBAL compatibility lock excludes both global and account
// edge producers until commit. Check it on this backend before testing the
// exact reverse predicates. Each index probe can stop at its first match.
// Both facts and stored edges feed the native serving graph.
func (c *ordinaryRegistrationRecipients) holdIncomingEdgeAbsence(ctx context.Context, w *authorityWriteTx) error {
	var err error
	root := c.topology.coordinate
	c.noIncomingEdges, err = registrationIncomingEdgesAbsent(ctx, w, c.source.budget, root.Type, root.ID)
	return err
}

func registrationIncomingEdgesAbsent(ctx context.Context, w *authorityWriteTx, budget *relverdict.AdministrativeReadBudget, objectType, objectID string) (bool, error) {
	if w.fence.mode != kaname.AuthorityFenceGlobal {
		return false, kaname.ErrSourceUnconfirmed
	}
	if err := chargeNativePolicyBudget(budget, 1, 3); err != nil {
		return false, err
	}
	const query = `SELECT CASE WHEN EXISTS (
 SELECT FROM pg_catalog.pg_locks
 WHERE pid=pg_catalog.pg_backend_pid() AND locktype='advisory'
   AND classid=1262569292::oid AND objid=0::oid AND objsubid=2 AND mode='ExclusiveLock' AND granted
) THEN NOT EXISTS (
 SELECT FROM ONLY kaname.relation_fact WHERE subject=$1::text||':'||$2::text
) AND NOT EXISTS (
 SELECT FROM ONLY kaname.resource_parent_edge WHERE parent_type=$1 AND parent_id=$2
) ELSE false END`
	var absent bool
	err := w.tx.QueryRow(ctx, query, objectType, objectID).Scan(&absent)
	return absent, err
}
