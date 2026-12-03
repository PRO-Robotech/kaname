// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"reflect"
	"slices"

	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	"github.com/PRO-Robotech/kaname/internal/grantpolicy"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	"github.com/jackc/pgx/v5"
)

// The focal row and its owner are independent physical sources. The selector
// census sees these two immutable images even when its OLD role is absent.
type roleMutationSelectorRoot struct {
	Account         string        `json:"account"`
	Project         string        `json:"project"`
	OldLabels       domain.Labels `json:"old_labels"`
	OldAccessLabels domain.Labels `json:"old_access_labels"`
}

func (r roleMutationSelectorRoot) bindingRoot() (metadataBindingRootSQL, bool) {
	if domain.ScopeAccount.ValidateAgainst("account", r.Account) != nil ||
		(r.Project != "" && domain.ScopeProject.ValidateAgainst("project", r.Project) != nil) ||
		r.OldLabels.Validate() != nil || r.OldAccessLabels.Validate() != nil {
		return metadataBindingRootSQL{}, false
	}
	return metadataBindingRootSQL{
		join: `CROSS JOIN LATERAL (SELECT $4::jsonb#>>'{role,account}' AS account_id,
  $4::jsonb#>>'{role,project}' AS project_id,
  COALESCE(NULLIF($4::jsonb#>'{role,old_labels}','null'::jsonb),'{}'::jsonb) AS labels,
  COALESCE(NULLIF($4::jsonb#>'{role,old_access_labels}','null'::jsonb),'{}'::jsonb) AS access_labels) o`,
		accountMatch: "b.resource_id=o.account_id", project: "b.resource_id=o.project_id",
		historicalProject: "false", witness: "$4::jsonb",
	}, true
}

const roleMutationTargetMayContain = `(coalesce(b.target->'resources','[]'::jsonb)='[]'::jsonb
 OR b.target->'resources' @> jsonb_build_array(jsonb_build_object('type',$1::text,'id',$2::text)))`

func roleMutationSelectorTarget(containerSQL string) string {
	return `(CASE WHEN ` + containerSQL + ` IS NULL OR ` + containerSQL + `=$1
   THEN ` + roleMutationTargetMayContain + `
   ELSE coalesce(b.target->'resources','[]'::jsonb)='[]'::jsonb
     OR b.target->'resources' @> jsonb_build_array(jsonb_build_object('type',` + containerSQL + `))
   END)`
}

type roleMutationGrantCarrier struct {
	grantpolicy.RoleMutationCarrier
	requiresCheckpoint, focalChange bool
}

type roleMutationGrantCapture struct {
	ancestors   *roleCreationAncestorGrant
	source      *resourceSourceCapture
	actor       domain.Subject
	old         *domain.Role
	next        domain.Role
	writeRules  bool
	changes     bool
	carriers    []roleMutationGrantCarrier
	checkpoints map[domain.RoleID]error
}

func (p *GrantPolicyWriters) captureRoleMutationGrants(ctx context.Context, tx pgx.Tx, s *roleMutationStage, actor domain.Subject) (*roleMutationGrantCapture, error) {
	budget := &relverdict.AdministrativeReadBudget{}
	if s.enrolled != nil {
		budget = s.enrolled.budget
	} else if err := chargeNativePolicyBudget(budget, s.rows, s.reads); err != nil {
		return nil, err
	}
	lifetime, err := newResourceAttemptLifetime(tx.Conn(), p.bundle)
	if err != nil {
		return nil, err
	}
	source, err := newResourceSourceCapture(tx, budget, lifetime)
	if err != nil {
		return nil, err
	}
	bytes := granteffect.MaxInputBytes
	source.remainingBytes = &bytes
	parents, err := newResourceParentCapture(tx, source)
	if err != nil {
		return nil, err
	}
	request := s.request
	c := &roleMutationGrantCapture{source: source, actor: actor, next: request.Role, writeRules: request.Rules}
	role := string(request.Role.ID)
	rows, err := source.read(ctx, tx, resourceSourceKey{kind: resourceSourceRole, typ: "role", id: role})
	if err != nil {
		return nil, err
	}
	if request.Create {
		if len(rows) != 0 {
			return nil, iamerr.Wrapf(iamerr.ErrAlreadyExists, "Role %s already exists", role)
		}
		if len(c.next.AccessLabels) != 0 && s.enrolled == nil && p.repo.fullContract == nil {
			return nil, kaname.ErrSourceUnconfirmed
		}
	} else {
		if len(rows) != 1 {
			return nil, iamerr.Wrapf(iamerr.ErrNotFound, "Role %s not found", role)
		}
		old, err := capturedRoleMutationImage(rows[0])
		if err != nil {
			return nil, err
		}
		c.old = &old
		if c.next.ID != old.ID || c.next.AccountID != old.AccountID || c.next.ProjectID != old.ProjectID ||
			c.next.IsSystem != old.IsSystem || c.next.OwnerModule != old.OwnerModule || c.next.ClusterID != old.ClusterID {
			return nil, kaname.ErrSourceUnconfirmed
		}
		if !request.WritesAccessLabels() {
			c.next.AccessLabels = old.AccessLabels
		}
		all := len(request.UpdateMask) == 0
		if !all && !slices.Contains(request.UpdateMask, "labels") {
			c.next.Labels = old.Labels
		}
		if !all && !slices.Contains(request.UpdateMask, "rules") {
			if c.writeRules {
				return nil, kaname.ErrInvalidAuthorityFencePlan
			}
			c.next.Rules = old.Rules
		}
		if !all && !slices.Contains(request.UpdateMask, "rules") && !slices.Contains(request.UpdateMask, "permissions") {
			c.next.Permissions = old.Permissions
		}
		if !c.writeRules && (!reflect.DeepEqual(c.next.Rules, old.Rules) || !slices.Equal(c.next.Permissions, old.Permissions)) {
			return nil, kaname.ErrInvalidAuthorityFencePlan
		}
	}
	c.changes = c.old == nil || c.writeRules || !maps.Equal(c.old.Labels, c.next.Labels) || !maps.Equal(c.old.AccessLabels, c.next.AccessLabels)
	if c.changes {
		if _, err = p.bundle.PrepareRoleSelectorMutation(c.old, c.next); err != nil {
			return nil, kaname.ErrSourceUnconfirmed
		}
		if err = c.captureCarriers(ctx, parents); err != nil {
			return nil, err
		}
	}
	checkAncestors := (p.repo.fullContract != nil || s.enrolled != nil) && request.Create && c.next.AccountID != ""
	if request.Create && (checkAncestors || len(c.next.AccessLabels) != 0) {
		if err := captureRoleCreationAbsence(ctx, parents, c.next.ID); err != nil {
			return nil, err
		}
	}
	if checkAncestors {
		c.ancestors, err = captureRoleCreationAncestors(ctx, parents, c.next, actor)
		if err != nil {
			return nil, err
		}
	}
	if err = source.seal(); err != nil {
		return nil, err
	}
	return c, nil
}

func capturedRoleMutationImage(row resourceSourceRow) (domain.Role, error) {
	role, err := resourceCapturedRole(row.value)
	if err != nil {
		return domain.Role{}, err
	}
	var image struct {
		AccessLabels json.RawMessage `json:"access_labels"`
	}
	if json.Unmarshal(row.value, &image) != nil || len(image.AccessLabels) == 0 {
		return domain.Role{}, kaname.ErrSourceUnconfirmed
	}
	role.AccessLabels, err = unmarshalLabels(image.AccessLabels)
	return role, err
}

func (c *roleMutationGrantCapture) captureCarriers(ctx context.Context, parents *resourceParentCapture) error {
	root := roleMutationSelectorRoot{Account: string(c.next.AccountID), Project: string(c.next.ProjectID)}
	if root.Project != "" {
		project, err := parents.project(ctx, root.Project)
		if err != nil {
			return err
		}
		if !project.Registered {
			return kaname.ErrSourceUnconfirmed
		}
		root.Account = project.AccountID
	}
	if c.old != nil {
		root.OldLabels = roleMutationQueryLabels(c.old.Labels)
		root.OldAccessLabels = roleMutationQueryLabels(c.old.AccessLabels)
	}
	source, tx := parents.source, parents.tx
	role := string(c.next.ID)
	obj := domain.MirrorObject{ObjectType: "iam.role", ObjectID: role, ParentProjectID: root.Project, ParentAccountIDs: []string{root.Account}}
	projection, err := json.Marshal(resourceMetadataProjection{Labels: roleMutationQueryLabels(c.next.Labels),
		AccessLabels: roleMutationQueryLabels(c.next.AccessLabels), Role: &root})
	if err != nil {
		return err
	}
	ids := make(map[string]bool)
	focal := make(map[string]bool)
	for _, kind := range []resourceSourceKind{resourceSourceMetadataBindingCoverage, resourceSourceMetadataAuthoredBindings} {
		rows, err := source.read(ctx, tx, resourceSourceKey{kind: kind, typ: obj.ObjectType, id: role, projection: string(projection)})
		if err != nil {
			return err
		}
		for _, row := range rows {
			var candidate struct {
				ID      string `json:"binding_id"`
				Changes *bool  `json:"changes"`
			}
			if json.Unmarshal(row.value, &candidate) != nil || !nativeQuestionToken(candidate.ID) || candidate.Changes == nil {
				return kaname.ErrSourceUnconfirmed
			}
			ids[candidate.ID] = true
			focal[candidate.ID] = focal[candidate.ID] || *candidate.Changes || c.old == nil
		}
	}
	for _, key := range []resourceSourceKey{
		{kind: resourceSourceRoleBindings, typ: "role", id: role},
		{kind: resourceSourceBindingsNamingObject, typ: obj.ObjectType, id: role},
	} {
		rows, err := source.read(ctx, tx, key)
		if err != nil {
			return err
		}
		for _, row := range rows {
			binding, err := resourceCapturedBinding(row.value)
			if err != nil {
				return err
			}
			anchor := scopeAnchorFor(binding)
			own := key.kind == resourceSourceRoleBindings
			if !nativeQuestionToken(string(binding.ID)) || binding.Status.Validate() != nil || (own && binding.RoleID != c.next.ID) {
				return kaname.ErrSourceUnconfirmed
			}
			if binding.RoleID == "" || binding.RevokedAt != nil || binding.Status == domain.AccessBindingStatusRevoked {
				continue
			}
			if own && c.old == nil {
				return kaname.ErrSourceUnconfirmed
			}
			if own || obj.IsContainedIn(anchor) {
				ids[string(binding.ID)] = true
			}
		}
	}
	if len(ids) > granteffect.MaxEffects {
		return kaname.ErrSourceReadLimit
	}
	out := resourceOutputCapture{bindings: make(map[string]domain.AccessBinding), roles: make(map[string]domain.Role)}
	if err := out.captureBindings(ctx, parents, ids); err != nil {
		return err
	}
	roles := make(map[domain.RoleID]domain.Role, len(out.roles))
	for _, id := range resourceSortedSet(ids) {
		b := out.bindings[id]
		anchor := scopeAnchorFor(b)
		if b.RoleID == "" || b.RevokedAt != nil || b.GrantedRelation != "" || b.Scope.ValidateAgainst(anchor.Type, anchor.ID) != nil ||
			(b.Status != domain.AccessBindingStatusActive && b.Status != domain.AccessBindingStatusPending) {
			return kaname.ErrSourceUnconfirmed
		}
		if out.roles[string(b.RoleID)].Lifecycle.State == domain.RoleLifecycleWithdrawn {
			continue
		}
		authored, lookedUp := roles[b.RoleID]
		if !lookedUp {
			authored, err = selectorMoveGrantRole(source, b.RoleID)
			if err != nil {
				return err
			}
			roles[b.RoleID] = authored
			if _, platform := granteffect.PlatformRoleWildcard(authored); platform {
				for _, key := range roleMutationPlatformProjectionKeys(authored.ID) {
					if _, err = source.read(ctx, tx, key); err != nil {
						return err
					}
				}
			}
		}
		binding := source.entries[resourceSourceKey{kind: resourceSourceBinding, typ: "binding", id: id}]
		if len(binding) != 1 {
			return kaname.ErrSourceUnconfirmed
		}
		bid, rid, version, err := selectorMoveGrantCapabilityVersion(binding[0])
		if err != nil || bid != b.ID || rid != b.RoleID {
			return kaname.ErrSourceUnconfirmed
		}
		scope := obj.IsContainedIn(anchor)
		focalChange := scope && focal[id]
		c.carriers = append(c.carriers, roleMutationGrantCarrier{
			RoleMutationCarrier: grantpolicy.RoleMutationCarrier{
				Binding: granteffect.Binding{SourceID: id, Role: authored, Scope: anchor, Target: b.Target,
					Subjects: b.Subjects, CapabilityVersion: version},
				Pending: b.Status == domain.AccessBindingStatusPending, ExpiresAt: b.ExpiresAt, InObjectScope: scope,
			},
			requiresCheckpoint: (b.RoleID == c.next.ID && c.writeRules) || focalChange,
			focalChange:        focalChange,
		})
	}
	return ctx.Err()
}

func roleMutationQueryLabels(labels domain.Labels) domain.Labels {
	if labels == nil {
		return domain.Labels{}
	}
	return labels
}

func (c *roleMutationGrantCapture) recheck(ctx context.Context, w *semanticAuthorityWriteTx, plan *policyPlan) error {
	if c.source.budget != w.producerBudget || c.source.lifetime.bundle != w.bundle {
		return kaname.ErrSourceUnconfirmed
	}
	if err := c.source.lifetime.prepare(w.authorityWriteTx); err != nil {
		return err
	}
	if err := c.source.recheck(ctx, w.authorityWriteTx); err != nil {
		return err
	}
	if g := c.ancestors; g != nil {
		if plan == nil || plan.producers == nil || plan.nativeBudget != c.source.budget {
			return kaname.ErrSourceUnconfirmed
		}
		var err error
		g.projections, err = g.held.observeRoleProjections(ctx, w.authorityWriteTx)
		if err != nil {
			return err
		}
		// Recheck the full cohort after waits, including the empty edge.
		index := 0
		err = visitActorReceiptPopulation(ctx, w.tx, c.actor, c.source.budget, c.source.remainingBytes, func(row producerReceiptWitness) error {
			if index >= len(plan.producers.receipts) || plan.producers.receipts[index] != row {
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
		g.currentProducers = plan.producers
	}
	c.checkpoints = make(map[domain.RoleID]error)
	for _, carrier := range c.carriers {
		id := carrier.Binding.Role.ID
		if _, checked := c.checkpoints[id]; checked {
			continue
		}
		var err error
		role := carrier.Binding.Role
		if _, platform := granteffect.PlatformRoleWildcard(role); platform {
			err = verifyRoleMutationPlatformProjection(c.source, w.bundle, role)
		} else {
			var cost kaname.SourceReadCost
			_, cost, err = w.RoleProjectionCheckpoint(ctx, id)
			if chargeErr := w.ChargeSourceRead(cost); chargeErr != nil {
				return chargeErr
			}
		}
		if err != nil && !errors.Is(err, kaname.ErrSourceUnconfirmed) {
			return err
		}
		c.checkpoints[id] = err
	}
	return ctx.Err()
}

func (c *roleMutationGrantCapture) authorize(ctx context.Context, w *preparedRoleWriteTx) error {
	if c.source.budget != w.producerBudget || !c.source.lifetime.valid(w.authorityWriteTx, w.bundle) ||
		w.closed || w.roleWriteStarted || w.applied {
		return kaname.ErrSourceUnconfirmed
	}
	if !c.changes {
		return ctx.Err()
	}
	carriers := make([]grantpolicy.RoleMutationCarrier, 0, len(c.carriers))
	for _, carrier := range c.carriers {
		if carrier.ExpiresAt != nil && !carrier.ExpiresAt.After(w.fence.decisionAt) {
			continue
		}
		err, checked := c.checkpoints[carrier.Binding.Role.ID]
		if !checked || (err != nil && carrier.requiresCheckpoint) {
			return kaname.ErrSourceUnconfirmed
		}
		if err == nil {
			carriers = append(carriers, carrier.RoleMutationCarrier)
		}
	}
	if err := grantpolicy.RequireRoleMutationGrants(ctx, w, c.actor, c.old, c.next, c.writeRules, carriers); err != nil {
		return err
	}
	if c.ancestors != nil {
		return c.ancestors.authorize(ctx, w, c.next, c.actor)
	}
	return ctx.Err()
}
