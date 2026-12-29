// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"encoding/json"
	"slices"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding/reconcile"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/jackc/pgx/v5"
)

// A point census changes only enumeration. The compiler still sees both
// coordinates, all historical rows and the ordinary, global epoch witness.
type bindingTargetProject struct {
	account string
	project string
}

func (p bindingTargetProject) includes(c reconcile.MemberCoord) bool {
	return (c.ObjectType == domain.ScopeTypeAccountDotted && c.ObjectID == p.account) ||
		(c.ObjectType == domain.ScopeTypeProjectDotted && c.ObjectID == p.project)
}

func (p bindingTargetProject) covers(inv *bindingInventoryStore) bool {
	for c := range inv.members {
		if !p.includes(c) {
			return false
		}
	}
	for c := range inv.ledger {
		if c != (reconcile.MemberCoord{}) && !p.includes(c) {
			return false
		}
	}
	return true
}

func (s *bindingSequenceCapture) coordinatePage(ctx context.Context, tx pgx.Tx, bs reconcile.BindingScope, typ, after string) ([]string, error) {
	p := s.targetProject
	if p == nil {
		return bindingCoordinatePage(ctx, tx, bs, typ, after)
	}
	if after != "" || tx != s.parents.tx || bs.Scope.Type != "account" || bs.Scope.ID != p.account ||
		bs.Target.AllInScope || len(bs.Target.Resources) != 1 || bs.Target.Resources[0] != (domain.ResourceRef{Type: domain.ScopeTypeProjectDotted, ID: p.project}) {
		return nil, kaname.ErrSourceUnconfirmed
	}
	switch typ {
	case domain.ScopeTypeAccountDotted:
		return []string{p.account}, ctx.Err()
	case domain.ScopeTypeProjectDotted:
		return []string{p.project}, ctx.Err()
	default:
		return nil, kaname.ErrSourceUnconfirmed
	}
}

// captureBindings has already loaded every subject and checked the legacy
// first-row projection with resourceCapturedSubjects. Only the full set can
// establish that this is a grant to exactly one user.
func eligibleTargetProject(b domain.AccessBinding, role domain.Role) bool {
	if b.Scope != domain.ScopeAccount || b.ResourceType != "account" || b.ResourceID == "" || b.Status != domain.AccessBindingStatusActive ||
		b.RevokedAt != nil || b.DelegationID != "" || b.GrantedRelation != "" || b.GrantedByUserID == "" ||
		b.Target.AllInScope || len(b.Target.Resources) != 1 || b.Target.Resources[0].Type != domain.ScopeTypeProjectDotted ||
		!nativeQuestionToken(b.Target.Resources[0].ID) || b.Target.Resources[0].ID == "*" ||
		len(b.Subjects) != 1 || b.Subjects[0].Type != domain.SubjectTypeUser ||
		b.Subjects[0].ID == "" || b.Subjects[0].ID == "*" ||
		role.ID == "" || role.ID != b.RoleID || string(role.AccountID) != b.ResourceID ||
		role.Lifecycle.State != domain.RoleLifecycleDeclared || len(role.Rules) != 1 {
		return false
	}
	r := role.Rules[0]
	return r.Module == "iam" && slices.Equal(r.Resources, []string{"project"}) && slices.Equal(r.Verbs, []string{"get"}) &&
		len(r.Children) == 0 && !r.CreatedBySubject && len(r.MatchLabels) == 0 && len(r.MatchAccessLabels) == 0 &&
		(len(r.ResourceNames) == 0 || slices.Equal(r.ResourceNames, []string{b.Target.Resources[0].ID}))
}

// Match the persisted projection as well as the authored role. An apparently
// identical legacy or nested layout is not evidence for a narrower scan.
func targetProjectSelector(role domain.Role, rows []resourceSourceRow) (bool, error) {
	if len(rows) != 1 || len(role.Rules) != 1 {
		return false, nil
	}
	var stored struct {
		RoleID       domain.RoleID              `json:"role_id"`
		Live         bool                       `json:"live"`
		Arm          string                     `json:"arm"`
		Types        []string                   `json:"object_types"`
		Verbs        map[string][]string        `json:"verbs_by_type"`
		Names        []string                   `json:"resource_names"`
		Container    *string                    `json:"container_type"`
		Created      *bool                      `json:"created_by_subject"`
		Labels       map[string]json.RawMessage `json:"match_labels"`
		AccessLabels map[string]json.RawMessage `json:"match_access_labels"`
	}
	if err := json.Unmarshal(rows[0].value, &stored); err != nil {
		return false, err
	}
	arm := "anchor"
	if len(role.Rules[0].ResourceNames) != 0 {
		arm = "names"
	}
	return stored.RoleID == role.ID && stored.Live && stored.Arm == arm && stored.Container == nil &&
		stored.Created != nil && !*stored.Created && stored.Names != nil && slices.Equal(stored.Names, role.Rules[0].ResourceNames) &&
		slices.Equal(stored.Types, []string{domain.ScopeTypeProjectDotted}) && len(stored.Verbs) == 1 &&
		slices.Equal(stored.Verbs[domain.ScopeTypeProjectDotted], []string{"get"}) && stored.Labels != nil && len(stored.Labels) == 0 &&
		stored.AccessLabels != nil && len(stored.AccessLabels) == 0, nil
}

func (s *bindingSequenceCapture) findTargetProject(ctx context.Context, store *bindingSnapshotStore, b domain.AccessBinding, role domain.Role) (*bindingInventoryStore, error) {
	if !bindingHasExplicitProjectTarget(b) {
		return nil, nil
	}
	// Every explicit project target must observe an intact catalog in
	// both phases. A role requiring a full scan can change on the next
	// attempt and cannot substitute for evidence of a complete downgrade.
	installed, err := s.targetProjectInstalled(ctx, s.parents.tx)
	if err != nil {
		return nil, err
	}
	s.targetCatalogChecked, s.targetCatalogInstalled = true, installed
	if !installed || !eligibleTargetProject(b, role) {
		return nil, nil
	}
	src := s.parents.source
	// The materializing role has already been projected onto its stored
	// selectors. A separate capability rule can disappear from that view.
	// The SQL verifier requires one rule in the original definition too.
	rows := src.entries[resourceSourceKey{kind: resourceSourceRole, typ: "role", id: string(b.RoleID)}]
	if len(rows) != 1 {
		return nil, kaname.ErrSourceUnconfirmed
	}
	authored, err := resourceCapturedRole(rows[0].value)
	if err != nil {
		return nil, err
	}
	authored.Lifecycle = role.Lifecycle
	if !eligibleTargetProject(b, authored) {
		return nil, nil
	}
	selectors := src.entries[resourceSourceKey{kind: resourceSourceRoleSelectors, typ: "role", id: string(b.RoleID)}]
	ok, err := targetProjectSelector(authored, selectors)
	if err != nil || !ok {
		return nil, err
	}
	p := bindingTargetProject{account: b.ResourceID, project: b.Target.Resources[0].ID}
	inv, err := newBindingInventoryStore(store, s)
	if err != nil {
		return nil, err
	}
	if !p.covers(inv) {
		return nil, nil
	}

	// An unsuccessful probe must not add sources to the legacy compiler's
	// proposal. Keep its entire charge on the same attempt either way.
	candidate := *src
	candidate.entries = make(map[resourceSourceKey][]resourceSourceRow)
	confirmed, err := p.dependencies(ctx, &candidate, b)
	if err != nil || !confirmed {
		return nil, err
	}
	for k, v := range candidate.entries {
		src.entries[k] = v
	}
	s.targetProject = &p
	return inv, nil
}

func (s *bindingSequenceCapture) captureTargetProjectCoordinate(ctx context.Context, typ, id string, input reconcile.CapturedObjectDiff, commands []reconcile.BindingCommand, projectionReads int) error {
	if err := s.captureCoordinateSources(ctx, typ, id); err != nil {
		return err
	}
	// The carrier already paid for members and ledger, including absent
	// coordinates. The direct projection and ancestor lookups still ran.
	if err := s.parents.source.budget.Charge(0, projectionReads); err != nil {
		return err
	}
	return s.recordCoordinate(typ, id, input, commands, 0)
}

func (p bindingTargetProject) dependencies(ctx context.Context, src *resourceSourceCapture, b domain.AccessBinding) (bool, error) {
	if err := chargeNativePolicyBudget(src.budget, 1, 1); err != nil {
		return false, err
	}
	var active bool
	err := src.stageTX.QueryRow(ctx, `SELECT EXISTS(SELECT FROM kaname.active_account_ids WHERE account_id=$1)`, p.account).Scan(&active)
	if err != nil || !active {
		return false, err
	}
	subject := string(b.Subjects[0].ID)
	for _, c := range []reconcile.MemberCoord{
		{ObjectType: domain.ScopeTypeAccountDotted, ObjectID: p.account},
		{ObjectType: domain.ScopeTypeProjectDotted, ObjectID: p.project},
		{ObjectType: "iam.user", ObjectID: subject},
		{ObjectType: "iam.user", ObjectID: string(b.GrantedByUserID)},
	} {
		rows, err := src.read(ctx, src.stageTX, resourceSourceKey{kind: resourceSourceIAMObject, typ: c.ObjectType, id: c.ObjectID})
		if err != nil || len(rows) != 1 {
			return false, err
		}
		var obj struct {
			ID      string `json:"id"`
			Account string `json:"account_id"`
			Invite  string `json:"invite_status"`
		}
		if err = json.Unmarshal(rows[0].value, &obj); err != nil {
			return false, err
		}
		if obj.ID != c.ObjectID || (c.ObjectType == domain.ScopeTypeProjectDotted && obj.Account != p.account) ||
			(c.ObjectType == "iam.user" && c.ObjectID == subject && obj.Invite != "ACTIVE") {
			return false, nil
		}
	}
	rows, err := src.read(ctx, src.stageTX, resourceSourceKey{kind: resourceSourceUserMemberships, typ: "iam.user", id: subject})
	if err != nil {
		return false, err
	}
	for _, row := range rows {
		var m struct {
			User    string `json:"user_id"`
			Account string `json:"account_id"`
			State   string `json:"state"`
		}
		if err = json.Unmarshal(row.value, &m); err != nil {
			return false, err
		}
		if m.User == subject && m.Account == p.account && m.State == "ACTIVE" {
			return true, nil
		}
	}
	return false, nil
}
