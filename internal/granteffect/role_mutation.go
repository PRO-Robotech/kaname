// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package granteffect

import (
	"errors"
	"maps"

	"github.com/PRO-Robotech/kaname/internal/domain"
)

// RoleSelectorMutation binds the two images of the role as a selectable
// object. The writer supplies the held population and scope of each binding
// and separately authorizes changes to the protected map. A nil OLD requires
// proof that the role was absent.
type RoleSelectorMutation struct {
	bundle    *Bundle
	old, next MetadataObject
	create    bool
}

func (b *Bundle) PrepareRoleSelectorMutation(old *domain.Role, next domain.Role) (*RoleSelectorMutation, error) {
	if err := b.Validate(); err != nil {
		return nil, err
	}
	if !metadataRoleID.MatchString(string(next.ID)) || next.IsSystem ||
		next.ClusterID != "" || (next.AccountID == "") == (next.ProjectID == "") ||
		next.Labels.Validate() != nil || next.AccessLabels.Validate() != nil {
		return nil, errors.New("invalid custom role mutation image")
	}
	if next.AccountID != "" && domain.ScopeAccount.ValidateAgainst("account", string(next.AccountID)) != nil ||
		next.ProjectID != "" && domain.ScopeProject.ValidateAgainst("project", string(next.ProjectID)) != nil {
		return nil, errors.New("invalid role definition tier")
	}
	model, ok := b.compiler.facts.FGAObjectType("iam.role")
	if !ok || model != "iam_role" {
		return nil, errors.New("role catalog and model disagree")
	}
	image := func(r domain.Role) MetadataObject {
		return MetadataObject{Type: model, ID: string(r.ID), CatalogType: "iam.role", roleMutation: true, Labels: maps.Clone(r.Labels), AccessLabels: maps.Clone(r.AccessLabels)}
	}
	result := &RoleSelectorMutation{bundle: b, next: image(next), create: old == nil}
	if old == nil {
		if next.OwnerModule != "" {
			return nil, errors.New("custom role creation cannot set module ownership")
		}
		return result, nil
	}
	if old.ID != next.ID || old.AccountID != next.AccountID || old.ProjectID != next.ProjectID ||
		old.IsSystem != next.IsSystem || old.OwnerModule != next.OwnerModule || old.ClusterID != next.ClusterID ||
		old.Labels.Validate() != nil || old.AccessLabels.Validate() != nil {
		return nil, errors.New("role mutation changed an immutable coordinate")
	}
	result.old = image(*old)
	return result, nil
}

// PlatformRoleWildcard identifies the authored platform anchor whose scoped
// projection can be verified for this one catalog type. It proves no effect
// by itself. The writer must also verify the stored selector and verbs.
func PlatformRoleWildcard(role domain.Role) (domain.Rule, bool) {
	if !role.IsSystem || role.OwnerModule != "" || len(role.Rules) != 1 {
		return domain.Rule{}, false
	}
	r := role.Rules[0]
	return r, r.Module == "*" && len(r.Resources) == 1 && r.Resources[0] == "*" &&
		r.Arm() == domain.ArmAnchor && len(r.Children) == 0 && !r.CreatedBySubject
}

// LabelsMayChange reports when either role metadata map changes selection.
func (m *RoleSelectorMutation) LabelsMayChange(role domain.Role) bool {
	if m.create {
		return true
	}
	matches := func(labels domain.Labels, wanted map[string]string) bool {
		for key, value := range wanted {
			if got, present := labels[domain.LabelKey(key)]; !present || got != domain.LabelVal(value) {
				return false
			}
		}
		return true
	}
	changes := func(labels, protected map[string]string) bool {
		return matches(m.old.Labels, labels) != matches(m.next.Labels, labels) ||
			matches(m.old.AccessLabels, protected) != matches(m.next.AccessLabels, protected)
	}
	for _, rule := range role.Rules {
		if changes(rule.MatchLabels, rule.MatchAccessLabels) {
			return true
		}
		for _, child := range rule.Children {
			if changes(child.MatchLabels, child.MatchAccessLabels) {
				return true
			}
		}
	}
	return false
}

// Binding computes effects of selectors on the role object. Both the holder's
// rules and the selected object's labels may change in the same UPDATE.
// For creation, the caller separately checks structural/ancestor grants of
// the new parent pointer. The OLD selector set for the missing object is empty.
func (m *RoleSelectorMutation) Binding(before Binding, nextRole domain.Role, nextCapabilityVersion int) MetadataDelta {
	if m == nil || m.bundle == nil {
		return MetadataDelta{}
	}
	b := m.bundle
	if before.Role.ID == "" || before.Role.ID != nextRole.ID || len(before.Subjects) == 0 ||
		before.Role.IsSystem != nextRole.IsSystem || before.Role.OwnerModule != nextRole.OwnerModule ||
		before.Role.ClusterID != nextRole.ClusterID || before.Role.AccountID != nextRole.AccountID || before.Role.ProjectID != nextRole.ProjectID {
		failed := Set{identity: b.Identity(), obligations: []Obligation{{Code: "role_mutation_input", Detail: "same held carrier role and complete subjects required"}}}
		return MetadataDelta{Before: failed, After: failed}
	}
	after := before
	after.Role, after.CapabilityVersion = nextRole, nextCapabilityVersion
	if m.create {
		// The role did not exist even when the selector has no label predicate.
		delta := b.compiler.compileMetadataImages(after, after, m.next, m.next)
		return MetadataDelta{Before: Set{identity: b.Identity()}, After: delta.After}
	}
	return b.compiler.compileMetadataImages(before, after, m.old, m.next)
}
