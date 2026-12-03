// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"slices"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
)

func roleMutationPlatformProjectionKeys(id domain.RoleID) [3]resourceSourceKey {
	return [3]resourceSourceKey{
		{kind: resourceSourceRoleSelectors, typ: "role", id: string(id)},
		{kind: resourceSourceRoleFocalVerbs, typ: "iam.role", id: string(id)},
		{kind: resourceSourceRolePendingVerbs, typ: "role", id: string(id)},
	}
}

// The platform wildcard is relevant here through its fixed iam.role slice.
// It may have unrelated retired or unresolved catalog branches. The authored
// row, exact selector, per-type verbs and absence of pending projection were
// already compared under the same RC guards as the binding population.
func verifyRoleMutationPlatformProjection(source *resourceSourceCapture, bundle *granteffect.Bundle, role domain.Role) error {
	const focal = "iam.role"
	rule, ok := granteffect.PlatformRoleWildcard(role)
	if !ok {
		return kaname.ErrSourceUnconfirmed
	}
	keys := roleMutationPlatformProjectionKeys(role.ID)
	selectorRows, hasSelectors := source.entries[keys[0]]
	verbRows, hasVerbs := source.entries[keys[1]]
	pending, hasPending := source.entries[keys[2]]
	if !hasSelectors || !hasVerbs || !hasPending || len(pending) != 0 {
		return kaname.ErrSourceUnconfirmed
	}
	expected, err := bundle.Projection(role)
	if err != nil || len(expected.Selectors) != 1 {
		return kaname.ErrSourceUnconfirmed
	}
	wanted := expected.Selectors[0]
	if wanted.RuleFP != rule.Fingerprint() || wanted.Arm != domain.ArmAnchor || wanted.Container != nil ||
		!slices.Contains(wanted.ObjectTypes, focal) {
		return kaname.ErrSourceUnconfirmed
	}
	type selector struct {
		RoleID           domain.RoleID       `json:"role_id"`
		RuleFP           string              `json:"rule_fp"`
		Arm              string              `json:"arm"`
		ObjectTypes      []string            `json:"object_types"`
		ResourceNames    []string            `json:"resource_names"`
		Labels           domain.Labels       `json:"match_labels"`
		AccessLabels     domain.Labels       `json:"match_access_labels"`
		Grants           map[string][]string `json:"verbs_by_type"`
		Container        string              `json:"container_type"`
		CreatedBySubject bool                `json:"created_by_subject"`
	}
	selectors, err := resourceDecodeRows[selector](selectorRows)
	if err != nil {
		return err
	}
	found := false
	for _, row := range selectors {
		if !slices.Contains(row.ObjectTypes, focal) && row.Container != focal {
			continue
		}
		if found || row.RoleID != role.ID || row.RuleFP != wanted.RuleFP || row.Arm != "anchor" ||
			!slices.Contains(row.ObjectTypes, focal) || len(row.ResourceNames) != 0 || len(row.Labels) != 0 ||
			len(row.AccessLabels) != 0 || row.Container != "" || row.CreatedBySubject ||
			!roleMutationVerbsEqual(row.Grants[focal], wanted.Grants[focal]) {
			return kaname.ErrSourceUnconfirmed
		}
		found = true
	}
	if !found {
		return kaname.ErrSourceUnconfirmed
	}
	type verb struct {
		RoleID     domain.RoleID `json:"role_id"`
		ObjectType string        `json:"object_type"`
		Verb       string        `json:"verb"`
	}
	verbs, err := resourceDecodeRows[verb](verbRows)
	if err != nil {
		return err
	}
	actual := make([]string, 0, len(verbs))
	for _, v := range verbs {
		if v.RoleID != role.ID || v.ObjectType != focal {
			return kaname.ErrSourceUnconfirmed
		}
		actual = append(actual, v.Verb)
	}
	wantedVerbs := make([]string, 0, len(wanted.Grants[focal]))
	for _, v := range expected.Verbs {
		if v.ObjectType == focal {
			wantedVerbs = append(wantedVerbs, v.Verb)
		}
	}
	if !roleMutationVerbsEqual(actual, wantedVerbs) {
		return kaname.ErrSourceUnconfirmed
	}
	return nil
}

func roleMutationVerbsEqual(a, b []string) bool {
	a, b = slices.Clone(a), slices.Clone(b)
	slices.Sort(a)
	slices.Sort(b)
	return slices.Equal(a, b)
}
