// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package domain

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestRolePreviewUsesObservedSegments(t *testing.T) {
	perType := map[string][]string{
		"probe.widgets":       {"get", "list", "update", "delete"},
		"probe.spare":         {"list"},
		"registry.registries": {"create", "get"},
	}
	lookup := WithCommonFallback(func(module, resource string) ([]string, bool) {
		verbs, ok := perType[(RoleRuleRef{Module: module, Resource: resource}).Dotted()]
		return verbs, ok
	}, []string{"get", "list"})

	for _, test := range []struct {
		name       string
		rules      Rules
		unresolved []RoleSegment
		want       []string
	}{
		{
			name: "explicit verb is filtered per resource and verb",
			rules: Rules{{
				Module: "probe", Resources: []string{"widgets", "spare"}, Verbs: []string{"get", "list", "update"},
			}},
			unresolved: []RoleSegment{
				{ObjectType: "probe.widgets", Verb: "get"},
				{ObjectType: "probe.spare", Verb: "get"},
				{ObjectType: "probe.widgets", Verb: "update"},
				{ObjectType: "probe.spare", Verb: "update"},
			},
			want: []string{"list"},
		},
		{
			name: "wildcard ignores resource with withdrawn anchor",
			rules: Rules{{
				Module: "probe", Resources: []string{"widgets", "spare"}, Verbs: []string{"*"},
			}},
			unresolved: []RoleSegment{{ObjectType: "probe.widgets"}},
			want:       []string{"list"},
		},
		{
			name: "tier action on a live type",
			rules: Rules{{
				Module: "probe", Resources: []string{"spare"}, Verbs: []string{"create", "list"},
			}},
			unresolved: []RoleSegment{{ObjectType: "probe.spare", Verb: "create"}},
			want:       []string{"list", "create"},
		},
		{
			name: "object-level action in a tier class still needs its segment",
			rules: Rules{{
				Module: "registry", Resources: []string{"registries"}, Verbs: []string{"create", "get"},
			}},
			unresolved: []RoleSegment{{ObjectType: "registry.registries", Verb: "create"}},
			want:       []string{"get"},
		},
		{
			name: "retired type has no tier exception",
			rules: Rules{{
				Module: "probe", Resources: []string{"retired"}, Verbs: []string{"create"},
			}},
			unresolved: []RoleSegment{{ObjectType: "probe.retired", Verb: "create"}},
			want:       []string{},
		},
		{
			name: "unaddressed rules still use the common vocabulary",
			rules: Rules{
				{Module: "*", Resources: []string{"*"}, Verbs: []string{"update"}},
				{Module: "*", Resources: []string{"*"}, Verbs: []string{"*"}},
			},
			want: []string{"get", "list", "update"},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			role := Role{Rules: test.rules, TypeVerbs: lookup}
			role.SetPreviewSegments(test.unresolved, []string{"create"})
			require.True(t, role.HasPreviewSegments())
			require.Equal(t, test.want, role.AuthoredVerbs(role.TypeVerbs))
			require.Equal(t, test.want, role.EffectiveVerbs(role.TypeVerbs))
			require.Empty(t, role.VerbNotes(role.TypeVerbs))
		})
	}
}
