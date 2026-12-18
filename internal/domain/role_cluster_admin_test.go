// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package domain

import "testing"

func TestRules_HasAnchorRule(t *testing.T) {
	tests := []struct {
		name  string
		rules Rules
		want  bool
	}{
		{
			name:  "single anchor rule (selector all)",
			rules: Rules{{Module: "vpc", Resources: []string{"network"}, Verbs: []string{"get"}}},
			want:  true,
		},
		{
			name:  "names-only rule (no anchor)",
			rules: Rules{{Module: "vpc", Resources: []string{"network"}, Verbs: []string{"get"}, ResourceNames: []string{"net1"}}},
			want:  false,
		},
		{
			name:  "labels-only rule (no anchor)",
			rules: Rules{{Module: "vpc", Resources: []string{"network"}, Verbs: []string{"get"}, MatchLabels: map[string]string{"env": "prod"}}},
			want:  false,
		},
		{
			name: "mixed: names + anchor → has anchor",
			rules: Rules{
				{Module: "vpc", Resources: []string{"network"}, Verbs: []string{"get"}, ResourceNames: []string{"net1"}},
				{Module: "compute", Resources: []string{"instance"}, Verbs: []string{"get"}},
			},
			want: true,
		},
		{
			name:  "superuser *.*.* is an anchor rule",
			rules: Rules{{Module: "*", Resources: []string{"*"}, Verbs: []string{"*"}}},
			want:  true,
		},
		{
			name:  "empty rules",
			rules: nil,
			want:  false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.rules.HasAnchorRule(); got != tt.want {
				t.Fatalf("HasAnchorRule() = %v, want %v", got, tt.want)
			}
		})
	}
}
