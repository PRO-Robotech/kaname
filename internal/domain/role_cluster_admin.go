// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package domain

// HasAnchorRule reports whether any rule in the set uses the ARM_ANCHOR selector
// (selector=all: neither resource_names nor match_labels). An ARM_ANCHOR rule
// materializes over ALL instances under scope — on a GLOBAL (cluster) scope that
// is the cluster-wide per-object set Q-2/A-05 forbids for ordinary roles.
func (rs Rules) HasAnchorRule() bool {
	for _, r := range rs {
		if r.Arm() == ArmAnchor {
			return true
		}
	}
	return false
}

// containsWildcard reports whether the list contains the `*` element.
func containsWildcard(list []string) bool {
	for _, e := range list {
		if e == wildcard {
			return true
		}
	}
	return false
}
