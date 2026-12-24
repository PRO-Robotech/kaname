// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package domain

import "fmt"

// NormalizeBindingScopeCoordinate gives the dotted scope pair precedence over
// the legacy pair and returns the bare kind used for binding reads.
func NormalizeBindingScopeCoordinate(scopeType, scopeID, legacyType, legacyID string) (string, string, error) {
	if scopeType == "" {
		return legacyType, legacyID, nil
	}
	kind, ok := ScopeTypeFromDotted(scopeType)
	if !ok {
		return "", "", fmt.Errorf("Illegal argument scopeType %q", scopeType)
	}
	return kind, scopeID, nil
}
