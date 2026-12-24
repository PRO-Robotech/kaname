// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"strings"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/service"
)

// ObjectAccount projects the canonical owner already loaded for OwnDoor.
func (r primaryDecisionReader) ObjectAccount(object string) domain.AccountID {
	kind, id, ok := strings.Cut(object, ":")
	if !ok {
		return ""
	}
	scope := r.TargetScope(service.ResourceRef{Type: kind, ID: id})
	if !scope.Active || scope.Kind != service.TargetScopeAccount {
		return ""
	}
	return scope.AccountID
}
