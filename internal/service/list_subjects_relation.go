// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package service

import (
	"strings"

	"github.com/PRO-Robotech/kaname/internal/catalog"
	"github.com/PRO-Robotech/kaname/internal/domain"
)

// ListSubjectsActionTarget is the canonical catalog coordinate for a declared
// permission action. The catalog key and object type must both match the live
// request facts before the service can use the alias.
type ListSubjectsActionTarget struct {
	CatalogKey string
	ObjectType string
}

func (s *AuthorizeService) listSubjectsRelation(facts *catalog.Facts, action, objectType string) string {
	if relation := s.moduleVerbRelation(facts, action, objectType); relation != "" {
		return relation
	}
	cut := strings.LastIndexByte(action, '.')
	if cut <= 0 {
		return ""
	}
	resource, suffix := action[:cut], action[cut+1:]
	var exact, retired bool
	if facts != nil {
		wantType, known := facts.FGAObjectType(resource)
		if known && wantType != objectType {
			return ""
		}
		exact = known
		retired = !known && facts.IsRetiredResource(resource)
	}

	relation := strings.ToLower(suffix)
	switch relation {
	case "viewer", "editor", "admin":
		if exact {
			return relation
		}
		// Structural IAM anchors have tier relations independently of verbs.
		if wantType, known := domain.ScopeTypeFromDotted(resource); known && wantType == objectType {
			return relation
		}
	case "ssh", "console":
		if objectType != "compute_instance" || (resource != "compute.instance" && resource != "compute.instances") {
			return ""
		}
		if exact {
			return relation
		}
		if facts != nil && !retired && resource == "compute.instances" {
			if wantType, live := facts.FGAObjectType("compute.instance"); live && wantType == objectType {
				return relation
			}
		}
	}
	return ""
}
