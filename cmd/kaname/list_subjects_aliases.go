// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"maps"
	"strings"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/PRO-Robotech/kaname/internal/authzmap"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/manifest/roleexport"
	"github.com/PRO-Robotech/kaname/internal/service"
)

// buildListSubjectsAliases joins the annotated permission action to its
// canonical resource by RPC FQN. A permission with a canonical resource
// prefix already has its own catalog coordinate, including where several
// resources share one RPC service.
func buildListSubjectsAliases(rows []seed.PermissionEntry) map[string]service.ListSubjectsActionTarget {
	entries := make([]roleexport.CatalogEntry, 0, len(rows))
	for _, row := range rows {
		entries = append(entries, roleexport.CatalogEntry{FQN: row.FQN})
	}
	attributed, _ := roleexport.Attribute(entries)
	byFQN := make(map[string]roleexport.Action, len(attributed))
	for _, action := range attributed {
		byFQN[action.FQN] = action
	}

	aliases := make(map[string]service.ListSubjectsActionTarget)
	for _, row := range rows {
		cut := strings.LastIndexByte(row.Permission, '.')
		if cut <= 0 {
			continue
		}
		resource, verb := row.Permission[:cut], domain.NormalizeVerb(row.Permission[cut+1:])
		module, _, ok := authzmap.SplitObjectType(resource)
		if !ok || verb == "" {
			continue
		}
		if _, canonical := authzmap.FGAObjectType(resource); canonical {
			continue
		}
		if _, anchor := domain.ScopeTypeFromDotted(resource); anchor {
			continue
		}
		target := service.ListSubjectsActionTarget{}
		if action, attributed := byFQN[row.FQN]; attributed && action.Module == module {
			canonicalKey := action.Module + "." + action.Resource
			if objectType, known := authzmap.FGAObjectType(canonicalKey); known {
				target = service.ListSubjectsActionTarget{CatalogKey: canonicalKey, ObjectType: objectType}
			}
		}
		key := resource + "." + verb
		if prior, seen := aliases[key]; seen && prior != target {
			// Agreeing declarations share a target; uncertainty blocks the alias.
			target = service.ListSubjectsActionTarget{}
		}
		aliases[key] = target
	}
	maps.DeleteFunc(aliases, func(_ string, target service.ListSubjectsActionTarget) bool {
		return target.ObjectType == ""
	})
	return aliases
}
