// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package service

import (
	"context"
	"strings"

	"github.com/PRO-Robotech/kaname/internal/authzmap"
	"github.com/PRO-Robotech/kaname/internal/authzsnapshot"
	"github.com/PRO-Robotech/kaname/internal/catalog"
	"github.com/PRO-Robotech/kaname/internal/domain"
)

// catalogFacts — факты закреплённой ревизии запроса. Без закрепления сохраняет
// прежний источник каталога; nil, когда каталог не провязан.
func (s *AuthorizeService) catalogFacts(ctx context.Context) *catalog.Facts {
	if snapshot, ok := authzsnapshot.FromContext(ctx); ok {
		return snapshot.Facts
	}
	if s.catalog == nil {
		return nil
	}
	return s.catalog.Facts()
}

// moduleVerbRelation resolves the exact named action to a per-object relation.
// A live catalog key takes precedence over declared permission aliases. An alias
// is specific to the action and must still name the same resource type in facts.
func (s *AuthorizeService) moduleVerbRelation(facts *catalog.Facts, action, objectType string) string {
	cut := strings.LastIndexByte(action, '.')
	if facts == nil || cut <= 0 {
		return ""
	}
	dotted, verb := action[:cut], domain.NormalizeVerb(action[cut+1:])
	if _, _, ok := authzmap.SplitObjectType(dotted); !ok || verb == "" {
		return ""
	}
	liveType, live := facts.FGAObjectType(dotted)
	if !live {
		alias, declared := s.permissionActionAliases[dotted+"."+verb]
		if facts.IsRetiredResource(dotted) || !declared || alias.ObjectType != objectType {
			return ""
		}
		dotted = alias.CatalogKey
		liveType, live = facts.FGAObjectType(dotted)
	}
	if live && liveType == objectType && facts.HasObjectVerb(dotted, verb) {
		return authzmap.VerbRelationPrefix + verb
	}
	return ""
}
