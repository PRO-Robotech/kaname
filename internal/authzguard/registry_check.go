// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package authzguard

import (
	"strings"

	"github.com/PRO-Robotech/kaname/internal/moduleidentity"
)

// RegistryTarget — координаты для проверки в базе. Пустой RepositoryID означает сам реестр.
type RegistryTarget struct {
	RegistryID   string
	RepositoryID string
}

// RegistryCheckTarget отсеивает посторонние типы и чужой реестр до обращения к базе.
// Принадлежность репозитория подтверждает только прямое ребро на снимке решения.
func RegistryCheckTarget(id moduleidentity.Identity, object string) (RegistryTarget, bool) {
	if id.Profile != moduleidentity.ProfileRegistryCheck || id.RegistryID == "" || id.Issuer == "" {
		return RegistryTarget{}, false
	}
	typ, key, _ := strings.Cut(object, ":")
	if key == "" || strings.ContainsAny(key, " \t\r\n#:") {
		return RegistryTarget{}, false
	}
	switch typ {
	case "registry_registry":
		if key == id.RegistryID {
			return RegistryTarget{RegistryID: id.RegistryID}, true
		}
	case "registry_repository":
		return RegistryTarget{RegistryID: id.RegistryID, RepositoryID: key}, true
	}
	return RegistryTarget{}, false
}
