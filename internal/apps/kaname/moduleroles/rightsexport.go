// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package moduleroles

// rightsexport.go — привязка порта `RightsExport` к экспортёру прав
// (задача продукта kacho#1998).
//
// # Почему привязка, а не вызов экспортёра прямо из применителя
//
// Экспортёру нужны две величины, которых у применителя нет и не должно быть:
// каталожный факт и записи каталога прав. Собирает их композиционный корень —
// он же и собирает эту привязку. Применитель говорит с ПОРТОМ, объявленным у
// него самого, и о каталоге не знает ничего.
//
// # Почему это не «адаптер» в каталоге адаптеров
//
// Здесь нет ни транспорта, ни хранилища: привязка чистая, состояния не держит и
// зовёт функцию соседнего пакета. Класть её в `repo/` либо `clients/` значило бы
// объявить инфраструктурой то, что ею не является.

import (
	"errors"
	"fmt"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/authzmap"
	"github.com/PRO-Robotech/kaname/internal/catalog"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/manifest"
	"github.com/PRO-Robotech/kaname/internal/manifest/roleexport"
)

// catalogRightsExport — производитель правил над каталогом прав.
type catalogRightsExport struct {
	facts   roleexport.VerbFacts
	actions []roleexport.Action
}

// ErrRightsExportIncomplete — производителя правил собрать не из чего.
//
// Отказ, а не пустой производитель: перечень, полный по НУЛЮ классов, полон
// тривиально, и поимённое право свелось бы к пустому набору классов — то есть
// молча. Отказать здесь дешевле, чем отличать потом «перечень неполон» от
// «сверять было нечем».
var ErrRightsExportIncomplete = errors.New(
	"moduleroles: производитель правил роли собран без каталога прав")

// NewRightsExport собирает производителя правил роли.
//
// Обе величины обязательны, и обе проверяются ЗДЕСЬ: собранный производитель
// либо годен, либо не существует, и третьего состояния — «есть, но отвечает
// ни о чём» — у него нет by construction.
func NewRightsExport(facts roleexport.VerbFacts, actions []roleexport.Action) (RightsExport, error) {
	if facts == nil {
		return nil, fmt.Errorf("%w: каталожный факт не подан", ErrRightsExportIncomplete)
	}
	if len(actions) == 0 {
		return nil, fmt.Errorf("%w: привязано ноль действий каталога прав — полноту "+
			"поимённого перечня считать нечем", ErrRightsExportIncomplete)
	}
	return catalogRightsExport{facts: facts, actions: actions}, nil
}

// ExportRoleRules — правила ролей манифеста ПОСЛЕ проверки полноты поимённых
// перечней. Роль, чей перечень не полон, в результат не попадает целиком.
func (e catalogRightsExport) ExportRoleRules(m *manifest.Manifest) (map[string][]domain.Rule, []error) {
	rules, faults, _ := roleexport.ExportRoleRules(e.facts, m, e.actions)
	return rules, faults
}

// BuildCatalogRightsExport собирает ПРОИЗВОДИТЕЛЯ правил роли над живым каталогом
// и встроенным каталогом прав.
//
// # Почему обе величины берутся у уже прочитанного, а не читаются заново
//
// Каталожный факт строится из строк, которые прочитал страж паритета; записи
// каталога прав — из реестра, который процесс и так загружает для порога acr и
// для подробностей отказа. Своего чтения ни у одной из двух здесь нет: второе
// место об одном предмете разошлось бы с первым молча, и разошлось бы именно
// там, где расхождение не видно — на исправном входе оба ответили бы «годно».
//
// # Записи, не приводящиеся к действию модуля, — НЕ отказ, и это сказано числом
//
// Каталог прав платформы несёт записи, чей полный путь к форме
// `<владелец>.cloud.<модуль>.v1.<Служба>/<Глагол>` не приводится вовсе. Они законны и
// к правам модуля отношения не имеют. Ронять на них пуск значило бы требовать от
// каталога прав формы, которой он никогда не обещал; молчать о них — потерять
// признак того, что приведение вдруг перестало работать целиком. Поэтому их
// число ВОЗВРАЩАЕТСЯ и печатается рядом с числом приведённых.
func BuildCatalogRightsExport(live catalog.Rows, reg *seed.PermissionRegistry) (
	rights RightsExport, actions, unattributed int, err error,
) {
	// Снятая половина сюда НЕ подаётся, и это решение, а не пропуск: права роли
	// считаются по ЖИВЫМ строкам, снятый ресурс прав не даёт. Перечень снятого у
	// такого факта пуст, и читать его здесь некому — читает его только витрина
	// разрешений, а она берёт факт у снимка, получающего обе половины.
	facts, ferr := catalog.NewFacts(catalog.Halves{Live: live})
	if ferr != nil {
		return nil, 0, 0, fmt.Errorf("каталожный факт для правил роли: %w", ferr)
	}
	if reg == nil {
		return nil, 0, 0, errors.New("каталог прав не подан: полноту поимённого перечня " +
			"права роли считать нечем, и перечень, полный по НУЛЮ классов, полон тривиально")
	}

	entries, err := RoleCatalogEntries(reg.All())
	if err != nil {
		return nil, 0, 0, err
	}
	attributed, faults := roleexport.Attribute(entries)

	x, xerr := NewRightsExport(facts, attributed)
	if xerr != nil {
		return nil, len(attributed), len(faults), fmt.Errorf("производитель правил роли: %w", xerr)
	}
	return x, len(attributed), len(faults), nil
}

// RoleCatalogEntries describes the access a role can actually confer.
// A scope-filtered operation list checks v_list inside Kaname for the
// caller's own rows. The independent all-authors grant is never a role
// permission. Keep the wire catalog, other scope-filtered RPCs and the
// role exporter's ordinary coverage rules unchanged.
func RoleCatalogEntries(rows []seed.PermissionEntry) ([]roleexport.CatalogEntry, error) {
	lists := shared.OperationListTargets()
	seen := make(map[string]bool, len(lists))
	entries := make([]roleexport.CatalogEntry, 0, len(rows))
	for _, r := range rows {
		e := roleexport.CatalogEntry{FQN: r.FQN, RequiredRelation: r.RequiredRelation, ScopeObjectType: r.ScopeExtractor.ObjectType}
		if kind, ok := lists["/"+r.FQN]; ok {
			object, known := authzmap.FGAObjectType(kind)
			if seen[r.FQN] || !known || object == "" || !r.ScopeFiltered || r.RequiredACRMin != "1" ||
				r.RequiredRelation != "" || r.ScopeExtractor.ObjectType != "" || r.ScopeExtractor.FromRequestField != "" ||
				r.Permission == "" || r.Permission == "<exempt>" || r.ExemptReason != "" {
				return nil, fmt.Errorf("invalid ordinary operation list contract for %s", r.FQN)
			}
			e.RequiredRelation, e.ScopeObjectType = "v_list", object
			seen[r.FQN] = true
		}
		entries = append(entries, e)
	}
	if len(seen) != len(lists) {
		return nil, fmt.Errorf("incomplete operation list catalog: %d of %d", len(seen), len(lists))
	}
	return entries, nil
}
