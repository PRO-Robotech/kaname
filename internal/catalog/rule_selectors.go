// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package catalog

import (
	"sort"

	"github.com/PRO-Robotech/kaname/internal/authzmap"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/hierarchy"
	"github.com/PRO-Robotech/kaname/internal/registrationpolicy"
)

// buildMaterializableTypes раскрывает подстановки по живым строкам снимка.
// У известных типов сохраняется прежний допуск: наличие строки каталога само
// по себе не делает служебный тип материализуемым. Новые типы участвуют, когда
// живой каталог объявляет хотя бы один собственный глагол объекта.
func (f *Facts) buildMaterializableTypes() []string {
	static := make(map[string]bool)
	for _, dotted := range domain.AllMaterializableTypes() {
		static[dotted] = true
	}
	seen := make(map[string]bool)
	var out []string
	for _, resource := range f.resources {
		dotted := resource.Module + "." + resource.Resource
		if seen[dotted] || domain.IsRetiredType(dotted) {
			continue
		}
		if !static[dotted] {
			if _, known := authzmap.FGAObjectType(dotted); known || len(f.verbsByFGAType[resource.ObjectType]) == 0 {
				continue
			}
		}
		seen[dotted] = true
		out = append(out, dotted)
	}
	sort.Strings(out)
	return out
}

func (f *Facts) materializableTypes() []string {
	if f == nil {
		return nil
	}
	return f.materializableDotted
}

// SupportsAccessLabelSelector reports the declared feed of a newly registered
// external type in this live catalog snapshot.
func (f *Facts) SupportsAccessLabelSelector(module, resource string) bool {
	return f != nil && f.externalAccessLabelResources[module+"."+resource]
}

// AccessLabelResource carries the declared model type and parents used to
// decide whether a resource can be selected by its protected labels.
type AccessLabelResource struct {
	Module, Resource, ModelType string
	ParentTypes, ParentNames    []string
}

// ExternalAccessLabelResources adds only new project-bound mirror types to the
// protected-selector feed. The live catalog or manifest supplies its admitted
// per-object actions. A same-module container can provide the project path.
func ExternalAccessLabelResources(resources []AccessLabelResource, materializable func(module, resource string) bool) map[string]bool {
	candidates := make(map[string]bool)
	for _, resource := range resources {
		dotted := resource.Module + "." + resource.Resource
		_, builtIn := authzmap.FGAObjectType(dotted)
		if resource.Module != "iam" && !builtIn && !domain.IsRetiredType(dotted) &&
			materializable(resource.Module, resource.Resource) {
			candidates[dotted] = true
		}
	}
	if len(candidates) == 0 {
		return nil
	}

	type coordinate struct{ module, objectType string }
	project := coordinate{objectType: "project"}
	children := make(map[coordinate][]AccessLabelResource)
	for _, resource := range resources {
		if resource.Module == "" || resource.Module == "iam" || len(resource.ParentTypes) != len(resource.ParentNames) {
			continue
		}
		for i, parentType := range resource.ParentTypes {
			if !registrationpolicy.CanRegisterParent(resource.Module, parentType,
				resource.ParentNames[i], resource.ModelType) {
				continue
			}
			parent := coordinate{resource.Module, parentType}
			if parentType == project.objectType {
				parent = project
			}
			children[parent] = append(children[parent], resource)
		}
	}

	depth := map[coordinate]int{project: 0}
	queue := []coordinate{project}
	out := make(map[string]bool, len(candidates))
	for i := 0; i < len(queue); i++ {
		nextDepth := depth[queue[i]] + 1
		// The stored path has an account link beyond the project.
		if nextDepth >= hierarchy.MaxStoredParentLinks {
			continue
		}
		for _, resource := range children[queue[i]] {
			child := coordinate{resource.Module, resource.ModelType}
			if _, reachable := depth[child]; !reachable {
				depth[child] = nextDepth
				queue = append(queue, child)
			}
			dotted := resource.Module + "." + resource.Resource
			if candidates[dotted] {
				out[dotted] = true
			}
		}
	}
	return out
}

// MaterializingSelectors строит индекс роли с подстановками по этому снимку.
// Явные типы, отпечатки, ветви и контейнеры сохраняются; Grants заполняет
// GrantSelectors, который также отсекает глаголы снятых и неизвестных типов.
func (f *Facts) MaterializingSelectors(rules domain.Rules) []domain.RuleSelector {
	return rules.MaterializingSelectorsForTypes(f.materializableTypes())
}

// MaterializingSelectorsInScope строит селекторы выдачи в её текущей области.
// На cluster и неизвестной области подстановки не материализуются по объектам.
func (f *Facts) MaterializingSelectorsInScope(rules domain.Rules, scope domain.Scope) []domain.RuleSelector {
	return rules.MaterializingSelectorsInScopeForTypes(scope, f.materializableTypes())
}

// MaterializedTypeProjection даёт анализу тот же источник типов, что индексам
// роли и выдачи. Признак авторской подстановки не теряется при пустом результате.
func (f *Facts) MaterializedTypeProjection(rule domain.Rule, scope domain.Scope) domain.RuleTypeProjection {
	return rule.MaterializedTypeProjectionForTypes(scope, f.materializableTypes())
}

// RegrainSelectors сохраняет legacy и ordinary FP для обновления уже
// существующих строк. Отбор сохранённых FP и пересечение с их типами остаются
// обязанностью писателя; этот расчёт не создаёт meta права или снятые строки.
func (f *Facts) RegrainSelectors(rules domain.Rules) []domain.RuleSelector {
	return domain.RegrainSelectorsForTypes(rules, f.materializableTypes())
}
