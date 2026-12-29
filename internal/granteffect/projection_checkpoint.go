// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package granteffect

import (
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"sort"

	"github.com/PRO-Robotech/kaname/internal/catalog"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/grantcapability"
)

// ProjectionCheckpoint описывает вычисление проекции, а не её присутствие в БД.
// RelevantCatalogID не зависит от постороннего модуля. Нулевое значение не proof.
type ProjectionCheckpoint struct{ AuthoredID, RelevantCatalogID, ProjectionID, ModelID, ProjectorVersion string }
type RoleProjection struct {
	Checkpoint   ProjectionCheckpoint
	Modules      []string
	Catalog      catalog.Halves
	Selectors    []domain.RuleSelector
	Verbs        []domain.RoleVerb
	Capabilities []domain.GrantCapabilityRule
}

// projectionCatalog принадлежит Bundle. После построения обе половины
// каталога и связи между модулями доступны только для чтения.
type projectionCatalog struct {
	halves       catalog.Halves
	dependencies map[string][]string
}

func newProjectionCatalog(halves catalog.Halves) *projectionCatalog {
	owners := make(map[string]string, len(halves.Live.Resources)+len(halves.Retired.Resources))
	// Сохраняем порядок назначения владельца из канонического каталога:
	// снятая строка с тем же типом обрабатывается после живой.
	for _, rows := range []catalog.Rows{halves.Live, halves.Retired} {
		for _, row := range rows.Resources {
			owners[row.ObjectType] = row.Module
		}
	}

	dependencies := make(map[string][]string)
	add := func(module, typ string) {
		if owner := owners[typ]; owner != "" && owner != module {
			dependencies[module] = append(dependencies[module], owner)
		}
	}
	// Родители релевантны в обеих половинах, контейнерные действия — в живой.
	for _, rows := range []catalog.Rows{halves.Live, halves.Retired} {
		for _, row := range rows.Resources {
			for _, parent := range row.ParentTypes {
				add(row.Module, parent)
			}
		}
	}
	for _, verb := range halves.Live.Verbs {
		add(verb.Module, verb.ContainerParent)
	}
	for module, deps := range dependencies {
		slices.Sort(deps)
		dependencies[module] = slices.Compact(deps)
	}
	return &projectionCatalog{halves: halves, dependencies: dependencies}
}

func (c *projectionCatalog) relevantModules(rules domain.Rules) (map[string]bool, []string) {
	modules := make(map[string]bool)
	names := []string{}
	add := func(module string) {
		if !modules[module] {
			modules[module] = true
			names = append(names, module)
		}
	}
	for _, rule := range rules {
		if rule.Module == "*" {
			for _, module := range c.halves.Live.Modules {
				add(module)
			}
		} else {
			add(rule.Module)
		}
	}
	for i := 0; i < len(names); i++ {
		for _, dependency := range c.dependencies[names[i]] {
			add(dependency)
		}
	}
	return modules, names
}

func projectionCatalogRows(in catalog.Rows, modules map[string]bool) catalog.Rows {
	var out catalog.Rows
	for _, m := range in.Modules {
		if modules[m] {
			out.Modules = append(out.Modules, m)
		}
	}
	for _, row := range in.Resources {
		if modules[row.Module] {
			row.ParentTypes = slices.Clone(row.ParentTypes)
			row.ParentNames = slices.Clone(row.ParentNames)
			row.Writes = slices.Clone(row.Writes)
			if row.ChildRegistration != nil {
				rule := *row.ChildRegistration
				row.ChildRegistration = &rule
			}
			out.Resources = append(out.Resources, row)
		}
	}
	for _, verb := range in.Verbs {
		if modules[verb.Module] {
			out.Verbs = append(out.Verbs, verb)
		}
	}
	return out
}

// Projection использует тот же Facts и scope-agnostic primitive, что producer
// role_rule_selectors. Возвращаемые карты/срезы принадлежат этому вызову.
func (b *Bundle) Projection(role domain.Role) (RoleProjection, error) {
	if err := b.Validate(); err != nil {
		return RoleProjection{}, err
	}
	if b.projection == nil {
		return RoleProjection{}, ErrInvalidBundle
	}
	// Только authored semantics: TypeVerbs — read-only callback, не вход
	// checkpoint. DTO одновременно ограничивает и глубоко копирует правила.
	type authoredRole struct {
		Rules       domain.Rules
		Permissions domain.Permissions
		IsSystem    bool
		OwnerModule string
	}
	raw, err := json.Marshal(authoredRole{role.Rules, role.Permissions, role.IsSystem, role.OwnerModule})
	if err != nil || len(raw) > MaxInputBytes {
		return RoleProjection{}, fmt.Errorf("projection input limit")
	}
	var r authoredRole
	if err = json.Unmarshal(raw, &r); err != nil {
		return RoleProjection{}, err
	}
	policy := domain.PolicyOfRole(r.IsSystem, r.OwnerModule)
	if err = r.Rules.Validate(policy, b.compiler.facts); err != nil {
		return RoleProjection{}, err
	}
	ordinary, caps, err := domain.SplitGrantCapabilityRules(r.Rules)
	if err != nil {
		return RoleProjection{}, err
	}
	for _, cap := range caps {
		switch cap.Kind {
		case domain.GrantCapabilityCreateBinding, domain.GrantCapabilityBindRole:
		case domain.GrantCapabilityApplyAccessLabel:
			// Строка каталога сама по себе не доказывает точный native-план.
			if err := b.GrantCapabilityPlan(grantcapability.AccessLabelObjectType, grantcapability.ApplyAccessLabelRelation); err != nil {
				return RoleProjection{}, err
			}
		default:
			return RoleProjection{}, fmt.Errorf("grant catalog axis unavailable")
		}
		ref, _ := cap.Kind.RuleRef()
		if !b.compiler.facts.GrantVerb(ref.Module+"."+ref.Resource, ref.Verb) {
			return RoleProjection{}, fmt.Errorf("grant catalog axis unavailable")
		}
	}
	selectors := b.compiler.facts.GrantSelectors(b.compiler.facts.MaterializingSelectors(ordinary), policy)
	verbs := b.compiler.facts.RoleVerbsFromSelectors(selectors, policy)
	projectionInput := b.projection
	modules, names := projectionInput.relevantModules(r.Rules)
	relevant := catalog.Halves{
		Live:    projectionCatalogRows(projectionInput.halves.Live, modules),
		Retired: projectionCatalogRows(projectionInput.halves.Retired, modules),
	}
	canonical, err := catalog.CanonicalJSON(relevant)
	if err != nil {
		return RoleProjection{}, err
	}
	authored, err := json.Marshal(struct {
		Rules       domain.Rules
		Permissions domain.Permissions
		System      bool
		Owner       string
	}{r.Rules, append(domain.Permissions{}, r.Permissions...), r.IsSystem, r.OwnerModule})
	if err != nil {
		return RoleProjection{}, err
	}
	projection, err := ProjectionJSON(selectors, verbs, caps)
	if err != nil {
		return RoleProjection{}, err
	}
	sort.Strings(names)
	return RoleProjection{Checkpoint: ProjectionCheckpoint{AuthoredID: digest(authored), RelevantCatalogID: digest(canonical), ProjectionID: digest(projection), ModelID: b.Identity().ModelID, ProjectorVersion: ProjectorVersion}, Modules: names, Catalog: relevant, Selectors: selectors, Verbs: verbs, Capabilities: caps}, nil
}

// ProjectionJSON канонизирует именно сохраняемые producer поля. Verbs в
// RuleSelector — вход вычисления, а не колонка; Grants — сохраняемый результат.
func ProjectionJSON(selectors []domain.RuleSelector, verbs []domain.RoleVerb, capabilities ...[]domain.GrantCapabilityRule) ([]byte, error) {
	type row struct {
		FP, Arm      string
		Types, Names []string
		Labels       map[string]string
		Container    *domain.ContainerSelector
		Creator      bool
		Grants       map[string][]string
		AccessLabels map[string]string `json:",omitempty"`
	}
	rows := []row{}
	for _, s := range selectors {
		var arm string
		switch s.Arm {
		case domain.ArmAnchor:
			arm = "anchor"
		case domain.ArmNames:
			arm = "names"
		case domain.ArmLabels:
			arm = "labels"
		case domain.ArmAccessLabels:
			arm = "access_labels"
		default:
			return nil, fmt.Errorf("неподдерживаемая ветвь проекции роли: %d", s.Arm)
		}
		types := append([]string{}, s.ObjectTypes...)
		names := append([]string{}, s.ResourceNames...)
		sort.Strings(types)
		sort.Strings(names)
		labels := s.MatchLabels
		if labels == nil {
			labels = map[string]string{}
		}
		var grants map[string][]string
		if s.Grants != nil {
			grants = make(map[string][]string, len(s.Grants))
			for k, v := range s.Grants {
				grants[k] = append([]string{}, v...)
				sort.Strings(grants[k])
			}
		}
		var container *domain.ContainerSelector
		if s.Container != nil {
			switch s.Container.Arm {
			case domain.ArmAnchor, domain.ArmNames, domain.ArmLabels, domain.ArmAccessLabels:
			default:
				return nil, fmt.Errorf("неподдерживаемая ветвь проекции контейнера: %d", s.Container.Arm)
			}
			copy := *s.Container
			copy.OwnerFP = ""
			copy.ResourceNames = append([]string{}, copy.ResourceNames...)
			sort.Strings(copy.ResourceNames)
			if copy.MatchLabels == nil {
				copy.MatchLabels = map[string]string{}
			}
			if len(copy.MatchAccessLabels) == 0 {
				copy.MatchAccessLabels = nil
			}
			container = &copy
		}
		// Only the protected arm introduces the optional field. A malformed ordinary
		// selector must not erase a protected predicate from its checkpoint.
		if err := validateProjectionAccessLabels(s.Arm, s.MatchAccessLabels, s.MatchLabels, s.ResourceNames, s.CreatedBySubject); err != nil {
			return nil, err
		}
		if s.Container != nil {
			if err := validateProjectionAccessLabels(s.Container.Arm, s.Container.MatchAccessLabels, s.Container.MatchLabels, s.Container.ResourceNames, false); err != nil {
				return nil, err
			}
		}
		if len(types) == 0 {
			continue
		}
		accessLabels := s.MatchAccessLabels
		if len(accessLabels) == 0 {
			accessLabels = nil
		}
		rows = append(rows, row{s.RuleFP, arm, types, names, labels, container, s.CreatedBySubject, grants, accessLabels})
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].FP < rows[j].FP })
	// role_rule_selectors stores one row per (role_id, rule_fp). Compare all
	// canonical stored fields before collapsing repeated fingerprints.
	stored := rows[:0]
	var prior row
	for _, r := range rows {
		if len(stored) > 0 && prior.FP == r.FP {
			if !validDuplicateProjectionGrants(prior.Types, prior.Grants) || !validDuplicateProjectionGrants(r.Types, r.Grants) {
				return nil, fmt.Errorf("invalid grants in duplicate selector projection rows for fingerprint %q", r.FP)
			}
			if !reflect.DeepEqual(prior, r) {
				return nil, fmt.Errorf("conflicting selector projection rows for fingerprint %q", r.FP)
			}
			continue
		}
		prior = r
		// Preserve the JSON encoding for a selector without a repeated fingerprint.
		if r.Grants == nil {
			r.Grants = map[string][]string{}
		}
		stored = append(stored, r)
	}
	vv := append([]domain.RoleVerb{}, verbs...)
	sort.Slice(vv, func(i, j int) bool {
		a, _ := json.Marshal(vv[i])
		z, _ := json.Marshal(vv[j])
		return string(a) < string(z)
	})
	caps := []domain.GrantCapabilityRule{}
	for _, batch := range capabilities {
		caps = append(caps, batch...)
	}
	// Проекция роли не содержит scope: он принадлежит носителю. Идентификаторы
	// разных управляющих осей не должны подменять друг друга в сохранённой строке.
	for _, cap := range caps {
		switch cap.Kind {
		case domain.GrantCapabilityCreateBinding:
			if cap.BoundRoleID != "" || cap.DefinitionID != "" {
				return nil, fmt.Errorf("invalid create binding projection payload")
			}
		case domain.GrantCapabilityBindRole:
			if cap.BoundRoleID == "" || cap.BoundRoleID == "*" || cap.DefinitionID != "" {
				return nil, fmt.Errorf("invalid bind role projection payload")
			}
		case domain.GrantCapabilityApplyAccessLabel:
			if cap.BoundRoleID != "" || cap.DefinitionID.Validate() != nil {
				return nil, fmt.Errorf("invalid access label projection payload")
			}
		default:
			return nil, fmt.Errorf("unsupported grant projection kind")
		}
	}
	// DefinitionID уже входит в JSON и порядок сравнения. omitempty сохраняет
	// байты прежних create/bind и потому их контрольные суммы без изменений.
	sort.Slice(caps, func(i, j int) bool {
		a, _ := json.Marshal(caps[i])
		z, _ := json.Marshal(caps[j])
		return string(a) < string(z)
	})
	return json.Marshal(struct {
		Capabilities []domain.GrantCapabilityRule
		Selectors    []row
		Verbs        []domain.RoleVerb
	}{caps, stored, vv})
}

// The writer requires computed grants. role_selector_verbs_valid allows an
// empty map and requires a nonempty verb list for each key in the sorted types.
func validDuplicateProjectionGrants(types []string, grants map[string][]string) bool {
	if grants == nil {
		return false
	}
	for typ, verbs := range grants {
		if _, found := slices.BinarySearch(types, typ); !found || len(verbs) == 0 {
			return false
		}
	}
	return true
}

// Optional JSON keeps the previous field order and bytes for every old selector.
// Protected restrictions must never be dropped while building a checkpoint.
func validateProjectionAccessLabels(arm domain.Arm, protected, ordinary map[string]string, names []string, creator bool) error {
	if arm != domain.ArmAccessLabels {
		if len(protected) != 0 {
			return fmt.Errorf("access labels on a different selector arm")
		}
		return nil
	}
	if len(protected) == 0 || len(protected) > 16 || len(ordinary) != 0 || len(names) != 0 || creator {
		return fmt.Errorf("invalid access label projection shape")
	}
	for key, value := range protected {
		if err := domain.LabelKey(key).Validate(); err != nil {
			return err
		}
		if err := domain.LabelVal(value).Validate(); err != nil {
			return err
		}
	}
	return nil
}
