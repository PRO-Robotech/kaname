// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package granteffect

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/PRO-Robotech/kaname/internal/authzmap"
	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/catalog"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/grantcapability"
	"github.com/PRO-Robotech/kaname/internal/grantcoverage"
)

// Compiler закрепляет полные байты модели и обе половины каталога. New не
// устанавливает глобальную модель и не изменяет ни одного внешнего объекта.
type Compiler struct {
	plans            *authzmodel.Plans
	facts            *catalog.Facts
	identity         grantcoverage.Identity
	derivations      []effectDerivation
	derivationIndex  map[derivationSource][]int
	authored         map[string]map[string]bool
	parents          map[string][]authzmodel.EffectHop
	modelObligations []Obligation
}

type derivationSource struct{ objectType, relation string }

func digest(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }
func New(modelSource string, halves catalog.Halves) (*Compiler, error) {
	raw, err := json.Marshal(halves)
	if err != nil {
		return nil, err
	}
	if len(raw) > MaxInputBytes || len(modelSource) > MaxInputBytes {
		return nil, fmt.Errorf("structural_limit: model/catalog")
	}
	// Копия разрывает общие с вызывающим карты и срезы строк каталога.
	var copy catalog.Halves
	if err = json.Unmarshal(raw, &copy); err != nil {
		return nil, err
	}
	// Чтение SQL не обещает порядок строк. И facts, и fingerprint должны
	// происходить из одной канонической формы, иначе одинаковые каталоги
	// дают разные identity, а дубликаты скрывают разные last-wins значения.
	raw, err = catalog.CanonicalJSON(copy)
	if err != nil {
		return nil, err
	}
	// При сортировке ресурсы меняют позиции. Декодирование в прежний срез
	// сохранило бы значение поля omitempty от ресурса на старой позиции.
	copy = catalog.Halves{}
	if err = json.Unmarshal(raw, &copy); err != nil {
		return nil, err
	}
	facts, err := catalog.NewFacts(copy)
	if err != nil {
		return nil, err
	}
	plans, err := authzmodel.New(modelSource)
	if err != nil {
		return nil, err
	}
	c := &Compiler{plans: plans, facts: facts, identity: grantcoverage.Identity{ModelID: digest([]byte(modelSource)), CatalogID: digest(raw), ProjectorVersion: ProjectorVersion}}
	c.parents = map[string][]authzmodel.EffectHop{}
	for _, r := range copy.Live.Resources {
		if err := validateChildRegistrationModel(plans, facts, r); err != nil {
			return nil, err
		}
		if len(r.ParentTypes) != len(r.ParentNames) {
			c.modelObligations = append(c.modelObligations, Obligation{Code: "catalog_parent", Detail: r.ObjectType + ": unpaired names/types"})
			continue
		}
		for i, to := range r.ParentTypes {
			name := r.ParentNames[i]
			if !plans.EffectDirectAccepts(r.ObjectType, name, to, "", "") {
				c.modelObligations = append(c.modelObligations, Obligation{Code: "catalog_parent", Detail: r.ObjectType + "." + name + " -> " + to})
				continue
			}
			c.parents[r.ObjectType] = append(c.parents[r.ObjectType], authzmodel.EffectHop{From: r.ObjectType, Pointer: name, To: to})
		}
	}
	c.authored = map[string]map[string]bool{}
	for _, v := range copy.Live.Verbs {
		key := v.Module + "." + v.Resource
		if c.authored[key] == nil {
			c.authored[key] = map[string]bool{}
		}
		c.authored[key][domain.NormalizeVerb(v.Verb)] = true
	}
	declarations := 0
	baseEffectBytes := effectJSONBytes(Effect{})
	for _, typ := range plans.EffectTypes() {
		names, _ := plans.RelationNames(typ)
		for _, rel := range names {
			declarations++
			if declarations > MaxEffects {
				return nil, fmt.Errorf("structural_limit: model declarations")
			}
			ds, err := plans.EffectDerivations(typ, rel)
			if err != nil {
				c.modelObligations = append(c.modelObligations, Obligation{Code: "model_plan", Detail: typ + "." + rel + ": " + err.Error()})
				continue
			}
			if len(ds) > MaxSteps-len(c.derivations) {
				return nil, fmt.Errorf("structural_limit: model derivations")
			}
			for _, d := range ds {
				c.derivations = append(c.derivations, newEffectDerivation(d, baseEffectBytes))
			}
		}
	}
	// Keep the canonical order and multiplicity of all admitted derivations.
	// The reverse lookup lets each binding compiler visit only its source rows.
	c.derivationIndex = make(map[derivationSource][]int)
	for i, d := range c.derivations {
		source := derivationSource{d.SourceType, d.SourceRelation}
		c.derivationIndex[source] = append(c.derivationIndex[source], i)
	}
	return c, nil
}

// bindingBytes описывает только вход действительного producer. Role также несёт
// read-only проекции и TypeVerbs callback: они не входят в выдаваемый эффект,
// не должны вызываться и не пригодны для JSON-сериализации даже при nil.
func bindingBytes(b Binding) ([]byte, error) {
	return json.Marshal(struct {
		SourceID          string
		RoleID            domain.RoleID
		Rules             domain.Rules
		Permissions       domain.Permissions
		IsSystem          bool
		OwnerModule       string
		Scope             domain.ScopeAnchor
		Target            domain.AccessTarget
		Recipient         domain.Subject
		Subjects          []domain.Subject
		CapabilityVersion int
	}{b.SourceID, b.Role.ID, b.Role.Rules, b.Role.Permissions, b.Role.IsSystem,
		b.Role.OwnerModule, b.Scope, b.Target, b.Recipient, b.Subjects, b.CapabilityVersion})
}

func validateBindingInput(s *Set, b Binding, p Provenance) []byte {
	fail := func(code, detail string) { s.obligations = append(s.obligations, Obligation{code, detail, p}) }
	raw, err := bindingBytes(b)
	if err != nil || len(raw) > MaxInputBytes {
		fail("structural_limit", "binding input")
		return nil
	}
	if b.SourceID == "" || !domain.IsScopeAnchorKind(b.Scope.Type) || domain.DeriveFromResourceType(b.Scope.Type).ValidateAgainst(b.Scope.Type, b.Scope.ID) != nil {
		fail("input", "source/scope")
		return nil
	}
	if b.CapabilityVersion != 0 && b.CapabilityVersion != 1 {
		fail("capability_version", "unknown version")
		return nil
	}
	if err := b.Target.Validate(); err != nil {
		fail("input", err.Error())
		return nil
	}
	if b.Recipient.Validate() != nil {
		fail("input", "invalid recipient")
		return nil
	}
	switch b.Recipient.Type {
	case domain.SubjectTypeUser, domain.SubjectTypeServiceAccount, domain.SubjectTypeGroup, domain.SubjectTypeSystemClass:
	default:
		fail("recipient_producer", "unsupported recipient type")
		return nil
	}
	if err := validateBindingSubjects(b); err != nil {
		fail("recipient_input", err.Error())
		return nil
	}
	return raw
}

func (c *Compiler) Compile(b Binding) Set {
	return c.compileBinding(b, nil, "")
}

// focal доступен только порту сравнения метаданных. Обычный компилятор
// не специализирует селектор по текущему перечню объектов или их меткам.
// initialObjectType разрешает проверенную платформенную подстановку только
// для результата, который вызывающий затем ограничивает точным новым объектом.
func (c *Compiler) compileBinding(b Binding, focal *MetadataObject, initialObjectType string) Set {
	s := Set{identity: c.identity, obligations: append([]Obligation(nil), c.modelObligations...)}
	p := Provenance{SourceID: b.SourceID, RoleID: b.Role.ID}
	fail := func(code, detail string) { s.obligations = append(s.obligations, Obligation{code, detail, p}) }
	raw := validateBindingInput(&s, b, p)
	if raw == nil {
		return s
	}
	if len(b.Role.Rules) == 0 {
		if focal != nil {
			// Старые выдачи на область не зависят от метаданных account/project.
			return s
		}
		if b.Recipient.IsSystemClass() && len(b.Role.Permissions) > 0 {
			fail("recipient_legacy", "class legacy producer is not established")
			return s
		}
		if len(b.Role.Permissions) > 0 {
			// Прежняя ветвь пишет на scope, в том числе при конечном target. Нельзя
			// подменить её пообъектным смыслом rules либо новым meta split.
			ep := p
			ep.Primitive = "legacy_scope"
			ep.AuthoredRuleFP = digest(raw)
			for _, rel := range authzmap.BindingScopeRelations(b.Scope.Type, b.Role) {
				c.derive(&s, b.Scope.Type, string(rel), exact(b.Scope.Type, b.Scope.ID), Condition{}, ep)
			}
		}
		return s
	}
	policy := domain.PolicyOfRole(b.Role.IsSystem, b.Role.OwnerModule)
	rules := b.Role.Rules
	if err := rules.Validate(policy, c.facts); err != nil {
		fail("input", err.Error())
		return s
	}
	if b.CapabilityVersion == 1 {
		ordinary, caps, err := domain.SplitGrantCapabilityRules(rules)
		if err != nil {
			fail("input", err.Error())
			return s
		}
		if len(caps) > 0 && len(b.Target.Resources) > 0 {
			fail("input", "meta carrier requires allInScope")
			return s
		}
		if b.Recipient.IsSystemClass() && len(caps) > 0 {
			fail("recipient_meta", "class capability producer is not established")
			return s
		}
		rules = ordinary
		for _, cap := range caps {
			ep := p
			ep.AuthoredRuleFP = cap.RuleFP
			ep.ProjectedRuleFP = cap.RuleFP
			ep.Primitive = "explicit_meta"
			var k Kind
			var modelType, modelRelation string
			switch cap.Kind {
			case domain.GrantCapabilityCreateBinding:
				k = CreateBinding
				modelType, modelRelation = grantcapability.ScopeObjectType, grantcapability.CreateRelation
			case domain.GrantCapabilityBindRole:
				k = BindRole
				modelType, modelRelation = grantcapability.RoleObjectType, grantcapability.BindRelation
			case domain.GrantCapabilityApplyAccessLabel:
				k = ApplyAccessLabel
				modelType, modelRelation = grantcapability.AccessLabelObjectType, grantcapability.ApplyAccessLabelRelation
			default:
				s.obligations = append(s.obligations, Obligation{"meta_model", string(cap.Kind), ep})
				continue
			}
			ref, _ := cap.Kind.RuleRef()
			dotted, verb := ref.Module+"."+ref.Resource, ref.Verb
			if err := c.plans.GrantCapabilityPlan(modelType, modelRelation); err != nil {
				s.obligations = append(s.obligations, Obligation{"meta_model", modelType + "." + modelRelation, ep})
				continue
			}
			if !c.authored[dotted][verb] {
				s.obligations = append(s.obligations, Obligation{"catalog_meta", dotted + "." + verb, ep})
				continue
			}
			if focal == nil {
				c.append(&s, Effect{Kind: k, Anchor: b.Scope, RoleID: cap.BoundRoleID, DefinitionID: cap.DefinitionID, Provenance: ep})
			}
		}
	}
	// Каждая авторская строка проходит split отдельно: provenance остатка не
	// угадывает совпадение остаточного отпечатка с исходной строкой.
	origins := map[string]string{}
	for _, r := range b.Role.Rules {
		rr := domain.Rules{r}
		if b.CapabilityVersion == 1 {
			rr, _, _ = domain.SplitGrantCapabilityRules(rr)
		}
		for _, sel := range c.facts.MaterializingSelectorsInScope(rr, domain.DeriveFromResourceType(b.Scope.Type)) {
			origins[sel.RuleFP] = r.Fingerprint()
		}
	}
	roleFocal := focal != nil && focal.roleMutation && focal.CatalogType == "iam.role" && focal.Type == "iam_role"
	wildcardFocalType := initialObjectType
	if roleFocal {
		wildcardFocalType = focal.CatalogType
	}
	platformWildcardFP := ""
	if wildcardFocalType != "" {
		if r, platform := PlatformRoleWildcard(b.Role); platform {
			platformWildcardFP = r.Fingerprint()
		}
	}
	for _, r := range rules {
		projection := c.facts.MaterializedTypeProjection(r, domain.DeriveFromResourceType(b.Scope.Type))
		resolvedPlatformWildcard := platformWildcardFP != "" && r.Fingerprint() == platformWildcardFP &&
			(projection.WildcardSuppressed || contains(projection.ObjectTypes, wildcardFocalType))
		if projection.WildcardKind != domain.RuleTypeWildcardNone && !resolvedPlatformWildcard {
			// Живой каталог раскрывает нынешние типы либо подавляет подстановку.
			// Авторская подстановка всё ещё требует доказательства полного будущего эффекта.
			fail("wildcard_type_producer", "type expansion or suppressed wildcard requires a whole-effect proof")
		}
	}
	selectors := c.facts.GrantSelectors(c.facts.MaterializingSelectorsInScope(rules, domain.DeriveFromResourceType(b.Scope.Type)), policy)
	if b.Recipient.IsSystemClass() {
		c.compilePublicReaders(&s, b, selectors, origins, p, focal)
	}
	roleVerbs := map[domain.RoleVerb]bool{}
	for _, v := range c.facts.RoleVerbsFromSelectors(selectors, policy) {
		roleVerbs[v] = true
	}
	for _, sel := range selectors {
		ep := p
		ep.AuthoredRuleFP = origins[sel.RuleFP]
		ep.ProjectedRuleFP = sel.RuleFP
		ep.Primitive = "object_rule"
		if !roleFocal {
			c.compileChildRegistration(&s, b, sel, ep)
		} else if sel.Container != nil && sel.Container.Type == focal.CatalogType &&
			b.Recipient.Type == domain.SubjectTypeUser && len(c.facts.ChildRegistrationActions(sel)) != 0 {
			fail("role_focal_child_registration", "a registration effect requires its own parent proof")
		}
		for _, dotted := range sel.ObjectTypes {
			if roleFocal && dotted != focal.CatalogType && (sel.Container == nil || sel.Container.Type != focal.CatalogType) {
				continue
			}
			typ, ok := c.facts.FGAObjectType(dotted)
			if !ok {
				s.obligations = append(s.obligations, Obligation{"catalog_type", dotted, ep})
				continue
			}
			// A platform wildcard may name a verb available on other types.
			// The current focal producer intersects those verbs with its catalog type.
			if platformWildcardFP == "" || ep.AuthoredRuleFP != platformWildcardFP {
				for _, v := range sel.Verbs {
					if v != "*" && !c.authored[dotted][domain.NormalizeVerb(v)] {
						s.obligations = append(s.obligations, Obligation{"catalog_verb", dotted + "." + v, ep})
					}
				}
			}
			for _, v := range sel.Grants[dotted] {
				if !roleVerbs[domain.RoleVerb{ObjectType: dotted, Verb: v}] {
					s.obligations = append(s.obligations, Obligation{"projection_mismatch", dotted + "." + v, ep})
				}
			}
			recipientVerbs := domain.RecipientVerbs(b.Recipient, sel.Verbs, sel.Container != nil)
			if len(recipientVerbs) == 0 {
				continue
			}
			regions, err := c.bindingSelectorRegions(sel, dotted, typ, b, focal)
			if err != nil {
				s.obligations = append(s.obligations, Obligation{"selector", err.Error(), ep})
				continue
			}
			verbs := c.facts.ObjectVerbs(dotted, recipientVerbs)
			if len(verbs) > 0 {
				relations := c.facts.ObjectRelations(typ, verbs, c.typeVerbs(typ), policy)
				for _, region := range regions {
					for _, rel := range relations {
						if sel.CreatedBySubject && !strings.HasPrefix(rel, "v_") {
							continue
						}
						if !c.classDeclaration(&s, b.Recipient, typ, rel, ep) {
							continue
						}
						if focal != nil && !c.metadataDeclaration(&s, b.Recipient, typ, rel, ep) {
							continue
						}
						c.derive(&s, typ, rel, region, Condition{}, ep)
					}
					if contains(verbs, "*") {
						// Отдельный символ сохраняет будущие глаголы, но не выдаёт meta-bind.
						c.append(&s, Effect{Kind: Use, Type: typ, Action: grantcoverage.Action{Kind: grantcoverage.AllVerbs}, Constraints: region, Provenance: ep})
					}
				}
			}
			// Контейнерный producer адресует собственный scope только для SA и без
			// конечной цели; селектор объектов не подменяет эту семантику.
			if focal == nil && sel.Container == nil && len(b.Target.Resources) == 0 && b.Recipient.Type == domain.SubjectTypeServiceAccount {
				for _, v := range sel.Verbs {
					if g, ok := c.facts.ContainerVerb(dotted, v); ok && g.ParentType == b.Scope.Type {
						cp := ep
						cp.Primitive = "container"
						c.derive(&s, g.ParentType, g.Relation, exact(g.ParentType, b.Scope.ID), Condition{}, cp)
					}
				}
			}
		}
	}
	if focal == nil {
		c.compileScopeSelf(&s, b, rules, raw, p)
	}
	return s
}

func (c *Compiler) compileScopeSelf(s *Set, b Binding, rules domain.Rules, raw []byte, p Provenance) {
	typ := b.Scope.Type
	if len(b.Target.Resources) != 0 || typ == "cluster" {
		return
	}
	typeVerbs := c.typeVerbs(typ)
	verbs := domain.RecipientVerbs(b.Recipient, rules.ScopeSelfVerbs(typ, typeVerbs), false)
	if len(verbs) == 0 {
		return
	}
	p.Primitive = "scope_self"
	p.ProjectedRuleFP = "scope_self"
	p.AuthoredRuleFP = digest(raw)
	if _, ok := c.facts.FGAObjectType("iam." + typ); !ok {
		s.obligations = append(s.obligations, Obligation{"catalog_type", "iam." + typ, p})
		return
	}
	for _, rel := range c.facts.ScopeSelfRelations(typ, verbs, typeVerbs) {
		if c.classDeclaration(s, b.Recipient, typ, rel, p) {
			c.derive(s, typ, rel, exact(typ, b.Scope.ID), Condition{}, p)
		}
	}
}

func (c *Compiler) typeVerbs(typ string) []string {
	if v := c.facts.VerbsOfType(typ); len(v) > 0 {
		return v
	}
	return c.facts.CommonVerbVocabulary()
}
func contains(ss []string, s string) bool {
	for _, v := range ss {
		if v == s {
			return true
		}
	}
	return false
}
func universe() grantcoverage.Region {
	return grantcoverage.Region{Objects: grantcoverage.Objects{Kind: grantcoverage.AllObjects}, Creator: grantcoverage.Creator{Kind: grantcoverage.AnyCreator}}
}
func exact(typ, id string) []Constraint {
	r := universe()
	r.Objects = grantcoverage.Objects{Kind: grantcoverage.ObjectIDs, IDs: []string{id}}
	return []Constraint{{Type: typ, Region: r}}
}
func effectJSONBytes(e Effect) int {
	raw, _ := json.Marshal(e)
	return len(raw)
}

func (c *Compiler) append(s *Set, e Effect) {
	if !s.limited {
		s.appendEffect(e, int64(effectJSONBytes(e)), nil)
	}
}

func (s *Set) appendEffect(e Effect, size int64, pathPrefix []authzmodel.EffectHop) {
	if s.limited {
		return
	}
	if size > int64(MaxInputBytes-s.outputBytes) {
		s.limited = true
		s.obligations = append(s.obligations, Obligation{Code: "structural_limit", Detail: "effect bytes"})
		return
	}
	s.outputBytes += int(size)
	if len(s.effects) >= MaxEffects {
		s.limited = true
		if len(s.obligations) == 0 || s.obligations[len(s.obligations)-1].Code != "structural_limit" {
			s.obligations = append(s.obligations, Obligation{Code: "structural_limit", Detail: "effect output"})
		}
		return
	}
	e.Constraints = cloneConstraintsWithPathPrefix(e.Constraints, pathPrefix)
	s.effects = append(s.effects, e)
}

// CompileDirect сохраняет условие факта; declared with не заменяет condition
// фактической строки. Объявление безусловного admin не запрещается из-за того,
// что соседняя ветвь конечного отношения допускает mfa_fresh.
func (c *Compiler) CompileDirect(d Direct) Set {
	s := Set{identity: c.identity, obligations: append([]Obligation(nil), c.modelObligations...)}
	p := Provenance{SourceID: d.SourceID, Primitive: "direct_fact"}
	if d.ObjectType == grantcapability.AccessLabelObjectType {
		// Источник права на ключ проходит проверку роли и привязки в своей
		// области. Обычная строка relation_fact не удостоверяет эту цепочку.
		s.obligations = append(s.obligations, Obligation{"direct_declaration", d.ObjectType, p})
		return s
	}
	raw, _ := json.Marshal(d)
	if len(raw) > MaxInputBytes || d.SourceID == "" || d.ObjectID == "" || d.Recipient.Validate() != nil {
		s.obligations = append(s.obligations, Obligation{"input", "direct source", p})
		return s
	}
	typ := string(d.Recipient.Type)
	userset := ""
	if d.Recipient.Type == domain.SubjectTypeGroup {
		userset = "member"
	}
	if !c.plans.EffectDirectAccepts(d.ObjectType, d.Relation, typ, userset, d.Condition.Name) {
		s.obligations = append(s.obligations, Obligation{"direct_declaration", d.ObjectType + "." + d.Relation, p})
		return s
	}
	if d.Condition.Name == "" && d.Condition.Parameters != "" {
		s.obligations = append(s.obligations, Obligation{"condition", "parameters without name", p})
		return s
	}
	if d.Condition.Name != "" {
		var params bytes.Buffer
		if json.Compact(&params, []byte(d.Condition.Parameters)) != nil {
			s.obligations = append(s.obligations, Obligation{"condition", "invalid JSON parameters", p})
			return s
		}
		d.Condition.Parameters = params.String()
	}
	c.derive(&s, d.ObjectType, d.Relation, exact(d.ObjectType, d.ObjectID), d.Condition, p)
	return s
}
