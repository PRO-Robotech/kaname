// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package domain

// rule.go — RBAC rules-model domain layer.
//
// A Rule is a homogeneous allow-grant `{verbs}` over `{module} × resources`
// (ONE module per rule — `modules []string` collapsed to a scalar
// `Module`), under the owning role's scope, optionally narrowed by a
// resource_names XOR match_labels selector (the "arm" of the rule). A role
// covering several modules uses several rules (one per module). Pure Go: stdlib
// (+ multierr) only (no pgx/grpc/sqlc). Self-validating.
//
// Three arms:
//   - ARM_ANCHOR : neither resource_names nor match_labels → all instances of
//     modules×resources under scope. Compiles to `m.r.*.v`.
//   - ARM_NAMES  : resource_names set → per-id. Compiles to `m.r.<id>.v`.
//   - ARM_LABELS : match_labels set → label-equality selection; reconciler-driven.
//     NOT compiled to permissions.
//
// `Validate(policy)` enforces the wildcard policy, the XOR selector +
// cardinality bounds and the match_labels feed-gate. The
// `RulePolicy` value relaxes the module/resource wildcard by OWNER, not by tier
// only — custom roles reject `*` in module/resource.

import (
	"fmt"
	"regexp"

	"go.uber.org/multierr"
)

// Rule — one authored grant over ONE module. The element lists are
// validated 1..16 each, the selector is resource_names XOR match_labels.
type Rule struct {
	Module        string // exactly one module per rule
	Resources     []string
	Verbs         []string
	ResourceNames []string
	MatchLabels   map[string]string
	// MatchAccessLabels выбирает отдельные метки доступа. Поле не меняет JSON
	// прежнего Rule при прямом marshal (его использует capability fingerprint).
	MatchAccessLabels map[string]string `json:",omitempty"`
	// Children — вложенные правила (kaname#874, nested_rule.go): правила над
	// типами, лежащими под типом-контейнером этого правила. nil — вложенных нет;
	// пустой непустой срез формой не является (второй способ сказать «нет»).
	// У вложенного правила Module пуст (берётся у владельца) и своих Children нет.
	Children []Rule
	// CreatedBySubject — селектор СОЗДАТЕЛЯ (kaname#1003, приёмка
	// `service-account-creation-is-its-own-right.md`, Р2а): правило даёт свои
	// глаголы не на все объекты типа в области выдачи, а только на те, чей
	// создатель — сам субъект выдачи. Объявляет его только манифест модуля:
	// на входе `RoleService` он отвергается (Р2 п.4), а вид объекта, у которого
	// факт создателя хранится, судит загрузчик манифеста. С `ResourceNames` и
	// `MatchLabels` взаимоисключающ — селектор у правила один.
	CreatedBySubject bool
}

const (
	wildcard       = "*"
	maxRuleElems   = 16  // resources / verbs per rule
	maxResNames    = 256 // resource_names per rule
	maxMatchLabels = 16  // match_labels keys per rule
	// MaxRules — rules[] cardinality per role.
	MaxRules = 64
	// MaxCompiledPermissions — compiled-permissions cap.
	// Lockstep with DB CHECK + proto (size).
	MaxCompiledPermissions = 1024
)

// rule element token regexes — mirror the compiled-permission 4-segment grammar
// segments (permissionElementRe in types.go) so a compiled token is always valid.
var (
	ruleModuleRe = regexp.MustCompile(`^[a-z][a-z0-9-]*$`)
	ruleResRe    = regexp.MustCompile(`^[a-z][a-zA-Z0-9_-]*$`)
	ruleVerbRe   = regexp.MustCompile(`^[a-z][a-zA-Z0-9_-]*$`)
	ruleNameRe   = regexp.MustCompile(`^[a-zA-Z0-9_-]+$`) // resource_names element (1..64)
)

// Arm classifies a rule's selector arm.
type Arm int

const (
	ArmAnchor Arm = iota
	ArmNames
	ArmLabels
	// Значения прежних ветвей неизменны: они входят в существующие проекции.
	ArmAccessLabels
)

// Arm reports the selector arm of the rule (resource_names XOR match_labels).
func (r Rule) Arm() Arm {
	switch {
	// Даже пустой/несовместимый новый селектор не становится якорем в
	// потребителе, который ещё не вызвал Validate.
	case r.MatchAccessLabels != nil:
		return ArmAccessLabels
	case len(r.ResourceNames) > 0:
		return ArmNames
	case len(r.MatchLabels) > 0:
		return ArmLabels
	default:
		return ArmAnchor
	}
}

// Validate enforces the rule form. The wildcard relaxation is carried by
// [RulePolicy] — a single value derived from the row by [PolicyOfRole] — rather
// than by a boolean "system context": the module tier needs a THIRD policy, not
// a second boolean (see rule_policy.go). Errors carry the stable texts so the
// API contract is preserved.
//
// `modules` — НАБОР МОДУЛЕЙ, каким его знает вызывающий (см. module_set.go).
// Он приходит параметром, потому что домен закрытого набора не объявляет: на
// пути запроса это ЖИВЫЕ строки каталога, у оснастки дерева — канон. Отсутствие
// набора отвергается самой строгой ветвью: «не знаю» не есть «можно».
func (r Rule) Validate(policy RulePolicy, modules ModuleSet) error {
	var errs error

	// Новый selector взаимоисключающ с каждым прежним; отсутствие — только nil.
	if r.MatchAccessLabels != nil && (r.MatchLabels != nil || len(r.ResourceNames) > 0 || r.CreatedBySubject) {
		errs = multierr.Append(errs, fmt.Errorf("Illegal argument: matchAccessLabels cannot combine with matchLabels, resourceNames or createdBySubject"))
	}
	// resource_names XOR match_labels.
	if len(r.ResourceNames) > 0 && len(r.MatchLabels) > 0 {
		errs = multierr.Append(errs, fmt.Errorf(
			"Illegal argument: resourceNames and matchLabels are mutually exclusive"))
	}
	if r.CreatedBySubject && (len(r.ResourceNames) > 0 || len(r.MatchLabels) > 0) {
		errs = multierr.Append(errs, fmt.Errorf(
			"Illegal argument: createdBySubject cannot combine with resourceNames or matchLabels"))
	}
	// Селектор создателя называет вид объекта поимённо: факт создателя хранится
	// у определённого вида, и подстановка модуля или ресурса обещала бы ведение
	// созданного там, где факта нет вовсе.
	if r.CreatedBySubject && (r.Module == wildcard || containsWildcard(r.Resources)) {
		errs = multierr.Append(errs, fmt.Errorf(
			"Illegal argument: createdBySubject cannot combine with a wildcard module or resource"))
	}

	// module — scalar: required + grammar + closed-set membership +
	// wildcard system-only.
	errs = multierr.Append(errs, validateModule(r.Module, policy, modules))
	// element lists — non-empty + cardinality + token grammar.
	errs = multierr.Append(errs, validateRuleList("resources", r.Resources, ruleResRe, r.Module, policy))
	errs = multierr.Append(errs, validateVerbs(r.Verbs))

	// resource_names — ≤256, opaque-id 1..64, no literal "*".
	if len(r.ResourceNames) > maxResNames {
		errs = multierr.Append(errs, fmt.Errorf(
			"Illegal argument resourceNames (cardinality must be <=%d)", maxResNames))
	}
	for _, n := range r.ResourceNames {
		if n == wildcard {
			errs = multierr.Append(errs, fmt.Errorf(
				"Illegal argument resourceNames (wildcard '*' is not a valid resource name)"))
			continue
		}
		if len(n) < 1 || len(n) > 64 || !ruleNameRe.MatchString(n) {
			errs = multierr.Append(errs, fmt.Errorf(
				"Illegal argument resourceNames (each id must be 1..64 opaque chars)"))
		}
	}

	// match_labels — non-empty when set, ≤16 keys.
	if r.MatchLabels != nil {
		if len(r.MatchLabels) == 0 {
			errs = multierr.Append(errs, fmt.Errorf(
				"Illegal argument matchLabels (must be non-empty when set)"))
		}
		if len(r.MatchLabels) > maxMatchLabels {
			errs = multierr.Append(errs, fmt.Errorf(
				"Illegal argument matchLabels (cardinality must be <=%d keys)", maxMatchLabels))
		}
		for k, v := range r.MatchLabels {
			if err := LabelKey(k).Validate(); err != nil {
				errs = multierr.Append(errs, err)
			}
			if err := LabelVal(v).Validate(); err != nil {
				errs = multierr.Append(errs, err)
			}
		}
	}

	// Метки доступа имеют те же ограничения формы, но отдельную семантику.
	if r.MatchAccessLabels != nil {
		if len(r.MatchAccessLabels) == 0 {
			errs = multierr.Append(errs, fmt.Errorf("Illegal argument matchAccessLabels (must be non-empty when set)"))
		}
		if len(r.MatchAccessLabels) > maxMatchLabels {
			errs = multierr.Append(errs, fmt.Errorf("Illegal argument matchAccessLabels (cardinality must be <=%d keys)", maxMatchLabels))
		}
		for k, v := range r.MatchAccessLabels {
			errs = multierr.Append(errs, multierr.Combine(LabelKey(k).Validate(), LabelVal(v).Validate()))
		}
		if r.hasAnyWildcard() {
			errs = multierr.Append(errs, fmt.Errorf("Illegal argument: wildcard cannot combine with matchAccessLabels"))
		}
	}

	// wildcard + selector combination: any `*` together with a selector
	// is illegal.
	if r.hasAnyWildcard() && (len(r.ResourceNames) > 0 || len(r.MatchLabels) > 0) {
		errs = multierr.Append(errs, fmt.Errorf(
			"Illegal argument: wildcard cannot combine with resourceNames or matchLabels"))
	}

	// retirement gate: a retired type is not grantable on ANY arm. Unlike the
	// feed-gate below this is a deny-list, because ARM_ANCHOR/ARM_NAMES feed two
	// consumers with far larger vocabularies than the label feed and no allow-list
	// in the tree accepts every rule the migrations already seed (see
	// retired_types.go for the measurement).
	errs = multierr.Append(errs, r.validateRetirementGate())

	// Each label selector requires a feed for its own map.
	if len(r.MatchLabels) > 0 || r.MatchAccessLabels != nil {
		errs = multierr.Append(errs, r.validateFeedGate(modules))
	}

	// Форма вложенности (kaname#874): владелец, модуль и глубина вложенных
	// правил; сами вложенные правила судятся этой же функцией с модулем
	// владельца.
	errs = multierr.Append(errs, r.validateChildren(policy, modules))

	return errs
}

// CatalogEndpoint — where a client reads the grantable taxonomy AND the retired
// resources with their successors.
//
// ОБЪЯВЛЕНИЕ ОДНО НА ДЕРЕВО. Адрес называют ОБЕ полосы отказа на несуществующем
// ресурсе — снятия (здесь) и грантуемости (`api/role/rules_catalog.go`), — и до
// kacho#1814 первая молчала: различие никем не решалось, оно побочный эффект
// того, что гейты писались порознь.
//
// Адрес назван в отказе потому, что каноническое написание намеренно НЕ
// единообразно по модулям (`compute.instance` / `iam.serviceAccount`
// единственного числа; `storage.volumes` / `registry.registries` /
// `loadbalancer.networkLoadBalancers` множественного), поэтому «догадайся»
// исполнимой инструкцией не является.
const CatalogEndpoint = "GET /iam/v1/permissionCatalog"

// validateRetirementGate rejects a rule naming a resource the platform has
// retired, on every arm. Without it such a rule is stored and compiled: it grants
// nothing (the reconciler materializes from a mirror that has no rows of the type,
// so it fails closed), but the caller is told the grant was taken and the role
// advertises access that can never take effect — accepted-and-ignored at the level
// of the permission contract.
func (r Rule) validateRetirementGate() error {
	var errs error
	for _, res := range r.Resources {
		if r.Module == wildcard || res == wildcard {
			// A wildcard names no specific type; the expansion sets are closed and
			// contain no retired type, so there is nothing to reject here.
			continue
		}
		typ := r.Module + "." + res
		if IsRetiredType(typ) {
			// Преемника отказ НЕ называет и не обещает: он приходит из
			// прерванной транзакции, где чтения нет by construction. Он
			// называет, ГДЕ преемник узнаётся, — тем же адресом, что и соседняя
			// полоса, одним чтением (kacho#1814).
			errs = multierr.Append(errs, fmt.Errorf(
				"type %s is retired (no resource of this type exists; "+
					"retired resources and their successors are published by %s)",
				typ, CatalogEndpoint))
		}
	}
	return errs
}

// hasAnyWildcard reports whether the module, or any resource/verb, is `*`.
func (r Rule) hasAnyWildcard() bool {
	if r.Module == wildcard {
		return true
	}
	for _, l := range [][]string{r.Resources, r.Verbs} {
		for _, e := range l {
			if e == wildcard {
				return true
			}
		}
	}
	return false
}

// validateModule validates the scalar module: required non-empty,
// grammar (ruleModuleRe) OR wildcard `*`, and — when grammar-valid and not `*` —
// membership in the platform module-set supplied by the caller. The wildcard `*`
// is available to the PLATFORM policy only: a tenant role never had it, and a
// module-owned role cannot have it either, because `*` is in no module and
// "within my own module" is inexpressible for it. Errors carry the stable texts
// (module empty / invalid token / unknown module / wildcard refusal, whose
// wording belongs to the policy — see [RulePolicy.moduleWildcardRefusal]). It
// returns at most ONE module-field violation; the wildcard+selector combination
// is checked independently by Validate, so the two-text case (module:"*" +
// selector in a custom role) still surfaces BOTH texts via Validate's multierr
// accumulation.
func validateModule(module string, policy RulePolicy, modules ModuleSet) error {
	if module == "" {
		return fmt.Errorf("Illegal argument module (must be non-empty)")
	}
	if module == wildcard {
		if !policy.allowsModuleWildcard() {
			return policy.moduleWildcardRefusal()
		}
		return nil
	}
	if !IsWellFormedModuleName(module) {
		return fmt.Errorf("Illegal argument module (invalid token %q)", module)
	}
	// Набор НЕ ПРОВЯЗАН — отказ, а не пропуск. Отдельный текст, а не общий
	// «unknown module»: последний сказал бы арендатору, что виноват его вход,
	// тогда как виновата провязка, и следующий шаг у этих двух разный.
	if modules == nil {
		return fmt.Errorf(
			"Illegal argument module (platform module set was not supplied to rule validation)")
	}
	if !modules.IsKnownModule(module) {
		return fmt.Errorf("Illegal argument module (unknown module '%s')", module)
	}
	return nil
}

// validateRuleList validates a resource list: non-empty, ≤16, each token matches
// its grammar OR is the wildcard `*`. The wildcard is granted by the policy: a
// tenant role never has it; a module-owned role has it ONLY when the rule names
// the owning module; the platform policy has it everywhere. `*` must be the sole
// element of its list. (The module is scalar — validated by validateModule.)
//
// `ruleModule` is the module the RULE names, not the role's owner: the two are
// compared by the policy, and passing only one of them would make the refusal
// unable to say which of the two the author must change.
func validateRuleList(field string, list []string, tokenRe *regexp.Regexp,
	ruleModule string, policy RulePolicy) error {
	var errs error
	if len(list) == 0 {
		return fmt.Errorf("Illegal argument %s (must be non-empty)", field)
	}
	if len(list) > maxRuleElems {
		errs = multierr.Append(errs, fmt.Errorf(
			"Illegal argument %s (cardinality must be <=%d)", field, maxRuleElems))
	}
	for _, e := range list {
		if e == wildcard {
			if len(list) != 1 {
				errs = multierr.Append(errs, fmt.Errorf(
					"Illegal argument %s (wildcard '*' must be sole element)", field))
			}
			if !policy.allowsResourceWildcardIn(ruleModule) {
				errs = multierr.Append(errs, policy.resourceWildcardRefusal(field, ruleModule))
			}
			continue
		}
		if !tokenRe.MatchString(e) {
			errs = multierr.Append(errs, fmt.Errorf(
				"Illegal argument %s (invalid token %q)", field, e))
		}
	}
	return errs
}

// validateVerbs validates the verbs list. verb `*` is ALLOWED in custom roles:
// it means "all verbs of the type". It still must be the sole element.
func validateVerbs(verbs []string) error {
	var errs error
	if len(verbs) == 0 {
		return fmt.Errorf("Illegal argument verbs (must be non-empty)")
	}
	if len(verbs) > maxRuleElems {
		errs = multierr.Append(errs, fmt.Errorf(
			"Illegal argument verbs (cardinality must be <=%d)", maxRuleElems))
	}
	for _, v := range verbs {
		if v == wildcard {
			if len(verbs) != 1 {
				errs = multierr.Append(errs, fmt.Errorf(
					"Illegal argument verbs (wildcard '*' must be sole element)"))
			}
			continue
		}
		if !ruleVerbRe.MatchString(v) {
			errs = multierr.Append(errs, fmt.Errorf(
				"Illegal argument verbs (invalid token %q)", v))
		}
	}
	return errs
}

// AccessLabelSelectorModuleSet is the optional protected-selector capability
// of a module set. It reports whether the exact type has a registered feed.
type AccessLabelSelectorModuleSet interface {
	SupportsAccessLabelSelector(module, resource string) bool
}

func (r Rule) validateFeedGate(modules ModuleSet) error {
	protected := r.MatchAccessLabels != nil && r.MatchLabels == nil
	external, _ := modules.(AccessLabelSelectorModuleSet)
	var errs error
	for _, res := range r.Resources {
		if r.Module == wildcard || res == wildcard {
			// wildcard+selector already rejected above; skip feed-gate.
			continue
		}
		typ := r.Module + "." + res
		selectable := IsLabelSelectableType(typ)
		if protected {
			selectable = isAccessLabelSelectableType(typ) ||
				(external != nil && external.SupportsAccessLabelSelector(r.Module, res))
		}
		if !selectable {
			errs = multierr.Append(errs, fmt.Errorf(
				"type %s is not selectable (no resource feed)", typ))
		}
	}
	return errs
}

// Rules — a role's authored policy. Cardinality 1..64.
type Rules []Rule

// Validate validates the rule set: cardinality 1..64; each rule self-valid.
//
// The policy is a single value derived from the row by [PolicyOfRole]; see
// rule_policy.go for why there are three of them and not two. `modules` —
// набор модулей вызывающего, см. module_set.go.
func (rs Rules) Validate(policy RulePolicy, modules ModuleSet) error {
	if len(rs) == 0 {
		return fmt.Errorf("Illegal argument rules (must be non-empty)")
	}
	if len(rs) > MaxRules {
		return fmt.Errorf("Illegal argument rules (cardinality must be <=%d)", MaxRules)
	}
	var errs error
	for _, r := range rs {
		errs = multierr.Append(errs, r.Validate(policy, modules))
	}
	return errs
}

// CompileRules deterministically compiles authored rules into the INTERNAL
// compiled permission set (4-segment `module.resource.resourceName.verb`),
// for FGA emission/Check-reuse. Pure + deterministic:
//
//   - ARM_ANCHOR  → `m.r.*.v` for each (resource, verb) over the rule's module.
//   - ARM_NAMES   → `m.r.<id>.v` for each (resource, id, verb) over the module.
//   - ARM_LABELS  → NOT compiled (excluded).
//   - verb `*`    → projection keeps the `*` verb segment (`m.r.*.*` / `m.r.<id>.*`),
//     it does NOT expand the closed per-verb set (that is the FGA-emit concern).
//     The projection holds `*`.
//
// The result is de-duplicated (order-preserving over first occurrence) and
// capped at MaxCompiledPermissions; exceeding the cap → INVALID_ARGUMENT
// "compiled permissions exceed 1024" (not silent truncation, not INTERNAL).
//
// The projection is system-context-independent (a system role's `*`-segments are
// authored verbatim into the rules and projected as-is), so CompileRules takes no
// systemCtx flag — the wildcard/system policy is enforced upstream by Rule.Validate.
func CompileRules(rules []Rule) (Permissions, error) {
	out := make(Permissions, 0, len(rules))
	seen := make(map[Permission]struct{})
	add := func(p Permission) error {
		if _, ok := seen[p]; ok {
			return nil
		}
		seen[p] = struct{}{}
		if len(seen) > MaxCompiledPermissions {
			return fmt.Errorf(
				"Illegal argument rules (compiled permissions exceed %d)", MaxCompiledPermissions)
		}
		out = append(out, p)
		return nil
	}
	for _, r := range rules {
		// Правило с селектором создателя в свёртку НЕ едет (kaname#1003): свёрнутое
		// якорем, оно читалось бы как «глаголы на всех объектах типа» — ровно то,
		// чего селектор не даёт. Его охват — функция субъекта выдачи, и выразить её
		// строкой разрешения нечем.
		if r.CreatedBySubject {
			continue
		}
		switch r.Arm() {
		case ArmLabels, ArmAccessLabels:
			continue // Селектор нельзя выразить плоским permission.
		case ArmNames:
			for _, res := range r.Resources {
				for _, id := range r.ResourceNames {
					for _, v := range r.Verbs {
						if err := add(Permission(r.Module + "." + res + "." + id + "." + v)); err != nil {
							return nil, err
						}
					}
				}
			}
		case ArmAnchor:
			for _, res := range r.Resources {
				for _, v := range r.Verbs {
					if err := add(Permission(r.Module + "." + res + "." + wildcard + "." + v)); err != nil {
						return nil, err
					}
				}
			}
		}
	}
	return out, nil
}
