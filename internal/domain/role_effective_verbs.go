// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package domain

import "slices"

// Превью включает глаголы действующих сегментов роли. Подстановка раскрывается
// по ресурсам с действующим якорем. Правила без адресуемых ресурсов используют
// общий словарь, а явный глагол ярусной пары определяет каталог.

// verbDisplayPrecedence — порядок ПОКАЗА глаголов в превью; глаголы вне этого
// списка сортируются после, стабильно.
//
// Это НЕ словарь глаголов и не утверждение об их составе: список не обязан
// перечислять всё, что бывает, поэтому глагол расширенного типа здесь не
// «отсутствует», а попадает в детерминированный хвост. Прежняя редакция была
// ОДНОВРЕМЕННО и словарём разворота подстановки — из-за чего расходилась с
// материализацией; разворот отсюда убран, осталось только старшинство вывода.
var verbDisplayPrecedence = []string{"get", "list", "create", "update", "delete"}

// EditorDeleteVerb is the qualifier appended to an editor-tier role's effective
// verbs (delete of in-scope leaf objects, not the anchor).
const EditorDeleteVerb = "delete*"

// EditorDeleteNote is the verbatim explanation of the editor delete-qualifier.
const EditorDeleteNote = "co-materialized on in-scope leaf objects, NOT on the account/project anchor itself"

// TypeVerbLookup — набор глаголов, объявленный типом (module, resource);
// ok=false, когда пара не резолвится ни в один известный тип.
//
// Приходит ПАРАМЕТРОМ, а не импортом таблицы: владельцем таблицы остаётся authzmap,
// а домен — без внешних зависимостей (см. rule_verbs.go, «pure domain»).
type TypeVerbLookup func(module, resource string) (verbs []string, ok bool)

// WithCommonFallback оборачивает lookup так, что пара-ПОДСТАНОВКА получает
// словарь, ОБЩИЙ для всех ресурсов.
//
// Это решение ВЫЗЫВАЮЩЕГО, не домена: правило-подстановка (`*.*` роли-
// суперпользователя) своего набора не имеет by construction — перечислить
// ресурсы подстановки домену нечем, каталог ему не принадлежит, — а пустое
// превью читалось бы как «роль ничего не даёт».
//
// # Запасной словарь даётся ПОДСТАНОВКЕ, а не всякому промаху (kacho#1814)
//
// Прежде его получала ЛЮБАЯ нерезолвящаяся пара, и это переворачивало смысл
// снятия ресурса: правило, называющее снятый `compute.disk`, разворачивалось в
// глаголы ВСЕЙ платформы, то есть после снятия превью показывало не «меньше», а
// БОЛЬШЕ. Роль обещала арендатору то, чего материализация не даёт, и обещала
// тем громче, чем уже правило.
//
// Различает ФОРМА пары, а не исход резолва: подстановка называет «все» и потому
// законно берёт общий словарь; названный ресурс называет ОДИН тип, и если этого
// типа нет — давать нечего. Промах названной пары остаётся промахом
// (`ok=false`), и вызывающий разворачивает её ни во что.
func WithCommonFallback(lookup TypeVerbLookup, common []string) TypeVerbLookup {
	return func(module, resource string) ([]string, bool) {
		if lookup != nil {
			if verbs, ok := lookup(module, resource); ok {
				return verbs, true
			}
		}
		if module == wildcard || resource == wildcard {
			return common, true
		}
		return nil, false
	}
}

// ruleVerbSet — набор, в который разворачивается подстановка ЭТОГО правила:
// ОБЪЕДИНЕНИЕ наборов типов, которые правило адресует.
//
// Правило адресует Module × Resources, и обе оси допускают подстановку. Перечислить
// ресурсы модуля домен не может (каталог ему не принадлежит), поэтому такая пара
// уходит в lookup как есть и решение о ней принимает вызывающий.
func (r Rule) ruleVerbSet(lookup TypeVerbLookup) []string {
	if lookup == nil {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, res := range r.Resources {
		verbs, ok := lookup(r.Module, res)
		if !ok {
			continue
		}
		for _, v := range verbs {
			if seen[v] {
				continue
			}
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}

type previewSegment struct {
	objectType string
	verb       string
}

type rolePreviewSegments struct {
	unresolved map[previewSegment]struct{}
	tierOnly   []string
}

// SetPreviewSegments records the projection read alongside the role.
// An empty result records a successful observation.
func (r *Role) SetPreviewSegments(unresolved []RoleSegment, tierOnly []string) {
	segments := make(map[previewSegment]struct{}, len(unresolved))
	for _, segment := range unresolved {
		segments[previewSegment{objectType: segment.ObjectType, verb: segment.Verb}] = struct{}{}
	}
	r.previewSegments = &rolePreviewSegments{unresolved: segments, tierOnly: slices.Clone(tierOnly)}
}

func (r Role) HasPreviewSegments() bool {
	return r.previewSegments != nil
}

func (s *rolePreviewSegments) holds(module, resource, verb string) bool {
	ref := RoleRuleRef{Module: module, Resource: resource}
	_, missing := s.unresolved[previewSegment{objectType: ref.Dotted(), verb: verb}]
	return !missing
}

func (s *rolePreviewSegments) holdsVerb(rule Rule, verb string, lookup TypeVerbLookup) bool {
	tierOnly := lookup != nil && slices.Contains(s.tierOnly, verb)
	for _, resource := range rule.Resources {
		if s.holds(rule.Module, resource, verb) {
			return true
		}
		if tierOnly {
			verbs, known := lookup(rule.Module, resource)
			if known && !slices.Contains(verbs, verb) {
				return true
			}
		}
	}
	return false
}

// expandedVerbSet includes each verb supported by the observed role projection.
func (r Role) expandedVerbSet(lookup TypeVerbLookup) (set map[string]bool, wildcardGrant bool) {
	set = map[string]bool{}
	for _, rule := range r.Rules {
		addressed := r.previewSegments != nil && rule.Module != wildcard &&
			len(rule.Resources) > 0 && !slices.Contains(rule.Resources, wildcard)
		for _, rawVerb := range rule.Verbs {
			if rawVerb == wildcard {
				ruleLookup := lookup
				if addressed && lookup != nil {
					ruleLookup = func(module, resource string) ([]string, bool) {
						if !r.previewSegments.holds(module, resource, "") {
							return nil, false
						}
						return lookup(module, resource)
					}
				}
				verbs := rule.ruleVerbSet(ruleLookup)
				wildcardGrant = wildcardGrant || !addressed || len(verbs) != 0
				for _, verb := range verbs {
					set[NormalizeVerb(verb)] = true
				}
				continue
			}
			verb := NormalizeVerb(rawVerb)
			if !addressed || r.previewSegments.holdsVerb(rule, verb, lookup) {
				set[verb] = true
			}
		}
	}
	return set, wildcardGrant
}

// orderVerbs returns the verbs of set in canonical display order, verbs outside
// the precedence list appended in deterministic (sorted) order.
func orderVerbs(set map[string]bool) []string {
	out := make([]string, 0, len(set))
	seen := map[string]bool{}
	for _, c := range verbDisplayPrecedence {
		if set[c] {
			out = append(out, c)
			seen[c] = true
		}
	}
	// deterministic tail for any verb outside the display precedence.
	extra := make([]string, 0)
	for v := range set {
		if !seen[v] {
			extra = append(extra, v)
		}
	}
	sortStrings(extra)
	return append(out, extra...)
}

// OrderVerbsForDisplay возвращает глаголы в КАНОНИЧЕСКОМ порядке показа: сперва
// старшинство (get/list/create/update/delete), затем всё остальное — стабильно, по
// алфавиту.
//
// Точка порядка ОДНА на всё превью и на публичное поле каталога. Порядок этих
// поверхностей — часть контракта: его читают существующие клиенты. Пока он жил
// внутри превью, поле каталога брало порядок из своего источника — и смена
// источника на пересечение наборов молча переставила бы значения по алфавиту.
func OrderVerbsForDisplay(verbs []string) []string {
	set := make(map[string]bool, len(verbs))
	for _, v := range verbs {
		set[NormalizeVerb(v)] = true
	}
	return orderVerbs(set)
}

// AuthoredVerbs returns the displayed verbs from the role's authored rules.
// With an observed projection, only supported named segments contribute.
func (r Role) AuthoredVerbs(lookup TypeVerbLookup) []string {
	set, _ := r.expandedVerbSet(lookup)
	return orderVerbs(set)
}

// isEditorTier — роль-редактор: правку даёт, удаления и подстановки `*` не
// называет (администратор удаление уже несёт), и правка у неё ВЛЕЧЁТ удаление.
//
// Последнее условие — то же, что у материализации (`RulePolicy.UpdateImpliesDelete`,
// kaname#1006): роль модуля удаление к правке не получает, и превью, обещавшее
// ей `delete*`, разошлось бы с выданным.
func (r Role) isEditorTier(lookup TypeVerbLookup) bool {
	if !PolicyOfRole(r.IsSystem, r.OwnerModule).UpdateImpliesDelete() {
		return false
	}
	set, wildcard := r.expandedVerbSet(lookup)
	return !wildcard && set["update"] && !set["delete"]
}

// EffectiveVerbs is AuthoredVerbs plus the editor `delete*` qualifier for an
// editor-tier role.
func (r Role) EffectiveVerbs(lookup TypeVerbLookup) []string {
	authored := r.AuthoredVerbs(lookup)
	if r.isEditorTier(lookup) {
		return append(authored, EditorDeleteVerb)
	}
	return authored
}

// VerbNotes returns the per-verb clarifications for the effective preview. Only
// the editor `delete*` qualifier carries a note today.
func (r Role) VerbNotes(lookup TypeVerbLookup) map[string]string {
	if r.isEditorTier(lookup) {
		return map[string]string{EditorDeleteVerb: EditorDeleteNote}
	}
	return map[string]string{}
}

// sortStrings — tiny in-place ascending sort (avoids importing sort for one call).
func sortStrings(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j-1] > s[j]; j-- {
			s[j-1], s[j] = s[j], s[j-1]
		}
	}
}
