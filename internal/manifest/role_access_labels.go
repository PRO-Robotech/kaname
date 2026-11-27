// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package manifest

import (
	"gopkg.in/yaml.v3"
)

// При разборе в map[string]string YAML превращает null в отсутствие карты,
// пропускает пары со значением null и приводит числа к строкам. Для селектора
// это меняет множество получателей. Форму проверяем по исходным узлам,
// размер карты и допустимые значения строк — обычной проверкой domain.Rule.
func validateAccessLabelNodes(doc *yaml.Node, roleIndex, ruleIndex, children int) []error {
	owner := []any{"roles", roleIndex, "rules", ruleIndex}
	var faults []error
	if err := validateAccessLabelNode(doc, owner); err != nil {
		faults = append(faults, err)
	}
	for i := range children {
		if err := validateAccessLabelNode(doc, append(owner, "children", i)); err != nil {
			faults = append(faults, err)
		}
	}
	return faults
}

func validateAccessLabelNode(doc *yaml.Node, steps []any) error {
	rule := doc
	for _, step := range steps {
		if rule == nil {
			return nil
		}
		var err error
		if rule, err = resolveAlias(rule); err != nil {
			return err
		}
		switch v := step.(type) {
		case string:
			rule = mapValue(rule, v)
		case int:
			rule = seqItem(rule, v)
		}
	}
	if rule == nil {
		return nil
	}
	rule, err := resolveAlias(rule)
	if err != nil {
		return err
	}
	node := mapValue(rule, "matchAccessLabels")
	if node == nil {
		return nil
	}
	coord := locate(doc, append(steps, "matchAccessLabels")...)
	for _, other := range []string{"matchLabels", "resourceNames", "createdBySubject"} {
		if mapValue(rule, other) != nil {
			return linkFault{kind: ErrRoleRuleInvalid, coord: coord, detail: "matchAccessLabels cannot combine with " + other}
		}
	}
	mapping, err := resolveAlias(node)
	if err != nil || mapping.Kind != yaml.MappingNode {
		return linkFault{kind: ErrShape, coord: coord, detail: "matchAccessLabels must be a map of strings"}
	}
	for i := 1; i < len(mapping.Content); i += 2 {
		value, err := resolveAlias(mapping.Content[i])
		if err != nil || value.Kind != yaml.ScalarNode || value.ShortTag() != "!!str" {
			return linkFault{kind: ErrShape, coord: coord, detail: "matchAccessLabels values must be strings"}
		}
	}
	return nil
}
