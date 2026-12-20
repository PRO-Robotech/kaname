// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package alertpolicy связывает семейства метрик Kaname с поставляемыми правилами
// или решением об отдельной диагностике. Источники и выражения проверяются независимо.
package alertpolicy

import (
	_ "embed"
	"encoding/json"
	"strings"
)

// Решения хранятся как данные. Список групп сохраняет повторы для проверки.
//
//go:embed decisions.json
var decisions []byte

// Inventory сверяет однозначность решения и возвращает свежие карты для тестов.
func Inventory() (map[string][]string, map[string]string) {
	var groups []struct {
		Families []string `json:"families"`
		Alerts   []string `json:"alerts"`
		Reason   string   `json:"reason"`
	}
	if err := json.Unmarshal(decisions, &groups); err != nil {
		panic(err)
	}
	rules := make(map[string][]string)
	diagnostic := make(map[string]string)
	for _, group := range groups {
		if len(group.Families) == 0 || (len(group.Alerts) > 0) == (strings.TrimSpace(group.Reason) != "") {
			panic("для каждой группы метрик нужны либо правила, либо обоснование диагностики")
		}
		for _, name := range group.Families {
			if name == "" || rules[name] != nil || diagnostic[name] != "" {
				panic("пустое или повторное имя семейства метрик: " + name)
			}
			if len(group.Alerts) > 0 {
				rules[name] = group.Alerts
			} else {
				diagnostic[name] = group.Reason
			}
		}
	}
	return rules, diagnostic
}
