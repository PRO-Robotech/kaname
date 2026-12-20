// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package deploy_test

import (
	"fmt"
	"sort"
	"testing"

	"github.com/prometheus/prometheus/promql/parser"
	"github.com/stretchr/testify/require"

	"github.com/PRO-Robotech/kaname/internal/testsupport/alertpolicy"
)

// Имя должно встречаться в селекторе условия правила. Подпись и текст
// аннотации в анализе не участвуют. Ячейки ключей проверяются отдельно.
func missingSeriesAlerts(rules []alertRule) ([]string, error) {
	type link struct{ family, alert string }
	found := map[link]bool{}
	for _, rule := range rules {
		expr, err := promqlParser.ParseExpr(rule.Expr)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", rule.Alert, err)
		}
		parser.Inspect(expr, func(node parser.Node, _ []parser.Node) error {
			if v, ok := node.(*parser.VectorSelector); ok {
				name := v.Name
				if name == "kaname_authz_check_duration_seconds_bucket" {
					name = "kaname_authz_check_duration_seconds"
				}
				found[link{name, rule.Alert}] = true
			}
			return nil
		})
	}
	var missing []string
	expected, _ := alertpolicy.Inventory()
	for family, alerts := range expected {
		for _, alert := range alerts {
			if !found[link{family, alert}] {
				missing = append(missing, family+" → "+alert)
			}
		}
	}
	sort.Strings(missing)
	return missing, nil
}

func TestServiceSeriesUseDeliveredAlerts(t *testing.T) {
	profiles := alertRenders(t)
	require.NotEmpty(t, profiles)
	for _, profile := range profiles {
		t.Run(profile.name, func(t *testing.T) {
			rules, objects := chartAlertRules(t, renderStandaloneChart(t, profile.chain, profile.sets...))
			require.Equal(t, 1, objects)
			require.NotEmpty(t, rules)
			missing, err := missingSeriesAlerts(rules)
			require.NoError(t, err)
			require.Empty(t, missing)
			expected, _ := alertpolicy.Inventory()
			t.Logf("правил %d, семейств под контролем %d", len(rules), len(expected))
			const alert = "KanameAccessKeySignCountRegressed"
			const lost = "kaname_access_key_sign_count_regressions_total → " + alert
			var without []alertRule
			for _, r := range rules {
				if r.Alert != alert {
					without = append(without, r)
				}
			}
			missing, err = missingSeriesAlerts(without)
			require.NoError(t, err)
			require.Equal(t, []string{lost}, missing)
			wrong := append(without, alertRule{Alert: alert, Expr: "kaname_access_key_events_total > 0"})
			missing, err = missingSeriesAlerts(wrong)
			require.NoError(t, err)
			require.Equal(t, []string{lost}, missing)
		})
	}
}
