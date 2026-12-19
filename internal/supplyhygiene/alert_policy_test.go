// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package supplyhygiene

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/require"

	"github.com/PRO-Robotech/corelib/grpcsrv"
	"github.com/PRO-Robotech/kaname/internal/observability/metrics"
	"github.com/PRO-Robotech/kaname/internal/testsupport/alertpolicy"
)

// Векторы без наблюдений могут отсутствовать в выдаче /metrics. Проверяем
// объявления в коде вместе с дескрипторами внешних коллекторов службы.
func TestServiceSeriesHaveAlertDecisions(t *testing.T) {
	series, census, err := collectServiceSeries(filepath.Join(serviceRoot, serviceMetricsPkg))
	require.NoError(t, err)
	require.NotEmpty(t, series)
	reg := metrics.NewRegistry()
	reg.RegisterPoolStats("primary", nil)
	_, err = grpcsrv.NewServerLatency(reg.Registerer())
	require.NoError(t, err)
	collector, ok := reg.Registerer().(prometheus.Collector)
	require.True(t, ok)
	descs := make(chan *prometheus.Desc)
	go func() {
		defer close(descs)
		collector.Describe(descs)
	}()
	nameRE := regexp.MustCompile(`^Desc\{fqName: "([^"]+)"`)
	var missing []string
	for desc := range descs {
		m := nameRE.FindStringSubmatch(desc.String())
		if len(m) != 2 {
			missing = append(missing, desc.String())
			continue
		}
		if seriesShape.MatchString(m[1]) {
			series[m[1]] = "реестр службы"
		}
	}
	require.Empty(t, missing, "имена дескрипторов не разобраны")
	require.Contains(t, series, "kaname_db_pool_max_conns")
	require.Contains(t, series, "kacho_grpc_server_handled_total")
	alerts, diagnostic := alertpolicy.Rules(), alertpolicy.Diagnostics()
	findings := seriesWithoutDecision(series, alerts, diagnostic)
	t.Logf("файлов %d, объявлений %d, семейств с учётом реестра %d, с правилом %d, с обоснованием %d, расхождений %d", census.filesRead, census.declared, len(series), len(alerts), len(diagnostic), len(findings))
	require.Empty(t, findings)
}

func seriesWithoutDecision(series map[string]string, rules map[string][]string, decisions map[string]string) []string {
	var findings []string
	for name, where := range series {
		targets, exists := rules[name]
		reason, diagnosed := decisions[name]
		if exists == diagnosed || exists && len(targets) == 0 || diagnosed && strings.TrimSpace(reason) == "" {
			findings = append(findings, fmt.Sprintf("%s (%s)", name, where))
		}
	}
	for name := range rules {
		if _, ok := series[name]; !ok {
			findings = append(findings, "нет объявления "+name)
		}
	}
	for name := range decisions {
		if _, ok := series[name]; !ok {
			findings = append(findings, "устаревшее решение "+name)
		}
	}
	sort.Strings(findings)
	return findings
}

func TestServiceSeriesDecisionInjection(t *testing.T) {
	dir := t.TempDir()
	const source = `package metrics
 const Namespace="kaname"
 var c=prometheus.NewCounter(prometheus.CounterOpts{Name: Namespace+"_added_total"})
 var d=prometheus.NewDesc(Namespace+"_collected_total","",nil,nil)`
	require.NoError(t, os.WriteFile(filepath.Join(dir, "metrics.go"), []byte(source), 0o600))
	series, _, err := collectServiceSeries(dir)
	require.NoError(t, err)
	require.Len(t, series, 2)
	rules := map[string][]string{"kaname_collected_total": {"Example"}}
	diagnostics := map[string]string{"kaname_added_total": "объяснение"}
	require.Empty(t, seriesWithoutDecision(series, rules, diagnostics))
	require.Len(t, seriesWithoutDecision(series, rules, nil), 1)
	require.Len(t, seriesWithoutDecision(series, nil, diagnostics), 1)
	diagnostics["kaname_added_total"] = " "
	require.Len(t, seriesWithoutDecision(series, rules, diagnostics), 1)
	diagnostics["kaname_added_total"] = "объяснение"
	delete(series, "kaname_added_total")
	require.Len(t, seriesWithoutDecision(series, rules, diagnostics), 1)
}
