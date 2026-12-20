// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package relverdict_test

import (
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/scalegrid"
)

func TestR7InterpretationMatrix(t *testing.T) {
	// Проверяется вывод по синтетическим точкам. Сканирование дерева здесь не требуется.
	prov := scalegrid.Provenance{RunCommand: "synthetic", Fingerprint: scalegrid.Fingerprint{Composition: "fixture", Content: "fixture"}}
	render := func(t *testing.T, results []matrixResult) string {
		t.Helper()
		body, err := renderMatrixReport(prov, results, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		return body
	}

	for _, tc := range []struct {
		name  string
		upper int64
		want  string
	}{
		{"discarded_rows_grow", 500, "выше обоих порогов"},
		{"moderate", 50, "в пределах логарифмического порога"},
		{"equal", 10, "в пределах плоского порога"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			results := syntheticMatrix(10, 10, time.Second, time.Second, "plan", "plan")
			op := results[1].ops[opCheck]
			op.touched = tc.upper
			op.removed = tc.upper - op.rows
			results[1].ops[opCheck] = op
			body := render(t, results)
			_, summary, found := strings.Cut(body, "ГЛАВНЫЙ ВОПРОС")
			_, deny, hasDeny := strings.Cut(summary, string(opCheck))
			line, _, _ := strings.Cut(deny, "\n")
			if !found || !hasDeny || !strings.Contains(body, "ВЕРДИКТ по «тронуто» — "+tc.want) || !strings.Contains(line, tc.want) {
				t.Errorf("нет согласованного вывода по touched %d", tc.upper)
			}
		})
	}
	if !strings.Contains(growthVerdict(0, 10, 1000), "не установлено") {
		t.Error("нулевой замер даёт оценку роста")
	}
	for _, shape := range []string{"", " ", "plan", "another", "план не разобран", "plan | план не разобран"} {
		t.Run("plan_"+shape, func(t *testing.T) {
			results := syntheticMatrix(10, 10, time.Second, 890*time.Millisecond, "plan", shape)
			body := render(t, results)
			if strings.Contains(body, "План НЕ МЕНЯЛСЯ") || strings.Contains(body, "совпали сводки типов доступа и отношений") != (shape == "plan") || !strings.Contains(body, "p50 ×0.89") {
				t.Error("проверить форму плана и отношение p50")
			}
			if strings.Contains(shape, "не разобран") && !strings.Contains(body, "сводка недоступна") {
				t.Error("проверить форму плана и отношение p50")
			}
		})
	}
	for _, tc := range []struct {
		name   string
		tables []tableCount
		want   string
	}{
		{"users_first", []tableCount{{table: "users", rows: 17}, {table: "other", rows: 112}}, "17"},
		{"users_absent", nil, "нет данных"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			points := syntheticMatrix(10, 10, time.Second, time.Second, "plan", "plan")
			points[1].tables = tc.tables
			body := render(t, points)
			if !strings.Contains(body, "Строк в таблице users на последней точке: "+tc.want+"\n") || strings.Contains(body, "РАЗЛИЧНЫХ СУБЪЕКТОВ —") {
				t.Error("перепись users не измеряет число различных субъектов")
			}
		})
	}
	for _, tc := range []struct {
		name  string
		index int
		kind  opKind
	}{
		{"missing_lower", 0, opRead},
		{"missing_middle", 1, opWrite},
		{"missing_upper", 2, opCheck},
		{"empty_upper", 2, opRevoke},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pair := syntheticMatrix(10, 10, time.Second, time.Second, "plan", "plan")
			mid := syntheticMatrix(10, 10, time.Second, time.Second, "plan", "plan")[0]
			mid.dbRows = 100000
			points := []matrixResult{pair[0], mid, pair[1]}
			if tc.name == "empty_upper" {
				points[tc.index].ops[tc.kind] = opResult{kind: tc.kind}
			} else {
				delete(points[tc.index].ops, tc.kind)
			}
			if body, err := renderMatrixReport(prov, points, 0); err == nil || body != "" {
				t.Error("отчёт выдал результат без измерения операции")
			}
		})
	}
	t.Run("no_volume_growth", func(t *testing.T) {
		points := syntheticMatrix(10, 10, time.Second, time.Second, "plan", "plan")
		points[1].dbRows = points[0].dbRows
		if body, err := renderMatrixReport(prov, points, 0); err == nil || body != "" {
			t.Error("объём не вырос, а отчёт дал оценку роста")
		}
	})
	if _, err := renderMatrixReport(prov, nil, 0); err == nil {
		t.Error("при пустой сетке нужен отказ")
	}
}

func TestR7InterpretationScaleGrid(t *testing.T) {
	for _, tc := range []struct {
		name         string
		rows, tuples int64
	}{{"same", 10, 10}, {"different", 10, 40}, {"absent", 0, 0}} {
		t.Run(tc.name, func(t *testing.T) {
			report := renderReport([][]pointResult{{{point: scalegrid.Point{Axis: scalegrid.AxisN, N: 1}, rows: tc.rows, tuples: tc.tuples}}}, time.Second)
			if strings.Contains(report, "ЗАКОННО И ОЖИДАЕМО") || !strings.Contains(report, "Причина расхождения не измерялась") {
				t.Error("безусловный вывод о причине расхождения")
			}
		})
	}
}

func TestR7InterpretationDenials(t *testing.T) {
	t.Run("empty", func(t *testing.T) {
		var b strings.Builder
		renderVerdictAxis(&b, nil)
		if !strings.Contains(b.String(), "Нет данных для оси вердиктов") {
			t.Error("нет данных о вердиктах")
		}
	})
	t.Run("measured_zero_delta", func(t *testing.T) {
		var b strings.Builder
		r := strPointResult{point: scalegrid.StrengthPoint{Axis: scalegrid.AxisV, N: 1}, asks: []askResult{
			{mode: scalegrid.AskAllow, touched: 10, invocations: 1, plan: "index"},
			{mode: scalegrid.AskDenyLabel, touched: 10, invocations: 1},
		}}
		renderVerdictAxis(&b, []strPointResult{r})
		if strings.Contains(b.String(), "нет данных для дельты") || !strings.Contains(b.String(), "+0 ") || !strings.Contains(b.String(), "allow [index]") {
			t.Error("нулевая измеренная дельта потеряна")
		}
	})
	for _, tc := range []struct {
		name string
		verb int64
		want string
	}{{"less", 1, "меньше"}, {"greater", 15, "больше"}, {"same", 10, "равно"}, {"absent", 0, "нет данных"}} {
		t.Run(tc.name, func(t *testing.T) {
			var b strings.Builder
			r := strPointResult{point: scalegrid.StrengthPoint{Axis: scalegrid.AxisV, N: 1}, asks: []askResult{{mode: scalegrid.AskDenyLabel, touched: 10, invocations: 1}}}
			if tc.verb != 0 {
				r.asks = append(r.asks, askResult{mode: scalegrid.AskDenyVerb, touched: tc.verb, invocations: 1})
			}
			renderVerdictAxis(&b, []strPointResult{r})
			if !strings.Contains(b.String(), "нет данных для дельты") || strings.Contains(b.String(), "allow []") {
				t.Error("пропуск allow выдан за численный замер")
			}
			if !strings.Contains(b.String(), "deny(глагол) — "+tc.want) || strings.Contains(b.String(), "обязан быть ДЕШЕВЛЕ") {
				t.Error("порядок touched не подтверждён парой отказов")
			}
		})
	}
}

func TestR7InterpretationList(t *testing.T) {
	for _, tc := range []struct {
		name   string
		sweeps int
	}{{"absent", 0}, {"one", 1}, {"many", 4}} {
		t.Run(tc.name, func(t *testing.T) {
			var b strings.Builder
			r := strPointResult{point: scalegrid.StrengthPoint{Axis: scalegrid.AxisPg, Pg: 10}, asks: []askResult{{mode: scalegrid.AskAllow, sweeps: tc.sweeps, rows: 30, invocations: 1}}}
			renderListAxis(&b, []strPointResult{r})
			if strings.Contains(b.String(), "нет данных List") != (tc.sweeps == 0) {
				t.Error("отсутствие обхода List перепутано с численным результатом")
			}
			if strings.Contains(b.String(), "Стоимость ВЫЗОВА читается") || !strings.Contains(b.String(), "Сумма по всем заходам не измерялась") {
				t.Error("первый план экстраполирован на весь вызов")
			}
		})
	}
}
