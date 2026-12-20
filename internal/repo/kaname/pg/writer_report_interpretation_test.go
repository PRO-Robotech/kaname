// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"strings"
	"testing"
	"time"
)

func TestR7InterpretationWriter(t *testing.T) {
	for _, tc := range []struct {
		name    string
		members int
		want    string
	}{
		{"at_limit", 5000, "0 из 1"}, {"above_limit", 5001, "1 из 1"}, {"empty", 0, "0 из 0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var results []wdResult
			if tc.members > 0 {
				results = []wdResult{{point: wdPoint{Objects: tc.members, Rules: 1}}}
			}
			report := renderWDReport(results, time.Second, true)
			if !strings.Contains(report, "точек выше модельного порога 5000 — "+tc.want) || !strings.Contains(report, "гистограмма не снималась") || strings.Contains(report, "наблюдаемости на этом режиме НЕТ") {
				t.Error("вывод о гистограмме без измерения")
			}
		})
	}
}
