// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package relverdict_test

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/scalegrid"
)

// Трасса независима от verdictCapture: его reset не может стереть исходный Ask,
// прогрев, повторы и EXPLAIN. Внешние вызовы проходят через настоящий pgx.Tx.
type strengthUnitsTx struct {
	pgx.Tx
	statements []string
}

func (tx *strengthUnitsTx) QueryRow(ctx context.Context, sql string, args ...any) pgx.Row {
	tx.statements = append(tx.statements, sql)
	return tx.Tx.QueryRow(ctx, sql, args...)
}

func (tx *strengthUnitsTx) Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
	tx.statements = append(tx.statements, sql)
	return tx.Tx.Query(ctx, sql, args...)
}

// Окно ограничено двумя реально исполненными запросами прибора, а не
// арифметическим вычитанием единицы из проверяемого счётчика calls.
func strengthUnitsProductWindows(t *testing.T, statements []string) []int64 {
	t.Helper()
	var counters []int
	for i, sql := range statements {
		if strings.Contains(sql, "FROM pg_stat_xact_all_tables") {
			counters = append(counters, i)
		}
	}
	if len(counters) == 0 || len(counters)%2 != 0 {
		t.Fatalf("прибор не создал пары границ SQL: %v", counters)
	}
	var windows []int64
	for i := 0; i < len(counters); i += 2 {
		product := statements[counters[i]+1 : counters[i+1]]
		if len(product) == 0 {
			t.Fatal("между запросами прибора нет продуктовых SQL")
		}
		for _, sql := range product {
			if strings.HasPrefix(strings.TrimSpace(sql), "EXPLAIN ") {
				t.Fatal("EXPLAIN попал в окно продуктового вызова")
			}
		}
		windows = append(windows, int64(len(product)))
	}
	return windows
}

func strengthUnitsOccurrences(statements []string, exact string) int64 {
	var count int64
	for _, sql := range statements {
		if sql == exact {
			count++
		}
	}
	return count
}

func strengthUnitsExplains(statements []string) int64 {
	var count int64
	for _, sql := range statements {
		if strings.HasPrefix(strings.TrimSpace(sql), "EXPLAIN ") {
			count++
		}
	}
	return count
}

// N — размер микропосева, допустимый вход seedPoint/growN (int без минимума
// в 100000). N=100 взят с первой законной точки V; Pg=50 и доли 100/0 взяты с
// реальной оси Pg. Меняется только размер локальной фикстуры; глобальная сетка,
// SQL, роли и путь измерителя остаются теми же. Census.Verify подтверждает Given.
func strengthUnitsPoint(axis scalegrid.Axis, share int) scalegrid.StrengthPoint {
	return scalegrid.StrengthPoint{Axis: axis, N: 100, M: 0, L: 1, S: 7, K: 1, Pg: 50, AllowedShare: share}
}

func TestR7StrengthUnitsLiveAsk(t *testing.T) {
	if testing.Short() {
		t.Skip("integration")
	}
	ctx := context.Background()
	tx, capture := openProbeTx(t, ctx)
	f := newStrFixture(t, ctx, tx)
	p := strengthUnitsPoint(scalegrid.AxisV, 100)
	p.Pg = 0
	f.seedPoint(t, ctx, p)
	observed := &strengthUnitsTx{Tx: tx}
	r := measureStrengthPoint(t, ctx, observed, capture, f, p)
	axis, err := relverdict.LabelAxisForTest(strCatalogType, strModelType)
	if err != nil {
		t.Fatal(err)
	}
	actualAsks := strengthUnitsOccurrences(observed.statements, relverdict.VerdictQuerySQLForTest(axis))
	windows := strengthUnitsProductWindows(t, observed.statements)
	t.Run("lawful_producer_population", func(t *testing.T) {
		if len(r.asks) != 3 || len(windows) != 3 || actualAsks != 36 || strengthUnitsExplains(observed.statements) != 3 {
			t.Fatalf("не создан законный Ask producer: сценариев=%d окон=%d Ask=%d EXPLAIN=%d", len(r.asks), len(windows), actualAsks, strengthUnitsExplains(observed.statements))
		}
		for _, n := range windows {
			if n != 2 {
				t.Errorf("продуктовых SQL в начальном Ask: %d, требуется 2", n)
			}
		}
	})
	t.Run("product_SQL_excludes_counter", func(t *testing.T) {
		if len(windows) != len(r.asks) {
			t.Fatal("не совпали реальные окна и вопросы")
		}
		for i, a := range r.asks {
			if a.calls != windows[i] {
				t.Errorf("%s: calls=%d, реально продуктовых SQL между границами прибора=%d", a.mode, a.calls, windows[i])
			}
		}
	})
	t.Run("census_records_actual_Ask", func(t *testing.T) {
		if r.census.VerdictsAsked != actualAsks {
			t.Errorf("census Ask=%d, реально исполнено Ask=%d", r.census.VerdictsAsked, actualAsks)
		}
	})
}

func TestR7StrengthUnitsLiveList(t *testing.T) {
	if testing.Short() {
		t.Skip("integration")
	}
	for _, share := range []int{100, 0} {
		t.Run(fmt.Sprintf("share_%d", share), func(t *testing.T) {
			ctx := context.Background()
			tx, capture := openProbeTx(t, ctx)
			f := newStrFixture(t, ctx, tx)
			p := strengthUnitsPoint(scalegrid.AxisPg, share)
			f.seedPoint(t, ctx, p)
			observed := &strengthUnitsTx{Tx: tx}
			r := measureStrengthPoint(t, ctx, observed, capture, f, p)
			if len(r.asks) != 1 {
				t.Fatal("не создан один сценарий List")
			}
			a := r.asks[0]
			windows := strengthUnitsProductWindows(t, observed.statements)
			axis, err := relverdict.LabelAxisForTest(strCatalogType, strModelType)
			if err != nil {
				t.Fatal(err)
			}
			t.Run("lawful_producer_population", func(t *testing.T) {
				if len(windows) != 1 || strengthUnitsExplains(observed.statements) != 1 || strengthUnitsOccurrences(observed.statements, relverdict.ListQuerySQLForTest(axis)) != int64(a.sweeps) {
					t.Fatal("не совпали одно окно List, его заходы и один EXPLAIN")
				}
				if windows[0] != int64(a.sweeps+1) {
					t.Errorf("продуктовых SQL %d, заходов %d и одно чтение каталога", windows[0], a.sweeps)
				}
				if share == 100 && a.sweeps != 1 {
					t.Errorf("законный близнец не дал один заход: %d", a.sweeps)
				}
				if share == 0 && a.sweeps <= 1 {
					t.Errorf("не создано несколько заходов List: %d", a.sweeps)
				}
			})
			t.Run("product_SQL_excludes_counter", func(t *testing.T) {
				if len(windows) != 1 {
					t.Fatal("нет окна вызова List")
				}
				if a.calls != windows[0] {
					t.Errorf("List calls=%d, продуктовых SQL между границами прибора=%d", a.calls, windows[0])
				}
			})
			t.Run("census_distinguishes_List_from_Ask", func(t *testing.T) {
				if r.census.VerdictsAsked != 1 {
					t.Errorf("census List=%d, реально исполнен один List", r.census.VerdictsAsked)
				}
			})
		})
	}
}
