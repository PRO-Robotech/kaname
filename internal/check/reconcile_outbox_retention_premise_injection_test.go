// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package check

// reconcile_outbox_retention_premise_injection_test.go — доказательство, что
// гейт предпосылки СПОСОБЕН упасть и способен смолчать.
//
// Инъекция подаёт синтетический корпус в ЧИСТЫЙ разбор (`redriveSitesOfTree`):
// на настоящем дереве ни того, ни другого не показать, не сломав его. Обе
// стороны по каждой оси, и мир каждого случая отличается от близнеца ОДНИМ
// названным фактом — иначе неизвестно, что дало красное.

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// writeGoFixture кладёт синтетический прод-файл и возвращает его путь.
func writeGoFixture(t *testing.T, dir, name, body string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatalf("фикстура %s: %v", name, err)
	}
	return p
}

const redriveOverNeighbour = `package fixture

import "x/reconciler"

func wire(pool any) {
	rc, _ := reconciler.NewRedriveOnly(pool, reconciler.Config{
		Table:           clients.InviteMailTable,
		PartitionColumn: "recipient",
	})
	_ = rc
}
`

// Отличается от близнеца ВЫШЕ ровно одним фактом — названной таблицей.
const redriveOverThisQueue = `package fixture

import "x/reconciler"

func wire(pool any) {
	rc, _ := reconciler.NewRedriveOnly(pool, reconciler.Config{
		Table:           "kaname.resource_reconcile_outbox",
		PartitionColumn: "object_id",
	})
	_ = rc
}
`

// Законный близнец второго рода: имя конструктора совпадает, но пакет ЧУЖОЙ.
// Без него разбор, судящий по одному лишь имени метода, прошёл бы за исправный.
const foreignNewRedriveOnly = `package fixture

import "x/mailer"

func wire(pool any) {
	rc, _ := mailer.NewRedriveOnly(pool, mailer.Config{
		Table: "kaname.resource_reconcile_outbox",
	})
	_ = rc
}
`

func TestReconcileOutboxPremiseGateCanFailAndCanStaySilent(t *testing.T) {
	dir := t.TempDir()

	t.Run("оживитель над соседней очередью — молчание", func(t *testing.T) {
		f := writeGoFixture(t, dir, "neighbour.go", redriveOverNeighbour)
		sites, read, err := redriveSitesOfTree(dir, []string{f})
		if err != nil {
			t.Fatalf("разбор: %v", err)
		}
		if read != 1 {
			t.Fatalf("прочитано файлов %d, ожидался 1", read)
		}
		if len(sites) != 1 {
			t.Fatalf("мест построения %d, ожидалось 1 — разбор не узнаёт оживителя", len(sites))
		}
		if strings.Contains(sites[0].table, reconcileOutboxTable) {
			t.Fatalf("сосед принят за очередь сверки: таблица %q", sites[0].table)
		}
	})

	t.Run("оживитель над очередью сверки — находка", func(t *testing.T) {
		f := writeGoFixture(t, dir, "ours.go", redriveOverThisQueue)
		sites, _, err := redriveSitesOfTree(dir, []string{f})
		if err != nil {
			t.Fatalf("разбор: %v", err)
		}
		if len(sites) != 1 {
			t.Fatalf("мест построения %d, ожидалось 1", len(sites))
		}
		if !strings.Contains(sites[0].table, reconcileOutboxTable) {
			t.Fatalf("оживитель над очередью сверки НЕ распознан: таблица %q — гейт не способен упасть",
				sites[0].table)
		}
	})

	t.Run("чужой пакет с тем же именем конструктора — молчание", func(t *testing.T) {
		f := writeGoFixture(t, dir, "foreign.go", foreignNewRedriveOnly)
		sites, _, err := redriveSitesOfTree(dir, []string{f})
		if err != nil {
			t.Fatalf("разбор: %v", err)
		}
		if len(sites) != 0 {
			t.Fatalf("чужой пакет принят за оживителя очередей: %+v — гейт ловит имя, а не предмет", sites)
		}
	})

	t.Run("пробы в обход не берутся", func(t *testing.T) {
		f := writeGoFixture(t, dir, "ours_test.go", redriveOverThisQueue)
		sites, read, err := redriveSitesOfTree(dir, []string{f})
		if err != nil {
			t.Fatalf("разбор: %v", err)
		}
		if read != 0 || len(sites) != 0 {
			t.Fatalf("проба попала в обход: прочитано %d, мест %d — фикстура соседнего гейта стала бы находкой",
				read, len(sites))
		}
	})
}

func TestRetentionPremiseGateRecognizesSQLRedrive(t *testing.T) {
	const mailTable = "kaname.invite_mail_outbox"
	const reset = `UPDATE kaname.invite_mail_outbox SET attempt_count=CASE WHEN attempt_count >= $2 THEN 1 ELSE attempt_count+1 END
		WHERE id=$1 RETURNING attempt_count`
	query := func(sql string) string { return "tx.QueryRow(ctx, " + strconv.Quote(sql) + ")" }
	const reconcileTable = "kaname.resource_reconcile_outbox"
	const compensationTable = "kaname.provider_compensation_outbox"
	cases := []struct {
		name         string
		body         string
		table        string
		reconcile    bool
		compensation bool
	}{
		{"leased mail claim", query(reset), mailTable, false, false},
		{"leased reconcile claim", query(strings.Replace(reset, mailTable, reconcileTable, 1)), reconcileTable, true, false},
		{"leased compensation claim", query(strings.Replace(reset, mailTable, compensationTable, 1)), compensationTable, false, true},
		{"direct reset", query("UPDATE ONLY " + reconcileTable + " SET attempt_count=0 WHERE sent_at IS NULL"), reconcileTable, true, false},
		{"normal increment", query("UPDATE " + reconcileTable + " SET attempt_count=attempt_count+1 WHERE id=$1"), "", false, false},
		{"bounded increment", query("UPDATE " + reconcileTable + " SET attempt_count=least(attempt_count+1,$2) WHERE id=$1"), "", false, false},
		{"not a reset expression", query("UPDATE " + reconcileTable + " SET attempt_count=0+attempt_count WHERE id=$1"), "", false, false},
		{"case result still increments", query(strings.Replace(reset, "END", "END+attempt_count", 1)), "", false, false},
		{"commented SQL", query("/* " + reset + " */ SELECT 1"), "", false, false},
		{"SQL stored as text", query("SELECT '" + reset + "'"), "", false, false},
		{"ordinary query parameter", "tx.QueryRow(\"SELECT $1\", " + strconv.Quote(reset) + ")", "", false, false},
		{"logged SQL", "logger.Info(" + strconv.Quote(reset) + ")", "", false, false},
		{"unused SQL", "const unused = " + strconv.Quote(reset), "", false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := writeGoFixture(t, dir, "claim.go", "package fixture\nfunc claim() {\n"+tc.body+"\n}\n")
			sites, files, err := redriveSitesOfTree(dir, []string{path})
			if err != nil || files != 1 {
				t.Fatalf("redrive traversal read %d files, err %v", files, err)
			}
			if tc.table == "" {
				if len(sites) != 0 {
					t.Fatalf("a non-redrive call was included: %v", sites)
				}
				return
			}
			if len(sites) != 1 || sites[0].table != tc.table {
				t.Fatalf("redrive sites = %v, want one for %s", sites, tc.table)
			}
			if strings.Contains(sites[0].table, reconcileOutboxTable) != tc.reconcile ||
				namesCompensationQueue(sites[0].table) != tc.compensation {
				t.Fatalf("wrong retention subject for %s", sites[0].table)
			}
		})
	}
}
