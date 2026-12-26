// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package check_test

import (
	"io/fs"
	"strings"
	"testing"

	"github.com/PRO-Robotech/kaname/internal/check"
	"github.com/PRO-Robotech/kaname/internal/migrations"
	"github.com/stretchr/testify/require"
)

func TestRoleSubtableGate_EveryMigrationWritingRoleSubtablesEmitsTheEvent(t *testing.T) {
	t.Parallel()
	entries, err := fs.ReadDir(migrations.FS, ".")
	require.NoError(t, err)
	corpus := make(check.TreeCorpus, len(entries))
	for _, entry := range entries {
		body, err := migrations.FS.ReadFile(entry.Name())
		require.NoError(t, err)
		corpus[entry.Name()] = string(body)
	}
	findings, census, err := check.AuditRoleSubtableWriters(corpus)
	require.NoError(t, err)
	t.Logf("осмотрено миграций %d, секций %d, граница %s, новых файлов %d, разделов с записью %d, с вызовом %d; ранние писатели %v",
		census.Files, census.Sections, census.Floor, census.Future, census.Writers, census.Calling, census.Historical)
	require.Equal(t, len(entries), census.Files)
	require.Subset(t, census.Historical, []string{
		"0001_initial.sql",
		"20260914120000_role_read_relation_leaves_the_catalog.sql",
		"20261018030000_rule_selector_carries_its_verbs.sql",
	})
	require.ElementsMatch(t, []string{"20261226010000_binding_inventory.sql", "20261226020000_parallel_registration.sql"}, census.ReviewedReads)
	require.Empty(t, findings)
}

func TestRoleSubtableGateRejectsChangedDynamicConsumers(t *testing.T) {
	t.Parallel()
	const floor = "CREATE FUNCTION kaname.resource_journal_emit_role_composition(text[]) RETURNS integer LANGUAGE sql AS $$ SELECT 1 $$;"
	for _, edit := range []struct{ file, before, after string }{
		{"20261226010000_binding_inventory.sql", "FROM kaname.%2$I r WHERE", "FROM kaname.%2$I r WHERE false; DELETE FROM kaname.%2$I r WHERE"},
		{"20261226020000_parallel_registration.sql", "LOCK TABLE ONLY kaname.%I IN %s MODE NOWAIT", "DELETE FROM kaname.%I"},
	} {
		t.Run(edit.file, func(t *testing.T) {
			body, err := migrations.FS.ReadFile(edit.file)
			require.NoError(t, err)
			changed := strings.Replace(string(body), edit.before, edit.after, 1)
			require.NotEqual(t, string(body), changed)
			for _, sample := range []struct{ file, text string }{
				{edit.file, changed},
				{"20261228120000_copy.sql", string(body)},
			} {
				findings, census, err := check.AuditRoleSubtableWriters(check.TreeCorpus{
					"20261214100000_emitter.sql": floor, sample.file: sample.text,
				})
				require.NoError(t, err)
				require.Empty(t, census.ReviewedReads)
				require.Len(t, findings, 1)
				require.Contains(t, findings[0], "динамическое имя")
			}
		})
	}
}

func TestRoleSubtableGateChecksEachGooseSection(t *testing.T) {
	t.Parallel()
	const call = "SELECT kaname.resource_journal_emit_role_composition(ARRAY['r']);"
	const write = `DELETE FROM ONLY "kaname"."role_verb" WHERE role_id = 'r';`
	const floor = `CREATE FUNCTION kaname.resource_journal_emit_role_composition(text[]) RETURNS integer LANGUAGE sql AS $$ SELECT 1 $$;`
	tests := []struct {
		name, header, up, down, finding string
	}{
		{name: "правомерный вызов в обоих разделах", up: write + call, down: write + call},
		{name: "вызов только в Up", up: call, down: write, finding: "[Down] role_verb"},
		{name: "вызов только в Down", up: write, down: call, finding: "[Up] role_verb"},
		{name: "вызов в комментарии", up: write + "\n-- " + call, finding: "[Up] role_verb"},
		{name: "объявление не считается вызовом", up: write + floor, finding: "[Up] role_verb"},
		{name: "удаление функции не считается вызовом", up: write + "DROP FUNCTION kaname.resource_journal_emit_role_composition(text[]);", finding: "[Up] role_verb"},
		{name: "без общей транзакции", header: migrations.SectionMarkerStem + "NO TRANSACTION\n", up: write + call, finding: "без общей транзакции"},
		{name: "динамическая запись", up: `DO $$ BEGIN EXECUTE format('DELETE FROM kaname.%I', 'role_verb'); END $$;`, finding: "динамическое имя"},
		{name: "сторонняя таблица", up: "UPDATE kaname.role_verb_backup SET v = 1;"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			sections := func(up, down string) string {
				return migrations.SectionUpMarker + "\n" + up + "\n" + migrations.SectionDownMarker + "\n" + down
			}
			findings, census, err := check.AuditRoleSubtableWriters(check.TreeCorpus{
				"20261214100000_emitter.sql": sections(floor, ""),
				"20261214110000_writes.sql":  tc.header + sections(tc.up, tc.down),
			})
			require.NoError(t, err)
			require.Equal(t, 4, census.Sections)
			if tc.finding == "" {
				require.Empty(t, findings)
			} else {
				require.Len(t, findings, 1)
				require.Contains(t, findings[0], tc.finding)
			}
		})
	}
	_, _, err := check.AuditRoleSubtableWriters(nil)
	require.Error(t, err)
}
