// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package check_test

// recovery_path_mark_writers_test.go — AWI-10 (задача PRO-Robotech/kaname#608):
// у отметки открытого пути два писателя, оба названы; третий — находка с
// координатой; пустой обход — отказ.

import (
	"strings"
	"testing"
	"testing/fstest"

	"github.com/PRO-Robotech/kaname/internal/check"
	"github.com/PRO-Robotech/kaname/internal/migrations"
)

// recoveryPathMark — объявление предмета. Имя колонки живёт здесь, в файле
// пробы, а не в коде гейта (шапка гейта).
var recoveryPathMark = check.RecoveryPathMarkDecl{
	Column:        "recovery_path_opened_at",
	ClearerFile:   "internal/repo/kaname/pg/recovery_code_repo.go",
	MigrationFile: "20261005030000_active_identity_has_a_way_in.sql",
}

func TestTheRecoveryPathMarkHasTwoNamedWriters(t *testing.T) {
	t.Parallel()
	// Оснастка проб (`internal/testsupport/`) — не прод-сборка: фикстура ставит
	// отметку так же, как ставил её `*_test.go` до выноса (kaname#816).
	// Предпосылку держит TestProbeToolingIsImportedOnlyByProbes.
	shipped, tooling := map[string]string{}, 0
	for rel, body := range prodGoFiles(t, moduleRoot(t)) {
		if !check.ShippedGoFile(rel) {
			tooling++
			continue
		}
		shipped[rel] = body
	}
	c, err := check.RecoveryPathMarkWriters(shipped, migrations.FS, recoveryPathMark)
	if err != nil {
		t.Fatalf("проверка НЕ ИСПОЛНЯЛАСЬ: %v", err)
	}
	t.Logf("перепись: файлов Go %d (оснастки проб снято с суда %d) · миграций %d · упоминаний в Go %d · снимающих %v · миграций, называющих отметку, %v · доказанных чтений %v",
		c.GoFiles, tooling, c.SQLFiles, c.GoMentions, c.Clearers, c.SQLMentioners, c.SQLReaders)
	for _, f := range c.Findings {
		t.Error(f)
	}
}

const rpClearer = `package pg
const closeSQL = "UPDATE users SET recovery_path_opened_at = NULL WHERE id = $1"
`

func rpMigrations(extra map[string]string) fstest.MapFS {
	m := fstest.MapFS{
		"0001_initial.sql": {Data: []byte("CREATE TABLE users (id text);")},
		"20261005030000_active_identity_has_a_way_in.sql": {Data: []byte("ALTER TABLE users ADD COLUMN recovery_path_opened_at timestamptz;")},
	}
	for k, v := range extra {
		m[k] = &fstest.MapFile{Data: []byte(v)}
	}
	return m
}

// Законный близнец: один снимающий оператор, один перенос — молчит.
func TestRecoveryPathMarkInjection_LawfulTwinIsSilent(t *testing.T) {
	t.Parallel()
	c, err := check.RecoveryPathMarkWriters(map[string]string{
		recoveryPathMark.ClearerFile: rpClearer,
		"internal/apps/x/doc.go":     "package x\n// recovery_path_opened_at в комментарии — не писатель\n",
	}, rpMigrations(nil), recoveryPathMark)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Findings) != 0 || len(c.Clearers) != 1 {
		t.Fatalf("законный близнец обязан молчать: %v · снимающих %v", c.Findings, c.Clearers)
	}
}

// Каждый дефект краснеет и называет координату.
func TestRecoveryPathMarkInjection_EveryDefectIsFound(t *testing.T) {
	t.Parallel()
	cases := map[string]struct {
		goFiles map[string]string
		sql     map[string]string
		want    string
	}{
		"третий писатель — установка продуктом": {
			goFiles: map[string]string{
				recoveryPathMark.ClearerFile: rpClearer,
				"internal/apps/x/open.go":    "package x\nconst q = `UPDATE users SET recovery_path_opened_at = now()`\n",
			},
			want: "internal/apps/x/open.go:2",
		},
		"установка в файле снимающего": {
			goFiles: map[string]string{
				recoveryPathMark.ClearerFile: rpClearer + "const openSQL = \"UPDATE users SET recovery_path_opened_at = $2\"\n",
			},
			want: recoveryPathMark.ClearerFile + ":3",
		},
		"обрывок склейки": {
			goFiles: map[string]string{
				recoveryPathMark.ClearerFile: rpClearer,
				"internal/apps/x/split.go":   "package x\nconst q = \"UPDATE users SET recovery_path_opened_at\" + \" = now()\"\n",
			},
			want: "internal/apps/x/split.go:2",
		},
		"вторая миграция ставит отметку": {
			goFiles: map[string]string{recoveryPathMark.ClearerFile: rpClearer},
			sql:     map[string]string{"20271231000000_more.sql": "UPDATE users SET recovery_path_opened_at = now();"},
			want:    "20271231000000_more.sql",
		},
		"снимающего нет": {
			goFiles: map[string]string{"internal/apps/x/none.go": "package x\n"},
			want:    "снимающих операторов отметки",
		},
		"пустой обход": {
			goFiles: map[string]string{},
			want:    "обход пуст",
		},
	}
	for name, tc := range cases {
		c, err := check.RecoveryPathMarkWriters(tc.goFiles, rpMigrations(tc.sql), recoveryPathMark)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		found := false
		for _, f := range c.Findings {
			if strings.Contains(f, tc.want) {
				found = true
			}
		}
		if !found {
			t.Errorf("%s: дефект не найден (ждали %q): %v", name, tc.want, c.Findings)
		}
	}
}

func TestRecoveryPathMarkInvitationReadOnly(t *testing.T) {
	t.Parallel()
	checkInvitationMarkRead(t, "20261228044320_binding_invite_confirmation_delta.sql", "before_user")
}

func TestRecoveryPathMarkProjectProjectionReadOnly(t *testing.T) {
	t.Parallel()
	checkInvitationMarkRead(t, "20261228044338_binding_project_projection.sql", "prior_user")
}

func checkInvitationMarkRead(t *testing.T, name, row string) {
	t.Helper()
	body, err := migrations.FS.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	source := string(body)
	read := "OR " + row + "->>'recovery_path_opened_at' IS NOT NULL"
	if strings.Count(source, read) != 1 {
		t.Fatal("invitation capture must check the previous row once")
	}
	for _, tc := range []struct {
		label, file, sql string
		accepted         bool
	}{
		{"reviewed", name, source, true},
		{"unrelated migration", "20261227065901_unrelated.sql", source, false},
		{"different row", name, strings.Replace(source, read, strings.Replace(read, row, "after_user", 1), 1), false},
		{"different condition", name, strings.Replace(source, read, "OR false", 1), false},
		{"unexpected write", name, source + "\nUPDATE kaname.users SET recovery_path_opened_at=NULL;\n", false},
		{"extra reference", name, source + "\nSELECT recovery_path_opened_at FROM kaname.users;\n", false},
		{"changed migration", name, source + "\nSELECT 1;\n", false},
	} {
		t.Run(tc.label, func(t *testing.T) {
			c, err := check.RecoveryPathMarkWriters(map[string]string{recoveryPathMark.ClearerFile: rpClearer},
				rpMigrations(map[string]string{tc.file: tc.sql}), recoveryPathMark)
			if err != nil {
				t.Fatal(err)
			}
			if len(c.Clearers) != 1 {
				t.Fatalf("unexpected clearers: %v", c.Clearers)
			}
			if tc.accepted {
				if len(c.Findings) != 0 || len(c.SQLReaders) != 1 || c.SQLReaders[0] != name {
					t.Fatalf("expected the reviewed read: %+v", c)
				}
			} else if len(c.SQLReaders) != 0 || len(c.Findings) != 1 || !strings.Contains(c.Findings[0], tc.file) {
				t.Fatalf("expected a finding in %s: %+v", tc.file, c)
			}
		})
	}
}

func TestRecoveryPathMarkInjection_RegistryReadOnly(t *testing.T) {
	t.Parallel()
	src, err := migrations.FS.ReadFile(migrations.RegistryDeliveryFile)
	if err != nil {
		t.Fatal(err)
	}
	const declaration = "CREATE FUNCTION kaname._authority_user_unblock_effect_reserve_v1("
	_, after, ok := strings.Cut(string(src), declaration)
	body, _, closed := strings.Cut(after, "$reserve$;")
	if !ok || !closed {
		t.Fatal("Registry reserve declaration missing")
	}
	body = declaration + body + "$reserve$;\n"
	const up = "-- +goose Up\n"
	const down = "-- +goose Down\n"
	const mention = "SELECT recovery_path_opened_at FROM kaname.users;\n"
	fixture := up + body + down
	for _, tc := range []struct {
		name, src    string
		wantRead     bool
		omitTransfer bool
	}{
		{"exact declaration", fixture, true, false},
		{"second mention in Up", up + body + mention + down, false, false},
		{"mention in Down", fixture + mention, false, false},
		{"encoded mention", fixture + `SELECT U&"recovery_path_opened\005fat" FROM kaname.users;`, false, false},
		{"declaration in Down", up + down + body, false, false},
		{"declaration in SQL literal", up + "SELECT $wrapped$" + body + "$wrapped$;\n" + down, false, false},
		{"changed body", strings.Replace(fixture, "IF NOT has_open_recovery_path THEN", "IF has_open_recovery_path THEN", 1), false, false},
		{"reader without transfer", fixture, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sql := rpMigrations(map[string]string{migrations.RegistryDeliveryFile: tc.src})
			if tc.omitTransfer {
				delete(sql, recoveryPathMark.MigrationFile)
			}
			c, err := check.RecoveryPathMarkWriters(map[string]string{recoveryPathMark.ClearerFile: rpClearer}, sql, recoveryPathMark)
			if err != nil {
				t.Fatal(err)
			}
			if tc.omitTransfer {
				if len(c.SQLReaders) != 1 || len(c.Findings) != 1 || !strings.Contains(c.Findings[0], recoveryPathMark.MigrationFile) {
					t.Fatalf("expected a proved read and a missing transfer finding: %+v", c)
				}
				return
			}
			if tc.wantRead {
				if len(c.Findings) != 0 || len(c.SQLReaders) != 1 || len(c.Clearers) != 1 {
					t.Fatalf("expected one proved read and one clearer: %+v", c)
				}
			} else if len(c.Findings) != 1 || len(c.SQLReaders) != 0 || !strings.Contains(c.Findings[0], migrations.RegistryDeliveryFile) {
				t.Fatalf("expected one Registry migration finding: %+v", c)
			}
		})
	}
}
