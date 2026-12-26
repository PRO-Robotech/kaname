// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package check

import (
	"crypto/sha256"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/PRO-Robotech/kaname/internal/migrations"
)

const roleCompositionEmitter = `kaname\s*\.\s*resource_journal_emit_role_composition`
const roleCompositionTable = `(?:kaname\s*\.\s*)?(role_verb|role_rule_ref|role_rule_selectors)\b`

var (
	roleCompositionRowWrite       = regexp.MustCompile(`\b(?:insert\s+into|delete\s+from|merge\s+into|update)\s+(?:only\s+)?` + roleCompositionTable)
	roleCompositionCopyFrom       = regexp.MustCompile(`\bcopy\s+` + roleCompositionTable + `[^;]*?\bfrom\b`)
	roleCompositionTruncate       = regexp.MustCompile(`\btruncate\s+(?:table\s+)?([^;]+)`)
	roleCompositionTruncateTable  = regexp.MustCompile(`^\s*(?:only\s+)?` + roleCompositionTable)
	roleCompositionTableInLiteral = regexp.MustCompile(`\b(role_verb|role_rule_ref|role_rule_selectors)\b`)
	roleCompositionDeclare        = regexp.MustCompile(`\bcreate\s+(?:or\s+replace\s+)?function\s+` + roleCompositionEmitter + `\b`)
	roleCompositionReference      = regexp.MustCompile(`\b(?:(?:create\s+(?:or\s+replace\s+)?|alter\s+|comment\s+on\s+)function\s+|drop\s+function\s+(?:if\s+exists\s+)?)` + roleCompositionEmitter + `\b`)
	roleCompositionCall           = regexp.MustCompile(`\b` + roleCompositionEmitter + `\s*\(`)
	roleCompositionNoTransaction  = regexp.MustCompile(`(?mi)^--[ \t]*\+goose[ \t]+NO[ \t]+TRANSACTION[ \t]*\r?$`)
)

// RoleSubtableCensus называет границу и охват переписи писателей подтаблиц.
type RoleSubtableCensus struct {
	Floor                   string
	Files, Sections, Future int
	Writers, Calling        int
	Historical              []string
	ReviewedReads           []string
}

type roleSubtableSection struct {
	name     string
	writes   []string
	literal  bool
	declares bool
	calls    bool
}

// AuditRoleSubtableWriters проверяет §3.2а приёмки kaname#76. В каждой секции
// после появления эмиттера запись состава должна соседствовать с его вызовом.
// Семантику переданного множества ролей проверяет ревью: текстовый разбор её
// не выводит. Динамическое имя в литерале остаётся отдельной находкой.
func AuditRoleSubtableWriters(corpus TreeCorpus) ([]string, RoleSubtableCensus, error) {
	var census RoleSubtableCensus
	type migration struct {
		rel      string
		version  int64
		noTx     bool
		sections []roleSubtableSection
	}
	files := make([]migration, 0, len(corpus))
	var floor int64
	for _, rel := range corpus.Rels() {
		version, ok := MigrationVersionOf(path.Base(rel))
		if !ok {
			return nil, census, fmt.Errorf("не определена версия миграции %s", rel)
		}
		body := corpus[rel]
		current := migration{rel: rel, version: version.Value, noTx: roleCompositionNoTransaction.MatchString(body)}
		if bounds, split := migrations.LocateMigrationSections([]byte(body)); split {
			current.sections = append(current.sections,
				inspectRoleSubtableSection("Up", body[bounds.UpBody:bounds.DownDirective]),
				inspectRoleSubtableSection("Down", body[bounds.DownBody:]))
		} else {
			current.sections = append(current.sections, inspectRoleSubtableSection("Up", migrations.MigrationUpText(body)))
		}
		if current.sections[0].declares && (floor == 0 || current.version < floor) {
			floor, census.Floor = current.version, current.rel
		}
		files = append(files, current)
		census.Files++
		census.Sections += len(current.sections)
	}
	if floor == 0 {
		return nil, census, fmt.Errorf("не найдена миграция появления канонической функции события состава роли")
	}

	var findings []string
	for _, file := range files {
		if file.version <= floor {
			if slices.ContainsFunc(file.sections, func(s roleSubtableSection) bool { return len(s.writes) > 0 }) {
				census.Historical = append(census.Historical, file.rel)
			}
			continue
		}
		census.Future++
		for _, section := range file.sections {
			if section.literal && section.name == "Up" && reviewedRoleSourceRead(file.rel, corpus[file.rel]) {
				census.ReviewedReads = append(census.ReviewedReads, file.rel)
			} else if section.literal {
				findings = append(findings, fmt.Sprintf("%s [%s]: динамическое имя подтаблицы роли нельзя проверить", file.rel, section.name))
			}
			if len(section.writes) == 0 {
				continue
			}
			census.Writers++
			if section.calls {
				census.Calling++
			}
			for _, table := range section.writes {
				if file.noTx {
					findings = append(findings, fmt.Sprintf("%s [%s] %s: запись и событие выполняются без общей транзакции", file.rel, section.name, table))
				} else if !section.calls {
					findings = append(findings, fmt.Sprintf("%s [%s] %s: требуется вызов kaname.resource_journal_emit_role_composition", file.rel, section.name, table))
				}
			}
		}
	}
	return findings, census, nil
}

// These two immutable migrations pass table names as data. Check the entire
// file, including every consumer of those names, before classifying the
// literal as a read. New code and changes to a consumer require fresh review.
// Static writes and the Down section are always checked independently.
func reviewedRoleSourceRead(rel, body string) bool {
	var reviewed string
	switch path.Base(rel) {
	case "20261226010000_binding_inventory.sql":
		// _authority_binding_stage_inventory_v1 passes source_table only to
		// has_table_privilege(...,'SELECT') and FROM kaname.%2$I in $read$.
		reviewed = "c3dc49b14141abeb5355336508f83bd8edd0a030be3b93127d190f496f50fcfe"
	case "20261226020000_parallel_registration.sql":
		// _read_sources_v1 and _source_mode_v1 enumerate relations and
		// choose LOCK TABLE modes. ROW EXCLUSIVE does not change a row.
		reviewed = "59b1f8600eb2820e018238d8b751785339a8a74e467a4e649d2a9c65f64c1eee"
	default:
		return false
	}
	return fmt.Sprintf("%x", sha256.Sum256([]byte(body))) == reviewed
}

func inspectRoleSubtableSection(name, body string) roleSubtableSection {
	section := roleSubtableSection{name: name}
	body = strings.ToLower(body)
	if !strings.Contains(body, "role_verb") && !strings.Contains(body, "role_rule_ref") &&
		!strings.Contains(body, "role_rule_selectors") && !strings.Contains(body, "resource_journal_emit_role_composition") {
		return section
	}
	withoutComments := migrations.SQLBlankComments(body)
	executable := migrations.SQLBlankStrings(withoutComments)
	literals := []byte(withoutComments)
	for i := range literals {
		if withoutComments[i] == executable[i] {
			literals[i] = ' '
		}
	}
	section.literal = roleCompositionTableInLiteral.Match(literals)
	code := strings.ReplaceAll(executable, `"`, "")
	section.declares = roleCompositionDeclare.MatchString(code)
	section.calls = roleCompositionCall.MatchString(roleCompositionReference.ReplaceAllString(code, ""))
	for _, pattern := range []*regexp.Regexp{roleCompositionRowWrite, roleCompositionCopyFrom} {
		for _, match := range pattern.FindAllStringSubmatch(code, -1) {
			section.writes = append(section.writes, match[1])
		}
	}
	for _, match := range roleCompositionTruncate.FindAllStringSubmatch(code, -1) {
		for item := range strings.SplitSeq(match[1], ",") {
			if table := roleCompositionTruncateTable.FindStringSubmatch(item); table != nil {
				section.writes = append(section.writes, table[1])
			}
		}
	}
	slices.Sort(section.writes)
	section.writes = slices.Compact(section.writes)
	return section
}
