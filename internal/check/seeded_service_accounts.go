// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

// seeded_service_accounts.go — разбор посева служебных учёток по цепочке
// миграций: вставка заводит строку, удаление её снимает.
//
// Порт ОБЩЕГО вспомогательного разбора с монорепо (жил как package-private
// `seededSA`/`foldSeededServiceAccounts` в
// `internal/repohygiene/moduleserviceaccounthasacomponent_test.go`, снят
// вынесением службы — `kacho#2597`). Перенесён в НЕ-тестовый файл и
// экспортирован, потому что нужен как минимум ДВУМ гейтам монорепо:
// `moduleidentityseededonlybythebaseline` (перенесён этим же изменением,
// `module_identity_seeded_only_by_baseline.go`) и
// `moduleserviceaccounthasacomponent` (семейство, НЕ входящее в батч
// `kacho#2597` этого агента — предмета оно судит компоненты дерева, отдельная
// от «когда посеяно» ось). Держать разбор внутри теста значило бы, что
// следующий перенос его продублирует, не заметив: инструкция переноса прямо
// требует проверить, не появился ли общий помощник, и переиспользовать его —
// вместо копии.
package check

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/PRO-Robotech/kaname/internal/migrations"
)

// moduleSAMarker — признак модульной учётки, объявленный самой посеянной
// строкой (дословно из монорепо).
const moduleSAMarker = "Module SA:"

const saLiteral = `'(?:[^']|'')*'`
const saDeletePredicate = `\s*(?:=\s*(` + saLiteral + `)|IN\s*\(\s*(` + saLiteral + `(?:\s*,\s*` + saLiteral + `)*)\s*\))$`

var (
	reSAInsert = regexp.MustCompile(
		`(?is)^INSERT\s+INTO\s+kaname\.service_accounts\s*\(([^)]*)\)\s*VALUES\s*\((.*)\)$`)
	reSADeleteByID   = regexp.MustCompile(`(?is)^DELETE\s+FROM\s+kaname\.service_accounts\s+WHERE\s+id` + saDeletePredicate)
	reSADeleteByName = regexp.MustCompile(`(?is)^DELETE\s+FROM\s+kaname\.service_accounts\s+WHERE\s+name` + saDeletePredicate)
	reSARename       = regexp.MustCompile(`(?is)^UPDATE\s+kaname\.service_accounts\s+SET\s+name\s*=\s*(` + saLiteral + `)\s+WHERE\s+id\s*=\s*(` + saLiteral + `)$`)
	reSQLSpaceRun    = regexp.MustCompile(`\s+`)
	reSQLLiteral     = regexp.MustCompile(`'((?:[^']|'')*)'`)
)

// SeededServiceAccount — посеянная служебная учётка.
type SeededServiceAccount struct {
	ID, Name, Description, Where string
}

// IsModule — учётка объявляет себя модульной.
func (s SeededServiceAccount) IsModule() bool {
	return strings.Contains(s.Description, moduleSAMarker)
}

// FoldSeededServiceAccounts складывает посев по цепочке: вставка заводит
// строку, удаление её снимает. Возвращает живые строки, находки формы и объём
// осмотренного.
//
// Формы записи названы ЯВНО, и незнакомая — находка, а не молчание: форма, о
// которой разбор не знает, уводит предмет из-под наблюдения, ничего не
// нарушив (§«Гейт на класс» п. 7).
//
// Тела подпрограмм и блоков DO читаются лексером SQL. Объявление известного
// подписанного писателя проверяется отдельно от применённого посева.
func FoldSeededServiceAccounts(ordered []string, bodies map[string]string) (
	alive map[string]SeededServiceAccount, unknownForms []string, stmtsTouched int,
) {
	alive = map[string]SeededServiceAccount{}
	byName := map[string]string{} // имя → id, чтобы снятие по имени находило строку
	for _, name := range ordered {
		// Прямой ход и только он: обратный возвращает снятое, и строки, которых
		// нет ни в одном развёрнутом дереве, посевом не являются.
		code := migrations.MigrationUpText(bodies[name])
		toks := sqlTokens(code)
		var runtime []int
		if name == migrations.RegistryDeliveryFile {
			runtime = registryDeliveryServiceAccountRuntime(code, toks)
		}
		walkSeededServiceAccountWrites(code, toks, 0, 0, runtime, true, func(raw string, executable bool) {
			stmt := strings.TrimSpace(reSQLSpaceRun.ReplaceAllString(migrations.SQLBlankComments(raw), " "))
			stmtsTouched++
			if !executable {
				unknownForms = append(unknownForms, fmt.Sprintf("%s: запись служебной учётки во вложенном SQL не доказана как посев: %s", name, headOf(stmt)))
				return
			}
			if m := reSAInsert.FindStringSubmatch(stmt); m != nil {
				if sa, ok := saOfInsert(m[1], m[2], name); ok {
					alive[sa.ID] = sa
					byName[sa.Name] = sa.ID
					return
				}
			}
			if m := reSADeleteByID.FindStringSubmatch(stmt); m != nil {
				for _, id := range sqlLiterals(m[1] + m[2]) {
					delete(alive, id)
				}
				return
			}
			if m := reSADeleteByName.FindStringSubmatch(stmt); m != nil {
				for _, n := range sqlLiterals(m[1] + m[2]) {
					delete(alive, byName[n])
				}
				return
			}
			if m := reSARename.FindStringSubmatch(stmt); m != nil {
				id, _ := sqlLiteralOf(m[2])
				if sa, ok := alive[id]; ok {
					delete(byName, sa.Name)
					sa.Name, _ = sqlLiteralOf(m[1])
					alive[id], byName[sa.Name] = sa, id
					return
				}
			}
			unknownForms = append(unknownForms, fmt.Sprintf(
				"%s: оператор пишет служебные учётки формой, которой разбор не знает: %s",
				name, headOf(stmt)))
		})
	}
	return alive, unknownForms, stmtsTouched
}

func walkSeededServiceAccountWrites(src string, toks []sqlTok, offset, depth int, runtime []int, executable bool, visit func(string, bool)) {
	for i, tok := range toks {
		if tok.kind == sqlTokString {
			for ri, text := range tok.readings {
				if !sqlWordFold(text, "service_accounts") {
					continue
				}
				if depth == sqlMaxNesting {
					visit(text, false)
					break
				}
				innerOffset := -1
				if offset >= 0 && tok.verbatim && ri == 0 {
					innerOffset = offset + tok.at + tok.bodyOff
				}
				// A top-level DO executes; strings assembling SQL and routine
				// declarations require a different proof of execution.
				doBody := depth == 0 && ri == 0 && isWordAt(toks, i-1, "do") && (i == 1 || isOp(toks[i-2], ';'))
				walkSeededServiceAccountWrites(text, sqlTokens(text), innerOffset, depth+1, runtime, doBody, visit)
			}
			continue
		}
		if !isWordAt(toks, i, "insert") && !isWordAt(toks, i, "update") && !isWordAt(toks, i, "delete") {
			continue
		}
		if i > 0 && !isOp(toks[i-1], ';') && !isWordAt(toks, i-1, "begin") &&
			!isWordAt(toks, i-1, "then") && !isWordAt(toks, i-1, "else") && !isWordAt(toks, i-1, "loop") &&
			(!isWordAt(toks, i, "insert") || !isWordAt(toks, i+1, "into")) &&
			(!isWordAt(toks, i, "delete") || !isWordAt(toks, i+1, "from")) {
			continue
		}
		end := len(src)
		for j := i + 1; j < len(toks); j++ {
			if isOp(toks[j], ';') {
				end = toks[j].at
				break
			}
		}
		stmt := src[tok.at:end]
		if (offset < 0 || !slices.Contains(runtime, offset+tok.at)) && seededServiceAccountWrite(stmt) {
			visit(stmt, executable)
		}
	}
}

// Судится цель leading INSERT/UPDATE/DELETE, а не таблица в SELECT/FROM/USING
// или строковом значении. Имена читает общий sqlTokens: регистр без кавычек,
// кавычки и границы идентификаторов не получают второго распознавателя.
// Неразобранный DML-префикс с именем SA передаётся как unknown в старый fold.
func seededServiceAccountWrite(stmt string) bool {
	tokens := sqlTokens(stmt)
	word := func(i int, name string) bool {
		return i < len(tokens) && tokens[i].kind == sqlTokName &&
			tokens[i].form == SQLFormBare && tokens[i].name == name
	}
	unknown := func() bool { return SQLNamesRelation(stmt, "service_accounts") }
	i := 1
	switch {
	case word(0, "insert"):
		if !word(i, "into") {
			return unknown()
		}
		i++
	case word(0, "delete"):
		if !word(i, "from") {
			return unknown()
		}
		i++
		if word(i, "only") {
			i++
		}
	case word(0, "update"):
		if word(i, "only") {
			i++
		}
	default:
		return false // DDL/SELECT и оболочки PLpgSQL не были предметом fold
	}
	// ONLY (table) законен у UPDATE/DELETE. Если цель SA, row-fold ниже
	// всё равно откажет как на неизвестной форме, пока её явно не поддержат.
	parenthesized := i < len(tokens) && tokens[i].kind == sqlTokOther && tokens[i].op == '('
	if parenthesized {
		i++
	}
	if i >= len(tokens) || tokens[i].kind != sqlTokName {
		return unknown()
	}
	first := tokens[i].name
	i++
	schema, table := "", first
	if i < len(tokens) && tokens[i].kind == sqlTokOther && tokens[i].op == '.' {
		i++
		if i >= len(tokens) || tokens[i].kind != sqlTokName {
			return unknown()
		}
		schema, table = first, tokens[i].name
		i++
	}
	if i < len(tokens) && tokens[i].kind == sqlTokOther && tokens[i].op == '.' {
		return unknown() // трёхчастное имя не доказано как чужая цель
	}
	if parenthesized && (i >= len(tokens) || tokens[i].kind != sqlTokOther || tokens[i].op != ')') {
		return unknown()
	}
	return table == "service_accounts" && (schema == "" || schema == "kaname")
}

func headOf(s string) string {
	if len(s) > 120 {
		return s[:120] + "…"
	}
	return s
}

func sqlLiterals(s string) []string {
	var out []string
	for _, m := range reSQLLiteral.FindAllStringSubmatch(s, -1) {
		out = append(out, strings.ReplaceAll(m[1], "''", "'"))
	}
	return out
}

func saOfInsert(colList, valList, where string) (SeededServiceAccount, bool) {
	cols := strings.Split(colList, ",")
	vals := splitSQLValueList(valList)
	if len(cols) != len(vals) {
		return SeededServiceAccount{}, false
	}
	byCol := map[string]string{}
	for i, c := range cols {
		byCol[strings.TrimSpace(c)] = strings.TrimSpace(vals[i])
	}
	id, okID := sqlLiteralOf(byCol["id"])
	name, okName := sqlLiteralOf(byCol["name"])
	if !okID || !okName {
		return SeededServiceAccount{}, false
	}
	var desc string
	if value, present := byCol["description"]; present {
		var ok bool
		desc, ok = sqlLiteralOf(value)
		if !ok {
			return SeededServiceAccount{}, false
		}
	}
	return SeededServiceAccount{ID: id, Name: name, Description: desc, Where: where}, true
}

func splitSQLValueList(s string) []string {
	var out []string
	var cur strings.Builder
	inQuote := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case inQuote && c == '\'':
			if i+1 < len(s) && s[i+1] == '\'' {
				cur.WriteString("''")
				i++
				continue
			}
			inQuote = false
			cur.WriteByte(c)
		case !inQuote && c == '\'':
			inQuote = true
			cur.WriteByte(c)
		case !inQuote && c == ',':
			out = append(out, cur.String())
			cur.Reset()
		default:
			cur.WriteByte(c)
		}
	}
	out = append(out, cur.String())
	return out
}

func sqlLiteralOf(v string) (string, bool) {
	return sqlStringLiteral(strings.TrimSpace(v))
}
