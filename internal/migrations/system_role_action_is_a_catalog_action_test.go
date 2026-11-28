// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package migrations_test

// system_role_action_is_a_catalog_action_test.go — ДЕЙСТВИЕ строки прав
// системной роли обязано существовать в каталоге прав (задача продукта kacho#1827).
//
// # Что неверно без этого гейта
//
// Строка прав — объявление роли, наблюдаемое арендатором. Край резолвит
// действие в отношение ПО КАТАЛОГУ ПРАВ; действие, которого каталог не несёт,
// не спрашивается на пути запроса никогда. Роль, где такое действие осталось бы
// единственным, не дала бы ничего — при том что её имя обещает право. Это
// «принято-и-проигнорировано» (`api-conventions.md`) на уровне посева.
//
// # Почему судится СВОД цепочки, а не текст каждой миграции
//
// Применённую миграцию править нельзя (ban #5), поэтому негодная строка снимается
// НОВОЙ миграцией. Гейт, судящий текст файлов по отдельности, остался бы красным
// навсегда: базовая миграция несёт исходный литерал и после снятия. Судится
// поэтому СОСТОЯНИЕ, к которому цепочка приводит: присвоения складываются в
// порядке применения, побеждает последнее.
//
// # Формы записи названы, и незнакомая — НАХОДКА, а не молчание
//
// Распознаватель складывает вставку строки роли и присвоение массива прав
// правкой. Два аттестованных FULL-писателя копируют удержанный образ строки
// при вызове сервиса. Они входят в перепись операторов, а состояние посева
// определяют миграционные присвоения. Остальные неразобранные формы записи
// прав объявляются находками (`testing.md` §«Гейт на класс» п. 7).
//
// # Источник действий — та же встроенная копия каталога, которую грузит сервис
//
// Второй перечень действий здесь не заводится: он разошёлся бы с каталогом
// молча. Читается ровно то, что `seed.LoadPermissionRegistry` грузит в бою.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/PRO-Robotech/kaname/internal/migrations"
)

// reRoleInsert — ПЕРВАЯ законная форма присвоения: вставка строки роли.
var reRoleInsert = regexp.MustCompile(
	`(?is)^INSERT\s+INTO\s+kaname\.roles\s*\(([^)]*)\)\s*VALUES\s*\((.*)\)$`)

// reRolePermsUpdate — ВТОРАЯ законная форма: присвоение массива прав правкой
// одной строки. Массив пишется литералом намеренно: свод цепочки обязан быть
// вычислим ЧТЕНИЕМ, а выражение над jsonb пришлось бы исполнять.
var reRolePermsUpdate = regexp.MustCompile(
	`(?is)^UPDATE\s+kaname\.roles\s+SET\s+permissions\s*=\s*'(\[.*?\])'\s*::\s*jsonb\s+WHERE\s+id\s*=\s*'([^']+)'$`)

// Отпечатки prosrc совпадают с предшественниками в 20261130130400. Оба тела
// материализуют r из expected, привязанного к NEW в удержанном resource_journal,
// и передают r.permissions без преобразования. Проверка тела целиком покрывает
// происхождение expected и все присвоения до записи.
var attestedRoleWriters = map[string]struct {
	declaration *regexp.Regexp
	digest      string
}{
	"20261130130200_role_full_initial_access_labels.sql": {
		declaration: roleWriterDeclaration("insert"),
		digest:      "bbb788d1dec1fd305e037b8708ac315f655e2836002bd5222b2485c7d9a8820e",
	},
	"20261130130300_role_access_labels_update.sql": {
		declaration: roleWriterDeclaration("update"),
		digest:      "d721b649ccc254991c1b63387cda43e90846e3a6284ebeb2c74954830829a102",
	},
}

func roleWriterDeclaration(operation string) *regexp.Regexp {
	return regexp.MustCompile(`(?ms)^CREATE FUNCTION kaname\._authority_role_own_label_full_` + operation +
		`_v1\(p_program jsonb,p_budget jsonb\)\s+RETURNS void LANGUAGE plpgsql VOLATILE SECURITY INVOKER` +
		`\s+SET search_path=pg_catalog,pg_temp AS \$` + operation + `\$(.*?)\$` + operation + `\$;`)
}

func attestedRoleWriterBody(name, up string) (start, end int) {
	writer, ok := attestedRoleWriters[name]
	if !ok {
		return 0, 0
	}
	match := writer.declaration.FindStringSubmatchIndex(up)
	if match == nil {
		return 0, 0
	}
	digest := sha256.Sum256([]byte(up[match[2]:match[3]]))
	if hex.EncodeToString(digest[:]) != writer.digest {
		return 0, 0
	}
	return match[2], match[3]
}

// roleAssignment — последнее присвоение прав одной роли и файл, который его дал.
type roleAssignment struct {
	file  string
	perms []string
}

// foldRolePermissions складывает цепочку миграций в состояние «роль → права».
//
// ordered — имена файлов В ПОРЯДКЕ ПРИМЕНЕНИЯ. Возвращает состояние, перечень
// неразобранных операторов (находки формы) и объём осмотренного.
func foldRolePermissions(ordered []string, bodies map[string]string) (
	state map[string]roleAssignment, unknownForms []string, stmtsTouched int,
) {
	state = map[string]roleAssignment{}
	for _, name := range ordered {
		up := migrations.MigrationUpText(bodies[name])
		writerStart, writerEnd := attestedRoleWriterBody(name, up)
		code := migrations.SQLBlankComments(up) // сохраняет смещения в исходном SQL
		var offset int
		for raw := range strings.SplitSeq(code, ";") {
			start := offset
			offset += len(raw) + 1
			stmt := strings.TrimSpace(reSpaceRun.ReplaceAllString(raw, " "))
			if stmt == "" || !strings.Contains(stmt, "kaname.roles") ||
				!strings.Contains(stmt, "permissions") {
				continue
			}
			verb := strings.ToUpper(strings.Fields(stmt)[0])
			if verb != "INSERT" && verb != "UPDATE" {
				continue // объявление таблицы, комментарий столбца, индекс — не присвоение
			}
			stmtsTouched++
			if m := reRoleInsert.FindStringSubmatch(stmt); m != nil {
				id, perms, ok := rolePermsOfInsert(m[1], m[2])
				if ok {
					state[id] = roleAssignment{file: name, perms: perms}
					continue
				}
			}
			if m := reRolePermsUpdate.FindStringSubmatch(stmt); m != nil {
				var perms []string
				if json.Unmarshal([]byte(m[1]), &perms) == nil {
					state[m[2]] = roleAssignment{file: name, perms: perms}
					continue
				}
			}
			if writerStart <= start && offset <= writerEnd {
				continue // этот оператор принадлежит проверенному телу FULL-писателя
			}
			unknownForms = append(unknownForms,
				name+": оператор пишет права роли формой, которой разбор не знает: "+head(stmt))
		}
	}
	return state, unknownForms, stmtsTouched
}

var reSpaceRun = regexp.MustCompile(`\s+`)

func head(s string) string {
	if len(s) > 120 {
		return s[:120] + "…"
	}
	return s
}

// rolePermsOfInsert достаёт идентификатор роли и её права из вставки.
func rolePermsOfInsert(colList, valList string) (id string, perms []string, ok bool) {
	cols := strings.Split(colList, ",")
	vals := splitSQLValues(valList)
	if len(cols) != len(vals) {
		return "", nil, false
	}
	byCol := map[string]string{}
	for i, c := range cols {
		byCol[strings.TrimSpace(c)] = strings.TrimSpace(vals[i])
	}
	rawID, okID := sqlStringLiteral(byCol["id"])
	rawPerms, okPerms := sqlStringLiteral(byCol["permissions"])
	if !okID || !okPerms {
		return "", nil, false
	}
	if json.Unmarshal([]byte(rawPerms), &perms) != nil {
		return "", nil, false
	}
	return rawID, perms, true
}

// splitSQLValues режет список значений по запятым ВНЕ строковых литералов.
func splitSQLValues(s string) []string {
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

func sqlStringLiteral(v string) (string, bool) {
	v = strings.TrimSpace(v)
	if len(v) < 2 || v[0] != '\'' || v[len(v)-1] != '\'' {
		return "", false
	}
	return strings.ReplaceAll(v[1:len(v)-1], "''", "'"), true
}

// actionFindings — судья: действие каждой строки прав обязано быть действием
// каталога либо подстановкой.
func actionFindings(state map[string]roleAssignment, actions map[string]bool) []string {
	var out []string
	ids := make([]string, 0, len(state))
	for id := range state {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		a := state[id]
		for _, p := range a.perms {
			segs := strings.Split(p, ".")
			act := segs[len(segs)-1]
			if act == "*" || actions[act] {
				continue
			}
			out = append(out, a.file+": роль "+id+" — строка прав "+p+
				" называет действие "+act+
				", которого каталог прав не несёт: край не резолвит его в отношение, "+
				"и на пути запроса это право не спрашивается никогда")
		}
	}
	return out
}

// catalogActions — действия каталога прав из ТОЙ ЖЕ встроенной копии, которую
// грузит сервис.
func catalogActions(t *testing.T) map[string]bool {
	t.Helper()
	reg, err := seed.LoadPermissionRegistry(context.Background(), nil)
	require.NoError(t, err, "встроенный каталог прав не прочитан")
	out := map[string]bool{}
	for _, e := range reg.All() {
		if e.Permission == "" {
			continue
		}
		segs := strings.Split(e.Permission, ".")
		out[segs[len(segs)-1]] = true
	}
	return out
}

// TestSystemRolePermissionActionExistsInTheCatalog — свод цепочки не оставляет
// ни одной строки прав с действием вне каталога.
func TestSystemRolePermissionActionExistsInTheCatalog(t *testing.T) {
	bodies, read := iamMigrationCorpus(t)
	files := make([]string, 0, len(bodies))
	for name := range bodies {
		files = append(files, name)
	}
	sort.Strings(files)
	ordered := make([]string, 0, len(files))
	for _, name := range files {
		if name != migrations.RegistryDeliveryFile {
			ordered = append(ordered, name)
			continue
		}
		sections := migrations.RegistryDeliverySections([]byte(bodies[name]), true)
		require.Greater(t, len(sections), 2)
		for i, section := range sections {
			source := section.Name
			if source == "" {
				source = name + "#header"
				if i == len(sections)-1 {
					source = name + "#footer"
				}
			}
			require.NotContains(t, bodies, source)
			bodies[source] = string(section.Body)
			ordered = append(ordered, source)
		}
	}

	state, unknown, stmts := foldRolePermissions(ordered, bodies)
	actions := catalogActions(t)

	require.NotZerof(t, len(actions), "каталог прав не дал ни одного действия — "+
		"сверять было бы не с чем, и «ноль находок» означало бы «ноль прочитанного»")
	require.NotZerof(t, len(state), "в %d прочитанных миграциях не разобрано ни одного "+
		"присвоения прав роли — предпосылка гейта сломана", read)
	require.Emptyf(t, unknown, "форма присвоения прав, неизвестная разбору:\n%s",
		strings.Join(unknown, "\n"))

	findings := actionFindings(state, actions)
	require.Emptyf(t, findings, "строк прав с действием вне каталога — %d:\n%s",
		len(findings), strings.Join(findings, "\n"))

	distinct := map[string]bool{}
	for _, a := range state {
		for _, p := range a.perms {
			distinct[p] = true
		}
	}
	t.Logf("перепись: миграций прочитано %d, операторов о правах ролей %d, "+
		"ролей в своде %d, различных строк прав %d, действий каталога %d, находок 0",
		read, stmts, len(state), len(distinct), len(actions))
}
