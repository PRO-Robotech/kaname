// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package check

// recovery_path_mark_writers.go — у отметки открытого пути восстановления
// (колонка строки личности; имя — в объявлении пробы) ДВА писателя, и оба названы (задача
// PRO-Robotech/kaname#608, приёмка `active-identity-has-a-way-in.md` AWI-10,
// §5 инв. 4):
//
//   - ставит её ТОЛЬКО миграция переноса — файл, который отметку заводит;
//   - снимает её ТОЛЬКО запись завершения восстановления (Ф5-30) — один
//     оператор в одном файле кода Go.
//
// Отметку, которую ставит продукт, инвариант базы перестал бы отличать от
// вновь произведённого тупика: личность без способа входа снова стала бы
// производимой — только с отметкой. Поэтому судится КАЖДОЕ упоминание колонки:
//
//   - в коде Go — строковый литерал (узел разбора, а не подстрока исходника:
//     комментарий, объясняющий отметку, законен). Литерал, называющий колонку,
//     законен ровно в одной форме — снятие `<колонка> = NULL` в объявленном
//     файле; любое иное упоминание (установка, чтение, обрывок склейки) —
//     находка с координатой. Склейка из нескольких литералов не прячет
//     писателя: обрывок с именем колонки без снятия сам является находкой;
//   - в миграциях — перенос и три доказанных чтения в отдельных Up.
//     Для Unblock проверяется точное тело декларации. Для подтверждения
//     приглашения и для пересчёта сверяются обе полные миграции.
//     Они читают прежний образ строки независимо друг от друга.
//     Каждая миграция чтения называет колонку ровно один раз.
//
// Файлы проб не судятся: `*_test.go` и оснастка проб `internal/testsupport/`
// (отбор `ShippedGoFile`, предпосылку держит `ProbeToolingImports`) — фикстура
// ставит отметку там, где продукт её не ставит, и это законно (kaname#816).
//
// Перепись печатается отдельно от находок: разобранных файлов Go, файлов
// миграций, упоминаний. Пустой обход и ноль снимающих операторов — отказ, а не
// зелёное: «писателей ноль» неотличимо от «колонки нет».

import (
	"crypto/sha256"
	"fmt"
	"go/ast"
	"go/token"
	"io/fs"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/PRO-Robotech/kaname/internal/migrations"
)

// RecoveryPathMarkDecl — объявление предмета: имя колонки, где живёт
// единственный снимающий оператор и какой файл миграции отметку ставит.
// Приходит ПАРАМЕТРОМ из файла пробы: литерал имени колонки в этом файле сделал
// бы гейт своей же первой находкой, а файл пробы в корпус не входит.
type RecoveryPathMarkDecl struct {
	Column        string
	ClearerFile   string
	MigrationFile string
}

// RecoveryPathMarkCensus — объём осмотренного и найденное.
type RecoveryPathMarkCensus struct {
	GoFiles       int
	SQLFiles      int
	GoMentions    int
	Clearers      []string
	SQLMentioners []string
	SQLReaders    []string
	Findings      []string
}

// RecoveryPathMarkWriters судит дерево: goFiles — непроверочный код Go (путь →
// текст), sqlFS — миграции.
func RecoveryPathMarkWriters(goFiles map[string]string, sqlFS fs.FS, decl RecoveryPathMarkDecl) (RecoveryPathMarkCensus, error) {
	var c RecoveryPathMarkCensus
	if decl.Column == "" || decl.ClearerFile == "" || decl.MigrationFile == "" {
		return c, fmt.Errorf("объявление предмета неполно: %+v", decl)
	}
	column := strings.ToLower(decl.Column)
	clearForm := regexp.MustCompile(`(?is)\bset\b.*\b` + regexp.QuoteMeta(column) + `\s*=\s*null\b`)
	setForm := regexp.MustCompile(`(?i)\b` + regexp.QuoteMeta(column) + `\s*=\s*([^\s,)]+)`)
	pfs, err := parseAll(goFiles)
	if err != nil {
		return c, err
	}
	c.GoFiles = len(pfs)
	for _, pf := range pfs {
		ast.Inspect(pf.file, func(n ast.Node) bool {
			lit, ok := n.(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING {
				return true
			}
			text, uerr := strconv.Unquote(lit.Value)
			if uerr != nil {
				text = lit.Value
			}
			if !strings.Contains(strings.ToLower(text), column) {
				return true
			}
			c.GoMentions++
			at := fmt.Sprintf("%s:%d", pf.rel, pf.fset.Position(lit.Pos()).Line)
			if pf.rel == decl.ClearerFile && clearForm.MatchString(text) && !recoveryPathSetsValue(setForm, text) {
				c.Clearers = append(c.Clearers, at)
				return true
			}
			c.Findings = append(c.Findings, fmt.Sprintf("%s: литерал называет отметку открытого пути вне единственного снимающего оператора — третий писатель либо читатель отметки", at))
			return true
		})
	}

	entries, err := fs.ReadDir(sqlFS, ".")
	if err != nil {
		return c, fmt.Errorf("миграции не читаются: %w", err)
	}
	transferPresent := false
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".sql") {
			continue
		}
		c.SQLFiles++
		body, rerr := fs.ReadFile(sqlFS, e.Name())
		if rerr != nil {
			return c, fmt.Errorf("миграция %s не читается: %w", e.Name(), rerr)
		}
		src := string(body)
		if strings.Contains(sqlFoldASCII(src), column) {
			c.SQLMentioners = append(c.SQLMentioners, e.Name())
			if e.Name() == decl.MigrationFile {
				transferPresent = true
			}
		} else if e.Name() != migrations.RegistryDeliveryFile && e.Name() != inviteConfirmationReadFile && e.Name() != projectProjectionReadFile {
			continue
		}
		switch {
		case e.Name() == decl.MigrationFile:
		case e.Name() == migrations.RegistryDeliveryFile && recoveryPathMarkRegistryRead(src, column):
			c.SQLReaders = append(c.SQLReaders, e.Name())
		case (e.Name() == inviteConfirmationReadFile || e.Name() == projectProjectionReadFile) && recoveryPathMarkInviteRead(e.Name(), src, column):
			c.SQLReaders = append(c.SQLReaders, e.Name())
		default:
			c.Findings = append(c.Findings, fmt.Sprintf("%s: миграция должна назвать отметку только в переносе %s либо в единственном доказанном чтении Up", e.Name(), decl.MigrationFile))
		}
	}

	switch {
	case c.GoFiles == 0 || c.SQLFiles == 0:
		c.Findings = append(c.Findings, fmt.Sprintf("обход пуст: файлов Go %d, миграций %d — проверять нечего, и это не зелёное", c.GoFiles, c.SQLFiles))
	case len(c.Clearers) != 1:
		c.Findings = append(c.Findings, fmt.Sprintf("снимающих операторов отметки в %s — %d, а должен быть ровно один (запись завершения восстановления): %v", decl.ClearerFile, len(c.Clearers), c.Clearers))
	}
	if !transferPresent {
		c.Findings = append(c.Findings, fmt.Sprintf("миграция переноса %s отсутствует или не называет отметку открытого пути", decl.MigrationFile))
	}
	sort.Strings(c.Findings)
	return c, nil
}

const inviteConfirmationReadFile = "20261228044320_binding_invite_confirmation_delta.sql"

const projectProjectionReadFile = "20261228044338_binding_project_projection.sql"

// The invitation trigger checks the old transition row. During a project
// rebase the verifier separately checks the captured user. Both consume
// a JSON value. Pin both entire migrations, including their Down sections.
func recoveryPathMarkInviteRead(file, src, column string) bool {
	var digest, row string
	switch file {
	case inviteConfirmationReadFile:
		digest = "5d6eaecbfe3666a4b6c5c938566c5ede489665ceb36440f5a0c9a6b70fa75dec"
		row = "before_user"
	case projectProjectionReadFile:
		digest = "20ae7fbd690c27e8028a01a1787ae910b35f9ddd17fa0a603c92158d5e7d0544"
		row = "prior_user"
	default:
		return false
	}
	if fmt.Sprintf("%x", sha256.Sum256([]byte(src))) != digest || strings.Count(sqlFoldASCII(src), column) != 1 {
		return false
	}
	offsets, ok := migrations.LocateMigrationSections([]byte(src))
	if !ok {
		return false
	}
	up := src[offsets.UpBody:offsets.DownDirective]
	return strings.Contains(up, "OR "+row+"->>'"+column+"' IS NOT NULL")
}

// The exact owner-controlled reserve body first validates the held user and
// operation. Its sole column reference reads the already-held row into a
// boolean. The predicate serves the existing password check and row image.
func recoveryPathMarkRegistryRead(src, column string) bool {
	const routineName = "_authority_user_unblock_effect_reserve_v1"
	const routinePrefix = `CREATE FUNCTION kaname._authority_user_unblock_effect_reserve_v1(p_nonce uuid,p_request text,p_audit text)
RETURNS void LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS `
	const routineSHA256 = "7f55e485baffb6d69307dee09f4c1aa54cbeddccd3980d5e78b9ad423f221e84"
	offsets, ok := migrations.LocateMigrationSections([]byte(src))
	if !ok || len(sqlTokens(src[:offsets.UpDirective])) != 0 ||
		strings.Count(sqlFoldASCII(src), column) != 1 {
		return false
	}
	toks := sqlTokens(src)
	body, ok := registryDeliveryRoutine(src, toks, routineName, routinePrefix, routineSHA256)
	if !ok || body.at-len(routinePrefix) < offsets.UpBody || body.at+body.bodyOff+len(body.readings[0]) >= offsets.DownDirective {
		return false
	}
	const readPrefix = "has_open_recovery_path := u."
	read := readPrefix + column + " IS NOT NULL;"
	at := strings.Index(body.readings[0], read)
	if at < 0 || strings.Count(body.readings[0], read) != 1 {
		return false
	}
	at += body.at + body.bodyOff + len(readPrefix)
	// The same corpus keeps its existing raw mention rule. The lexer on the
	// remaining text also rejects quoted and encoded mentions in this file.
	rest := src[:at] + strings.Repeat(" ", len(column)) + src[at+len(column):]
	return !SQLNamesRelation(rest, column)
}

// recoveryPathSetsValue — литерал, который где-то ставит колонке значение,
// отличное от NULL: снимающий оператор такой записи не несёт.
func recoveryPathSetsValue(setForm *regexp.Regexp, text string) bool {
	for _, m := range setForm.FindAllStringSubmatch(text, -1) {
		if !strings.EqualFold(m[1], "null") {
			return true
		}
	}
	return strings.Contains(strings.ToLower(text), "insert")
}
