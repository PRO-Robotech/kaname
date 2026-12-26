// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package check

// reconcile_outbox_retention_premise_test.go — ПРЕДПОСЫЛКА уборки очереди
// сверки, а не сама уборка (kacho#2050).
//
// # Что уборка себе позволяет и на каком основании
//
// Общий уборщик очередей платформы щадит ДОСТАВЛЕННУЮ строку, если она
// защищает отравленного предшественника от оживления реконсайлером: оживлённый
// предшественник ушёл бы применяться ПОСЛЕ уже применённого потомка, то есть
// порядок партиции развалился бы. Ради этого ему нужен ключ партиции.
//
// У очереди сверки ключа партиции НЕТ и не требуется: её поток коммутативен, и
// почему — сказано ОДНИМ экземпляром в росписи commutativeDrainExempt
// (`internal/check/drain_order_declared_test.go`), а не здесь. Поэтому её
// уборщик проще — он снимает доставленную строку по возрасту и ничего не щадит.
//
// Это законно ровно пока верна ПРЕДПОСЫЛКА: над очередью сверки нет
// оживителя отравленных строк. «Сегодня оживителя нет» — факт о дереве, а не
// свойство замысла, и он вправе перестать быть верным. Предпосылку и стережёт
// этот гейт.
//
// # Почему гейт, а не абзац
//
// Ровно этого потребовала запись ведомости роста таблиц, объявлявшая очередь
// долгом: «уборка без ключа обязана нести гейт, который покраснеет, когда
// реконсайлер появится». Абзац на это не годится: он не краснеет.
//
// # Что гейт НЕ утверждает
//
// Он не судит саму уборку — её предикат проверяет интеграционная проба
// репозитория. Он судит только предпосылку.

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/PRO-Robotech/corelib/treecorpus"

	"github.com/PRO-Robotech/kaname/internal/testsupport/platformtree"
)

// reconcileOutboxTable — таблица, чью уборку стережёт предпосылка.
const reconcileOutboxTable = "resource_reconcile_outbox"

// redriveConstructors — конструкторы оживителя отравленных строк из общей
// библиотеки очередей. Гейт читает имя таблицы из конфигурации конструктора.
var redriveConstructors = map[string]bool{"New": true, "NewRedriveOnly": true}

// TestReconcileOutboxRetentionPremiseHolds — ни один оживитель отравленных строк
// не построен НАД ОЧЕРЕДЬЮ СВЕРКИ, поэтому её уборка вправе снимать доставленную
// строку по возрасту и ничего не щадить.
//
// # Почему судится ТАБЛИЦА, а не служба
//
// Первая редакция гейта спрашивала «есть ли в службе хоть один оживитель» и
// покраснела сразу: оживитель есть — над очередью писем (`invite_mail_outbox`),
// у которой СВОЙ ключ партиции и общий уборщик платформы. К очереди сверки он
// отношения не имеет, и его существование её уборку не делает неверной.
//
// Гейт, красный на исправном дереве, отключают первым, а вместе с ним перестают
// читать и настоящую находку. Поэтому предикат сужен до предмета: оживитель НАД
// ЭТОЙ таблицей. Оживитель над соседней остаётся законным близнецом и обязан
// молчать — это утверждается отдельно, иначе «находок ноль» зеленело бы на
// разборе, не узнающем оживителя вовсе.
//
// # Обход берётся у ИНДЕКСА
//
// Гейт судит о СОСТАВЕ дерева; неотслеживаемый файл, попавший в обход, дал бы
// вердикт о том, чего в дереве нет. Идиому держит `TestTreeWalkersAskTheIndex`.
func TestReconcileOutboxRetentionPremiseHolds(t *testing.T) {
	root := catalogRepoRoot(t)

	files, err := treecorpus.UnderWithSuffix(platformtree.RequirePath(t, iamTreeRel), ".go")
	if err != nil {
		t.Fatalf("состав индекса поддерева %s: %v", iamTreeRel, err)
	}

	sites, filesRead, err := redriveSitesOfTree(root, files)
	if err != nil {
		t.Fatalf("%v", err)
	}

	var overThisQueue, overOthers []string
	for _, s := range sites {
		if strings.Contains(s.table, reconcileOutboxTable) {
			overThisQueue = append(overThisQueue, s.where)
			continue
		}
		overOthers = append(overOthers, s.where+" ("+s.table+")")
	}

	t.Logf("перепись: файлов Go в индексе поддерева %d · прод-файлов прочитано %d · "+
		"мест построения оживителя %d · из них над очередью сверки %d · над соседними %d",
		len(files), filesRead, len(sites), len(overThisQueue), len(overOthers))

	// Пустой обход — отказ: гейт, которому нечего было читать, зелен по
	// построению и неотличим от исправного.
	if filesRead == 0 {
		t.Fatalf("обход пуст: в индексе %s ноль прод-файлов Go — вердикт беспредметен", iamTreeRel)
	}
	if !hasInviteMailRedrive(sites) {
		t.Fatal("разбор должен видеть возврат отравленных строк соседней очереди kaname.invite_mail_outbox")
	}

	if len(overThisQueue) != 0 {
		t.Fatalf(`ПРЕДПОСЫЛКА УБОРКИ ОЧЕРЕДИ СВЕРКИ БОЛЬШЕ НЕ ВЕРНА.

Над очередью %s построен оживитель отравленных строк: %s

Уборка этой очереди (retention.SubjectReconcileOutbox) снимает ДОСТАВЛЕННУЮ
строку по возрасту и НИЧЕГО не щадит — это было законно ровно пока оживителя
над нею не было. Оживлённая отравленная строка теперь вправе уйти применяться
после уже применённого потомка, чей след уборка сняла.

Исходов два, и «оставить как есть» среди них нет: либо уборка учится щадить
доставленную строку, защищающую отравленного предшественника (то есть заводит
ключ партиции и переходит на общий уборщик платформы), либо оживитель к этой
очереди не подключается и это записано решением.`,
			reconcileOutboxTable, strings.Join(overThisQueue, ", "))
	}
}

// redriveSite — точка возврата отравленных строк и имя её таблицы.
type redriveSite struct {
	where string
	table string
}

func hasInviteMailRedrive(sites []redriveSite) bool {
	for _, site := range sites {
		if site.table == "kaname.invite_mail_outbox" || site.table == "clients.InviteMailTable" {
			return true
		}
	}
	return false
}

// redriveSitesOfTree — разбор возврата отравленных строк по прод-дереву.
//
// Таблица берётся из поля `Table` конструктора общей библиотеки либо из
// исполняемого `UPDATE`, сбрасывающего счётчик попыток. Новый обработчик почты
// возвращает строку к первой попытке серии внутри транзакции получения.
func redriveSitesOfTree(root string, files []string) ([]redriveSite, int, error) {
	fset := token.NewFileSet()
	var out []redriveSite
	read := 0
	for _, path := range files {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		file, perr := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
		if perr != nil {
			return nil, read, perr
		}
		read++
		rel, rerr := filepath.Rel(root, path)
		if rerr != nil {
			rel = path
		}
		rel = filepath.ToSlash(rel)
		ast.Inspect(file, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			if table, ok := redriveTableOf(call); ok {
				out = append(out, redriveSite{
					where: rel + ":" + strconv.Itoa(fset.Position(call.Pos()).Line),
					table: table,
				})
			}
			return true
		})
	}
	return out, read, nil
}

// These UPDATE shapes cover a direct reset and a new series after the attempt
// cap. An increment or text mentioning an UPDATE does not requeue a row.
var redriveResetSQL = regexp.MustCompile(`(?is)^\s*UPDATE\s+(?:ONLY\s+)?([a-z_][\w.]*)\s+(?:AS\s+[a-z_]\w*\s+)?` +
	`SET\s+attempt_count\s*=\s*(?:0|` +
	`CASE\s+WHEN\s+attempt_count\s*>=\s*\$\d+\s+THEN\s+1\s+ELSE\s+attempt_count\s*\+\s*1\s+END)\s*` +
	`(?:[,;]|WHERE\b|RETURNING\b|$)`)

func redriveTableOf(call *ast.CallExpr) (string, bool) {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return "", false
	}
	if pkg, ok := sel.X.(*ast.Ident); ok && pkg.Name == "reconciler" && redriveConstructors[sel.Sel.Name] {
		return tableArgOf(call), true
	}
	switch sel.Sel.Name {
	case "Exec", "Query", "QueryRow", "ExecContext", "QueryContext", "QueryRowContext":
	default:
		return "", false
	}
	if len(call.Args) == 0 {
		return "", false
	}
	query, ok := call.Args[0].(*ast.BasicLit)
	if !ok && len(call.Args) > 1 {
		// pgx and database/sql's *Context methods take the context first.
		query, ok = call.Args[1].(*ast.BasicLit)
	}
	if !ok || query.Kind != token.STRING {
		return "", false
	}
	sql, err := strconv.Unquote(query.Value)
	if err != nil {
		return "", false
	}
	if match := redriveResetSQL.FindStringSubmatch(sql); match != nil {
		return strings.ToLower(match[1]), true
	}
	return "", false
}

// tableArgOf — значение поля `Table` в конфигурации построения; пустая строка,
// когда поля нет. Обе законные формы значения — литерал и имя константы —
// возвращаются как есть, чтобы вердикт можно было прочесть глазами.
func tableArgOf(call *ast.CallExpr) string {
	for _, a := range call.Args {
		lit, ok := a.(*ast.CompositeLit)
		if !ok {
			continue
		}
		for _, el := range lit.Elts {
			kv, ok := el.(*ast.KeyValueExpr)
			if !ok {
				continue
			}
			k, ok := kv.Key.(*ast.Ident)
			if !ok || k.Name != "Table" {
				continue
			}
			switch v := kv.Value.(type) {
			case *ast.BasicLit:
				return strings.Trim(v.Value, `"`)
			case *ast.SelectorExpr:
				if x, ok := v.X.(*ast.Ident); ok {
					return x.Name + "." + v.Sel.Name
				}
				return v.Sel.Name
			case *ast.Ident:
				return v.Name
			}
		}
	}
	return ""
}
