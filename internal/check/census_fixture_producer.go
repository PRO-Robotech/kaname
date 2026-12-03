// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

// census_fixture_producer.go — проба, которая пересчитывает ВСЕ строки
// таблицы, не вправе наполнять её сама в обход производителя.
//
// Порт с монорепо (`internal/repohygiene/censusfixtureproducer_test.go`,
// снят вынесением службы — `kacho#2597`). Гейт уже цитируется ШЕСТЬЮ местами
// в дереве службы (прод-код `internal/repo/kaname/pg/scalegrid/{census,seed}.go`
// и пробы `relverdict`/`parentedge`) как «гейт дерева
// `TestCensusFixturesSeedThroughTheProducer`» — предмет жив, и цитаты уже
// ждут держателя. Осталось дословно: имя функции гейта, разбор и текст
// находки. Изменилось: пакет-производитель узнаётся ОДНОЙ величиной (каталог
// = хвост импорта: у самостоятельного модуля службы расхождения, из-за
// которого монорепо держало ДВЕ константы, больше нет), обход — от корня
// СВОЕГО модуля, без сегмента `services/iam`.
//
// # Предмет
//
// Утверждение вида «у каждой строки зеркала есть цепь предков» — квантор по
// всему множеству. Если множество наполнила сама проба прямой записью в
// таблицу, утверждается свойство ФИКСТУРЫ: она положила ровно то, что потом
// пересчитала. Такая проба остаётся зелёной, даже если производитель
// перестал писать цепь ЦЕЛИКОМ.
//
// # Единица суждения — ПАКЕТ, а не файл
//
// В Go все `_test.go` каталога с одним именем пакета собираются в один
// бинарь и делят помощников. Проба, сеющая через помощника из соседнего
// файла, сеет через производителя ровно так же.
//
// # Разбор идёт по СТРОКОВЫМ ЛИТЕРАЛАМ, а не по тексту файла
//
// Текстовый поиск нашёл бы обе примеет и в комментарии, объясняющем эту же
// дисциплину (в том числе в шапке самой пробы полноты).
package check

import (
	"go/ast"
	"go/parser"
	"go/token"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	// CensusMirrorTable / CensusEdgeTable — совместное упоминание этих
	// таблиц в одном литерале указывает на перепись, кроме доказанной
	// статической подготовки изолированной фикстуры.
	CensusMirrorTable = "kaname.resource_mirror"
	CensusEdgeTable   = "kaname.resource_parent_edge"
	// RawEdgeWriteMarker — прямая запись рёбер в обход производителя.
	RawEdgeWriteMarker = "INSERT INTO kaname.resource_parent_edge"
	// EdgeProducerCall — имя экспортированной функции-производителя.
	EdgeProducerCall = "UpsertTx"
	// EdgeProducerDir — каталог пакета-производителя, ОТ КОРНЯ своего модуля
	// (было `internal/repo/kaname/pg/resource_mirror`).
	EdgeProducerDir = "internal/repo/kaname/pg/resource_mirror"
	// EdgeProducerImport — хвост пути импорта. В самостоятельном модуле
	// службы совпадает с каталогом (расхождение, из-за которого монорепо
	// нёс ДВЕ константы, было следствием сегмента `services/iam`, которого
	// у своего модуля нет).
	EdgeProducerImport = EdgeProducerDir
)

// CensusFileFacts — то, что гейт узнаёт об одном файле.
type CensusFileFacts struct {
	Rel      string
	Census   bool
	RawWrite bool
	Producer bool
}

// CensusFactsOf разбирает один файл. Разбор, а не текст: комментарий,
// объясняющий эту же дисциплину, производителем не является.
func CensusFactsOf(rel string, body []byte, producerPkg string) (CensusFileFacts, error) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, rel, body, parser.SkipObjectResolution)
	if err != nil {
		return CensusFileFacts{}, err
	}
	facts := CensusFileFacts{Rel: rel}

	producerNames := map[string]bool{}
	for _, im := range file.Imports {
		p, uerr := strconv.Unquote(im.Path.Value)
		if uerr != nil || !strings.HasSuffix(p, EdgeProducerImport) {
			continue
		}
		name := producerPkg
		if im.Name != nil {
			name = im.Name.Name
		}
		producerNames[name] = true
	}

	ast.PreorderStack(file, nil, func(n ast.Node, stack []ast.Node) bool {
		switch node := n.(type) {
		case *ast.BasicLit:
			if node.Kind != token.STRING {
				return true
			}
			v, uerr := strconv.Unquote(node.Value)
			if uerr != nil {
				return true
			}
			if strings.Contains(v, CensusMirrorTable) && strings.Contains(v, CensusEdgeTable) &&
				(!censusSetupOnly(v) || !censusSetupExec(file, node, stack)) {
				facts.Census = true
			}
			if strings.Contains(v, RawEdgeWriteMarker) {
				facts.RawWrite = true
			}
		case *ast.CallExpr:
			sel, ok := node.Fun.(*ast.SelectorExpr)
			if !ok || sel.Sel.Name != EdgeProducerCall {
				return true
			}
			id, ok := sel.X.(*ast.Ident)
			if ok && producerNames[id.Name] {
				facts.Producer = true
			}
		}
		return true
	})
	return facts, nil
}

const (
	censusPoolImport = "github.com/jackc/pgx/v5/pgxpool"
	censusTestImport = "github.com/PRO-Robotech/corelib/pgtest"
)

// censusSetupExec требует весь литерал в прямом вызове на локальном пуле,
// который создан для новой пустой тестовой БД. У Exec нет других аргументов,
// через которые драйвер мог бы получить параметры или переписать запрос.
func censusSetupExec(file *ast.File, literal *ast.BasicLit, stack []ast.Node) bool {
	parent, stack := directExpressionParent(stack)
	call, ok := parent.(*ast.CallExpr)
	if !ok || len(call.Args) != 2 || call.Ellipsis.IsValid() || routeUnparen(call.Args[1]) != literal {
		return false
	}
	method, ok := routeUnparen(call.Fun).(*ast.SelectorExpr)
	if !ok || method.Sel.Name != "Exec" {
		return false
	}
	pool, poolOK := routeUnparen(method.X).(*ast.Ident)
	ctx, ctxOK := routeUnparen(call.Args[0]).(*ast.Ident)
	if !poolOK || !ctxOK || pool.Name == "_" || ctx.Name == "_" || pool.Name == ctx.Name {
		return false
	}
	parent, stack = directExpressionParent(stack)
	switch stmt := parent.(type) {
	case *ast.AssignStmt:
		if len(stmt.Lhs) != 2 || len(stmt.Rhs) != 1 || routeUnparen(stmt.Rhs[0]) != call ||
			(stmt.Tok != token.ASSIGN && stmt.Tok != token.DEFINE) {
			return false
		}
		for _, lhs := range stmt.Lhs {
			if _, ok := routeUnparen(lhs).(*ast.Ident); !ok {
				return false
			}
		}
	case *ast.ExprStmt:
	default:
		return false
	}
	if len(stack) < 2 {
		return false
	}
	fn, ok := stack[len(stack)-2].(*ast.FuncDecl)
	if !ok || fn.Body != stack[len(stack)-1] {
		return false
	}
	bindings := routeLocalBindings(fn)
	if bindings[pool.Name] != 1 || bindings[ctx.Name] != 1 {
		return false
	}
	if routeAny(fn.Body, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.BranchStmt:
			return node.Tok == token.GOTO
		case *ast.TypeSpec:
			pkg := routeImport(file, node.Name.Name)
			return pkg == censusPoolImport || pkg == censusTestImport
		}
		return false
	}) {
		return false
	}
	return censusSetupPoolBefore(file, fn.Body, parent, pool.Name, ctx.Name)
}

func censusSetupPoolBefore(file *ast.File, body *ast.BlockStmt, use ast.Node, pool, ctx string) bool {
	allocated := false
	for _, stmt := range body.List {
		if stmt == use {
			return allocated
		}
		if close, ok := stmt.(*ast.DeferStmt); allocated && ok &&
			len(close.Call.Args) == 0 && routeSelector(close.Call.Fun, pool, "Close") {
			continue
		}
		if !routeAny(stmt, func(n ast.Node) bool {
			id, ok := n.(*ast.Ident)
			return ok && id.Name == pool
		}) {
			continue
		}
		// До Exec пул разрешено только создать и поставить его Close в defer.
		// Любая другая ссылка может сохранить alias или изменить сам пул.
		if allocated || !censusSetupPoolInit(file, stmt, pool, ctx) {
			return false
		}
		allocated = true
	}
	return false
}

func censusSetupPoolInit(file *ast.File, stmt ast.Stmt, pool, ctx string) bool {
	bind, ok := stmt.(*ast.AssignStmt)
	if !ok || bind.Tok != token.DEFINE || len(bind.Lhs) != 2 || len(bind.Rhs) != 1 || !routeIdent(bind.Lhs[0], pool) {
		return false
	}
	if _, ok := routeUnparen(bind.Lhs[1]).(*ast.Ident); !ok {
		return false
	}
	newPool, ok := routeUnparen(bind.Rhs[0]).(*ast.CallExpr)
	if !ok || len(newPool.Args) != 2 || newPool.Ellipsis.IsValid() || !routeIdent(newPool.Args[0], ctx) ||
		!routeImportedCall(file, newPool, censusPoolImport, "New") {
		return false
	}
	newDB, ok := routeUnparen(newPool.Args[1]).(*ast.CallExpr)
	if !ok || len(newDB.Args) != 1 || newDB.Ellipsis.IsValid() {
		return false
	}
	test, ok := routeUnparen(newDB.Args[0]).(*ast.Ident)
	return ok && test.Name != "_" && routeImportedCall(file, newDB, censusTestImport, "NewEmptyDB")
}

// censusSetupOnly распознаёт последовательность операторов из узкого
// подмножества SQL подготовки. Неизвестная форма сохраняет прежнюю
// классификацию. Признак прямой записи определяется отдельно.
func censusSetupOnly(src string) bool {
	// Одиночный CR может завершить комментарий на сервере раньше sqlTokens.
	if !utf8.ValidString(src) || strings.ContainsAny(strings.ReplaceAll(src, "\r\n", "\n"), "\r\x00") {
		return false
	}
	// Незакрытые комментарии и кавычки поглотят этот разделитель. Перевод
	// строки завершает допустимый строчный комментарий в конце литерала.
	toks := sqlTokens(src + "\n;")
	if len(toks) < 2 || toks[len(toks)-1].at != len(src)+1 {
		return false
	}
	p := censusSetupParser{src: src, toks: toks}
	seen := false
	for len(p.toks) > 0 {
		if p.op(';') {
			continue
		}
		if !p.statement() || !p.op(';') {
			return false
		}
		seen = true
	}
	return seen
}

type censusSetupParser struct {
	src  string
	toks []sqlTok
}

func (p *censusSetupParser) statement() bool {
	switch {
	case p.words("create", "schema"):
		return p.name()
	case p.words("create", "table"):
		return p.createTable()
	case p.words("insert", "into"):
		return p.insertValues()
	default:
		return false
	}
}

func (p *censusSetupParser) createTable() bool {
	if !p.relation() || !p.op('(') {
		return false
	}
	if p.op(')') {
		// Пустая таблица наследует только определение указанного отношения.
		return p.words("inherits") && p.op('(') && p.relation() && p.op(')')
	}
	return p.list(p.column) > 0
}

func (p *censusSetupParser) column() bool {
	if !p.name() ||
		(!p.words("text") && !p.words("jsonb") && !p.words("boolean") && !p.words("integer")) {
		return false
	}
	switch {
	case p.words("primary"):
		return p.words("key")
	case p.words("not"):
		return p.words("null")
	case p.words("default"):
		return p.constant()
	default:
		return true
	}
}

func (p *censusSetupParser) insertValues() bool {
	if !p.relation() {
		return false
	}
	width := 0
	if p.op('(') {
		width = p.list(p.name)
		if width == 0 {
			return false
		}
	}
	if !p.words("values") {
		return false
	}
	for {
		if !p.op('(') {
			return false
		}
		n := p.list(p.constant)
		if n == 0 || width != 0 && width != n {
			return false
		}
		if !p.op(',') {
			return true
		}
		width = n
	}
}

// list дочитывает непустой список после открывающей скобки и возвращает
// число элементов. Ноль означает, что форма списка не распознана.
func (p *censusSetupParser) list(item func() bool) int {
	for count := 1; item(); count++ {
		if p.op(')') {
			return count
		}
		if !p.op(',') {
			break
		}
	}
	return 0
}

func (p *censusSetupParser) constant() bool {
	if p.words("null") || p.words("true") || p.words("false") {
		return true
	}
	if len(p.toks) == 0 {
		return false
	}
	t := p.toks[0]
	if t.kind == sqlTokString && p.src[t.at] == '\'' && !strings.ContainsRune(t.readings[0], '\\') {
		p.toks = p.toks[1:]
		return true
	}
	// sqlTokens выдаёт цифры по одной лексеме. Целое число требует
	// непрерывной последовательности, поэтому проверяем и смещения.
	i := 0
	for i < len(p.toks) {
		digit := p.toks[i]
		if digit.kind != sqlTokOther || digit.op < '0' || digit.op > '9' || digit.at != t.at+i {
			break
		}
		i++
	}
	p.toks = p.toks[i:]
	return i > 0
}

func (p *censusSetupParser) relation() bool {
	return p.name() && (!p.op('.') || p.name())
}

func (p *censusSetupParser) name() bool {
	if len(p.toks) == 0 {
		return false
	}
	t := p.toks[0]
	if t.kind != sqlTokName || t.name == "" || t.form == SQLFormUnicode {
		return false
	}
	if t.form == SQLFormBare {
		switch t.name {
		// Категория RESERVED_KEYWORD из парсера PostgreSQL 16.16.
		// https://raw.githubusercontent.com/postgres/postgres/REL_16_16/src/include/parser/kwlist.h
		case "all", "analyse", "analyze", "and", "any", "array", "as", "asc",
			"asymmetric", "both", "case", "cast", "check", "collate", "column",
			"constraint", "create", "current_catalog", "current_date", "current_role",
			"current_time", "current_timestamp", "current_user", "default", "deferrable",
			"desc", "distinct", "do", "else", "end", "except", "false", "fetch", "for",
			"foreign", "from", "grant", "group", "having", "in", "initially", "intersect",
			"into", "lateral", "leading", "limit", "localtime", "localtimestamp", "not",
			"null", "offset", "on", "only", "or", "order", "placing", "primary",
			"references", "returning", "select", "session_user", "some", "symmetric",
			"system_user", "table", "then", "to", "trailing", "true", "union", "unique",
			"user", "using", "variadic", "when", "where", "window", "with":
			return false
		// Другие ветви SQL. Например, LIKE jsonb называет отношение.
		case "authorization", "exclude", "like":
			return false
		}
	}
	p.toks = p.toks[1:]
	return true
}

func (p *censusSetupParser) words(words ...string) bool {
	if len(p.toks) < len(words) {
		return false
	}
	for i, word := range words {
		t := p.toks[i]
		if t.kind != sqlTokName || t.form != SQLFormBare || t.name != word {
			return false
		}
	}
	p.toks = p.toks[len(words):]
	return true
}

func (p *censusSetupParser) op(op byte) bool {
	if len(p.toks) == 0 || !isOp(p.toks[0], op) {
		return false
	}
	p.toks = p.toks[1:]
	return true
}

// JudgeCensusFixtures выносит вердикт по КАТАЛОГАМ: ключ — каталог тестового
// пакета, значение — факты его файлов.
func JudgeCensusFixtures(byDir map[string][]CensusFileFacts) []string {
	var findings []string
	dirs := make([]string, 0, len(byDir))
	for d := range byDir {
		dirs = append(dirs, d)
	}
	sort.Strings(dirs)

	for _, d := range dirs {
		files := byDir[d]
		producerInPackage := false
		for _, f := range files {
			if f.Producer {
				producerInPackage = true
				break
			}
		}
		for _, f := range files {
			if !f.Census {
				continue
			}
			if f.RawWrite {
				findings = append(findings, f.Rel+
					" — проба пересчитывает все строки зеркала и САМА кладёт рёбра прямой "+
					"записью: она утверждает свойство своей фикстуры и останется зелёной, "+
					"даже если производитель перестанет писать цепь целиком")
				continue
			}
			if !producerInPackage {
				findings = append(findings, f.Rel+
					" — проба пересчитывает все строки зеркала, но НИ ОДИН файл её тестового "+
					"пакета не зовёт производителя ("+EdgeProducerDir+"."+EdgeProducerCall+
					"): непонятно, чьё свойство она утверждает")
			}
		}
	}
	sort.Strings(findings)
	return findings
}
