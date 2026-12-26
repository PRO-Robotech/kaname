// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

// ceremony_writer_openers_test.go — ПЕРЕПИСЬ ОТКРЫТИЙ транзакций, в которых
// исполняются писатели церемонии (задача PRO-Robotech/kaname#316).
//
// Уровень изоляции писателей назван одним местом (`ceremonyWriterTx()`), но
// исход пары «выдача против снятия сессии» решает уровень ОБЕИХ транзакций:
// снятие отзывает семейства оператором `revokeFamiliesOfSessionsTx` в
// транзакции писателя СЕССИИ, а не порта церемонии. Открытий этой транзакции
// в дереве было четыре, и каждое наследовало уровень от умолчания сессии.
// Перепись держит, что это непредставимо:
//
//   - R1 писатель сессии строится открытием `beginHumanSessionWriter` либо
//     узкой admission-цепочкой, дополнительно проверяемой правилом R6;
//     формы построения — составной литерал (и под `&`), `new(…)` и объявление
//     переменной значения;
//   - R2 открытие писателя сессии и открытие писателя порта (`beginWriter`)
//     идут через `BeginTx` с уровнем `ceremonyWriterTx()`, и никак иначе;
//   - R3 отзыв семейств снятием (`revokeFamiliesOfSessionsTx`,
//     `endSessionsAndRevokeWhatTheyHold`) зовут только методы писателя сессии
//     и сама дверь снятия — то есть на транзакции, открытой по R1;
//   - R4 метод порта церемонии обращается к пулу только читающими методами
//     (`QueryRow`, `Query`); открытие — только в `beginWriter`;
//   - R5 каждая функция, открывающая писателя сессии вне внутренних звеньев
//     admission, — дверь с обратной сценой в `sessionEnderDoors`, и каждая
//     сцена — дверь в дереве.
//
// # Чего перепись НЕ различает
//
//   - писателя, пишущего через `QueryRow`/`Query` (`UPDATE … RETURNING`): R4
//     судит имя метода пула, а не текст оператора;
//   - транзакцию, подменённую у построенного писателя присваиванием поля
//     (`w.tx = …`): разбор без типов не отличает поле `tx` писателя сессии от
//     одноимённых полей других писателей пакета;
//   - обращение порта к пулу не через поле `pool`.

import (
	"bytes"
	"fmt"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"os"
	"sort"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	sessionWriterType   = "humanSessionWriter"
	sessionWriterOpener = "beginHumanSessionWriter"
	ceremonyPortType    = "OAuthCeremonyRepo"
	ceremonyPortOpener  = "OAuthCeremonyRepo.beginWriter"
	ceremonyNamedLevel  = "ceremonyWriterTx"
	sessionEndDoorFunc  = "endSessionsAndRevokeWhatTheyHold"

	admissionOpener         = "beginAdmissionSession"
	personalAdmissionOpener = "beginPersonalAdmissionSession"
	admissionSelector       = "RegistrationStore." + admissionOpener
	personalAdmissionHelper = "RegistrationStore." + personalAdmissionOpener

	personalFallbackCondition = "s == nil || !s.participantConfigured || s.participant == nil || s.participant.personal == nil"
)

// sessionEndRevocations — операторы отзыва семейств снятием сессии.
var sessionEndRevocations = map[string]bool{
	"revokeFamiliesOfSessionsTx": true,
	sessionEndDoorFunc:           true,
}

// ceremonyPortPoolReaders — методы пула, которыми порту разрешено читать мимо
// транзакции писателя.
var ceremonyPortPoolReaders = map[string]bool{"QueryRow": true, "Query": true}

// writerOpenerCensus — объём осмотренного. «Находок ноль» без него неотличимо
// от «прочитано ноль».
type writerOpenerCensus struct {
	files, funcs    int
	writerBuilds    int
	revocationCalls int
	portPoolCalls   int
	doors           []string
}

func isIdentNamed(e ast.Expr, name string) bool {
	id, ok := e.(*ast.Ident)
	return ok && id.Name == name
}

// isNamedLevelCall — аргумент уровня есть ВЫЗОВ `ceremonyWriterTx()`.
func isNamedLevelCall(e ast.Expr) bool {
	c, ok := e.(*ast.CallExpr)
	return ok && len(c.Args) == 0 && isIdentNamed(c.Fun, ceremonyNamedLevel)
}

// declName — «Тип.Метод» у метода и имя у функции.
func declName(fd *ast.FuncDecl) (recv, name string) {
	if fd.Recv == nil || len(fd.Recv.List) == 0 {
		return "", fd.Name.Name
	}
	t := fd.Recv.List[0].Type
	if s, ok := t.(*ast.StarExpr); ok {
		t = s.X
	}
	if id, ok := t.(*ast.Ident); ok {
		return id.Name, id.Name + "." + fd.Name.Name
	}
	return "?", "?." + fd.Name.Name
}

// censusCeremonyWriterOpeners — перепись по исходникам пакета (имя файла →
// текст) и именам дверей, у которых есть обратная сцена.
func censusCeremonyWriterOpeners(srcs map[string]string, scenes []string) (writerOpenerCensus, []string, error) {
	var (
		c        writerOpenerCensus
		findings []string
	)
	fset := token.NewFileSet()
	files := make([]string, 0, len(srcs))
	for name := range srcs {
		files = append(files, name)
	}
	sort.Strings(files)

	doors := map[string]bool{}
	openerFound, portOpenerFound := false, false

	for _, file := range files {
		f, err := parser.ParseFile(fset, file, srcs[file], 0)
		if err != nil {
			return c, nil, fmt.Errorf("разбор %s: %w", file, err)
		}
		c.files++
		for _, decl := range f.Decls {
			recv, fn := "", "<уровень пакета>"
			var body ast.Node = decl
			if fd, ok := decl.(*ast.FuncDecl); ok {
				if fd.Body == nil {
					continue
				}
				c.funcs++
				recv, fn = declName(fd)
				body = fd.Body
			}
			isOpener := fn == sessionWriterOpener
			isAdmissionBuild := fn == "HumanAdmissionParticipant.begin"
			isAdmissionBegin := fn == "HumanAdmissionParticipant.beginCeremonyTx"
			isPortOpener := fn == ceremonyPortOpener
			namedOpen, wrongOpen := 0, 0
			at := func(n ast.Node) string {
				p := fset.Position(n.Pos())
				return fmt.Sprintf("%s:%d %s", p.Filename, p.Line, fn)
			}
			built := func(n ast.Node, form string) {
				c.writerBuilds++
				if !isOpener && !isAdmissionBuild {
					findings = append(findings, fmt.Sprintf(
						"R1 %s — писатель сессии построен (%s) мимо открытия %s: его транзакция "+
							"открыта не на названном уровне", at(n), form, sessionWriterOpener))
				}
			}
			ast.Inspect(body, func(n ast.Node) bool {
				switch x := n.(type) {
				case *ast.CompositeLit:
					if isIdentNamed(x.Type, sessionWriterType) {
						built(x, "составной литерал")
					}
				case *ast.ValueSpec:
					if isIdentNamed(x.Type, sessionWriterType) {
						built(x, "объявление переменной")
					}
				case *ast.CallExpr:
					if id, ok := x.Fun.(*ast.Ident); ok {
						switch {
						case id.Name == "new" && len(x.Args) == 1 && isIdentNamed(x.Args[0], sessionWriterType):
							built(x, "new")
						case id.Name == sessionWriterOpener:
							if fn != admissionSelector {
								doors[fn] = true
							}
						case sessionEndRevocations[id.Name]:
							c.revocationCalls++
							if recv != sessionWriterType && fn != sessionEndDoorFunc {
								findings = append(findings, fmt.Sprintf(
									"R3 %s — отзыв семейств снятием (%s) на транзакции, открытой не "+
										"писателем сессии", at(x), id.Name))
							}
						}
					}
					sel, ok := x.Fun.(*ast.SelectorExpr)
					if !ok {
						return true
					}
					if sel.Sel.Name == personalAdmissionOpener || (sel.Sel.Name == admissionOpener && fn != personalAdmissionHelper) {
						doors[fn] = true
					}
					if (isOpener || isPortOpener || isAdmissionBegin) && (sel.Sel.Name == "BeginTx" || sel.Sel.Name == "Begin") {
						if sel.Sel.Name == "BeginTx" && len(x.Args) == 2 && isNamedLevelCall(x.Args[1]) {
							namedOpen++
						} else {
							wrongOpen++
							findings = append(findings, fmt.Sprintf(
								"R2 %s — открытие транзакции писателя не на %s()", at(x), ceremonyNamedLevel))
						}
					}
					if recv == ceremonyPortType {
						if inner, ok := sel.X.(*ast.SelectorExpr); ok && inner.Sel.Name == "pool" {
							c.portPoolCalls++
							lawful := ceremonyPortPoolReaders[sel.Sel.Name] ||
								(isPortOpener && sel.Sel.Name == "BeginTx")
							if !lawful {
								findings = append(findings, fmt.Sprintf(
									"R4 %s — метод порта пишет пулом (%s) мимо %s: уровень унаследован "+
										"от умолчания сессии", at(x), sel.Sel.Name, ceremonyPortOpener))
							}
						}
					}
				}
				return true
			})
			if isOpener {
				openerFound = true
			}
			if isPortOpener {
				portOpenerFound = true
			}
			if (isOpener || isPortOpener || isAdmissionBegin) && namedOpen == 0 && wrongOpen == 0 {
				findings = append(findings, fmt.Sprintf(
					"R2 %s — открытие писателя не открывает транзакцию на %s()", at(decl), ceremonyNamedLevel))
			}
		}
	}
	if !openerFound {
		findings = append(findings, fmt.Sprintf(
			"R2 открытие писателя сессии %s в пакете не найдено", sessionWriterOpener))
	}
	if !portOpenerFound {
		findings = append(findings, fmt.Sprintf(
			"R2 открытие писателя порта %s в пакете не найдено", ceremonyPortOpener))
	}

	sceneSet := map[string]bool{}
	for _, s := range scenes {
		sceneSet[s] = true
	}
	for door := range doors {
		c.doors = append(c.doors, door)
		if !sceneSet[door] {
			findings = append(findings, fmt.Sprintf(
				"R5 %s — дверь писателя сессии без обратной сцены в sessionEnderDoors", door))
		}
	}
	sort.Strings(c.doors)
	for _, s := range scenes {
		if !doors[s] {
			findings = append(findings, fmt.Sprintf(
				"R5 %s — сцена в sessionEnderDoors называет дверь, которой в дереве нет", s))
		}
	}
	sort.Strings(findings)
	findings = append(findings, admissionCeremonyChain(srcs)...)
	return c, findings, nil
}

// packageSources — прод-исходники этого пакета.
func packageSources(t *testing.T) map[string]string {
	t.Helper()
	entries, err := os.ReadDir(".")
	require.NoError(t, err)
	srcs := map[string]string{}
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		b, rerr := os.ReadFile(name) // #nosec G304 -- имя из состава каталога пакета
		require.NoError(t, rerr)
		srcs[name] = string(b)
	}
	return srcs
}

func sessionEnderSceneNames() []string {
	names := make([]string, 0, len(sessionEnderDoors))
	for _, d := range sessionEnderDoors {
		names = append(names, d.name)
	}
	return names
}

// TestCeremonyWriterTransactionsOpenOnTheNamedLevel — перепись дерева. Базы не
// требует.
func TestCeremonyWriterTransactionsOpenOnTheNamedLevel(t *testing.T) {
	scenes := sessionEnderSceneNames()
	c, findings, err := censusCeremonyWriterOpeners(packageSources(t), scenes)
	require.NoError(t, err)
	t.Logf("перепись: прод-файлов пакета %d · функций с телом %d · построений писателя сессии %d · "+
		"дверей %d %v · сцен %d · вызовов отзыва снятием %d · обращений порта к пулу %d · "+
		"находок %d (потолок 0)",
		c.files, c.funcs, c.writerBuilds, len(c.doors), c.doors, len(scenes),
		c.revocationCalls, c.portPoolCalls, len(findings))

	// ПРЕДПОСЫЛКИ: предмет в дереве есть. Иначе «находок ноль» — «прочитано ноль».
	require.NotZero(t, c.files, "НЕ ВЫПОЛНИЛОСЬ: обход не прочёл ни одного файла пакета")
	require.NotZero(t, c.writerBuilds,
		"построений писателя сессии не найдено: предмет снят или переименован — перепись "+
			"обязана уйти вместе с ним")
	require.NotZero(t, c.revocationCalls,
		"вызовов отзыва семейств снятием не найдено: R3 судит пустое множество")
	require.NotZero(t, c.portPoolCalls,
		"обращений порта к пулу не найдено: R4 судит пустое множество")

	assert.Empty(t, findings, "транзакция писателя церемонии открыта не на названном уровне:\n  %s",
		strings.Join(findings, "\n  "))
}

// lawfulOpenersSrc — законная форма всех пяти правил в одном файле.
const lawfulOpenersSrc = `package pg

func ceremonyWriterTx() pgx.TxOptions { return pgx.TxOptions{IsoLevel: pgx.ReadCommitted} }

func (r *OAuthCeremonyRepo) beginWriter(ctx context.Context) (pgx.Tx, error) {
	return r.pool.BeginTx(ctx, ceremonyWriterTx())
}

func (r *OAuthCeremonyRepo) refuse(ctx context.Context) error {
	return r.pool.QueryRow(ctx, "SELECT 1").Scan()
}

func beginHumanSessionWriter(ctx context.Context, pool *pgxpool.Pool) (*humanSessionWriter, error) {
	tx, err := pool.BeginTx(ctx, ceremonyWriterTx())
	if err != nil {
		return nil, err
	}
	return &humanSessionWriter{tx: tx}, nil
}

func (r *HumanSessionRepo) Writer(ctx context.Context) (*humanSessionWriter, error) {
	return beginHumanSessionWriter(ctx, r.pool)
}

func (w *humanSessionWriter) EndSession(ctx context.Context) error {
	err := revokeFamiliesOfSessionsTx(ctx, w.tx, nil, "x")
	return err
}

func (w *humanSessionWriter) EndOtherSessions(ctx context.Context) error {
	_, err := endSessionsAndRevokeWhatTheyHold(ctx, w.tx)
	return err
}

func endSessionsAndRevokeWhatTheyHold(ctx context.Context, tx pgx.Tx) (int, error) {
	return 0, revokeFamiliesOfSessionsTx(ctx, tx, nil, "x")
}
`

// TestCeremonyWriterOpenerCensusInjection — перепись ловит каждый одно-фактный
// дефект и молчит на законном близнеце той же формы.
func TestCeremonyWriterOpenerCensusInjection(t *testing.T) {
	lawfulScenes := []string{"HumanSessionRepo.Writer"}
	cases := []struct {
		name   string
		mutate func(string) string
		scenes []string
		// want — подстрока находки; пусто — законный близнец, находок ноль.
		want string
	}{
		{name: "control", mutate: func(s string) string { return s }},
		{
			name: "R1-literal-outside-opener",
			mutate: func(s string) string {
				return s + `
func (s *RegistrationStore) Writer(ctx context.Context) *humanSessionWriter {
	tx, _ := s.pool.BeginTx(ctx, pgx.TxOptions{})
	return &humanSessionWriter{tx: tx}
}
`
			},
			want: "R1 inj.go:41 RegistrationStore.Writer — писатель сессии построен (составной литерал)",
		},
		{
			name: "R1-new-outside-opener",
			mutate: func(s string) string {
				return s + `
func buildWriter() *humanSessionWriter { return new(humanSessionWriter) }
`
			},
			want: "R1 inj.go:39 buildWriter — писатель сессии построен (new)",
		},
		{
			name: "R1-var-outside-opener",
			mutate: func(s string) string {
				return s + `
func buildWriter() humanSessionWriter {
	var w humanSessionWriter
	return w
}
`
			},
			want: "R1 inj.go:40 buildWriter — писатель сессии построен (объявление переменной)",
		},
		{
			// Законный близнец R1 и R5: та же дверь — через открытие и со сценой.
			name: "R1-twin-door-through-opener-with-scene",
			mutate: func(s string) string {
				return s + `
func (s *RegistrationStore) Writer(ctx context.Context) (*humanSessionWriter, error) {
	return beginHumanSessionWriter(ctx, s.pool)
}
`
			},
			scenes: []string{"HumanSessionRepo.Writer", "RegistrationStore.Writer"},
		},
		{
			name: "R2-opener-on-empty-options",
			mutate: func(s string) string {
				return strings.Replace(s, "tx, err := pool.BeginTx(ctx, ceremonyWriterTx())",
					"tx, err := pool.BeginTx(ctx, pgx.TxOptions{})", 1)
			},
			want: "R2 inj.go:14 beginHumanSessionWriter — открытие транзакции писателя не на ceremonyWriterTx()",
		},
		{
			name: "R2-opener-on-pool-begin",
			mutate: func(s string) string {
				return strings.Replace(s, "tx, err := pool.BeginTx(ctx, ceremonyWriterTx())",
					"tx, err := pool.Begin(ctx)", 1)
			},
			want: "R2 inj.go:14 beginHumanSessionWriter — открытие транзакции писателя не на ceremonyWriterTx()",
		},
		{
			name: "R2-port-opener-on-other-level",
			mutate: func(s string) string {
				return strings.Replace(s, "return r.pool.BeginTx(ctx, ceremonyWriterTx())",
					"return r.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.Serializable})", 1)
			},
			want: "R2 inj.go:6 OAuthCeremonyRepo.beginWriter — открытие транзакции писателя не на ceremonyWriterTx()",
		},
		{
			name: "R2-opener-gone",
			mutate: func(s string) string {
				i := strings.Index(s, "func beginHumanSessionWriter(")
				j := strings.Index(s, "func (r *HumanSessionRepo) Writer(")
				return s[:i] + s[j:]
			},
			want: "R2 открытие писателя сессии beginHumanSessionWriter в пакете не найдено",
		},
		{
			name: "R3-revocation-on-foreign-tx",
			mutate: func(s string) string {
				return s + `
func (r *HumanSessionRepo) Sweep(ctx context.Context) {
	tx, _ := r.pool.Begin(ctx)
	_ = revokeFamiliesOfSessionsTx(ctx, tx, nil, "x")
}
`
			},
			want: "R3 inj.go:41 HumanSessionRepo.Sweep — отзыв семейств снятием (revokeFamiliesOfSessionsTx)",
		},
		{
			name: "R4-port-writes-through-pool",
			mutate: func(s string) string {
				return s + `
func (r *OAuthCeremonyRepo) Noop(ctx context.Context) error {
	_, err := r.pool.Exec(ctx, "UPDATE kaname.token_families SET live = live")
	return err
}
`
			},
			want: "R4 inj.go:40 OAuthCeremonyRepo.Noop — метод порта пишет пулом (Exec)",
		},
		{
			// Законный близнец R4: тот же метод читает пулом.
			name: "R4-twin-port-reads-through-pool",
			mutate: func(s string) string {
				return s + `
func (r *OAuthCeremonyRepo) Noop(ctx context.Context) error {
	return r.pool.QueryRow(ctx, "SELECT 1").Scan()
}
`
			},
		},
		{
			name: "R5-door-without-scene",
			mutate: func(s string) string {
				return s + `
func (s *RegistrationStore) Writer(ctx context.Context) (*humanSessionWriter, error) {
	return beginHumanSessionWriter(ctx, s.pool)
}
`
			},
			want: "R5 RegistrationStore.Writer — дверь писателя сессии без обратной сцены",
		},
		{
			name: "R5-personal-door-without-scene",
			mutate: func(s string) string {
				return s + `
func (s *RegistrationStore) Writer(ctx context.Context) (*humanSessionWriter, error) {
	return s.beginPersonalAdmissionSession(ctx, "fresh", "", noPersonalAdmissionQueueLock)
}
`
			},
			want: "R5 RegistrationStore.Writer — дверь писателя сессии без обратной сцены",
		},
		{
			name:   "R5-scene-without-door",
			mutate: func(s string) string { return s },
			scenes: []string{"HumanSessionRepo.Writer", "HumanSessionRepo.Ghost"},
			want:   "R5 HumanSessionRepo.Ghost — сцена в sessionEnderDoors называет дверь, которой в дереве нет",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			src := tc.mutate(lawfulOpenersSrc)
			if tc.name != "control" && tc.name != "R5-scene-without-door" {
				require.NotEqual(t, lawfulOpenersSrc, src, "инъекция не легла")
			}
			scenes := tc.scenes
			if scenes == nil {
				scenes = lawfulScenes
			}
			c, findings, err := censusCeremonyWriterOpeners(map[string]string{"inj.go": src}, scenes)
			require.NoError(t, err)
			require.Equal(t, 1, c.files)
			if tc.want == "" {
				assert.Empty(t, findings, "законный близнец обязан молчать")
				return
			}
			require.Len(t, findings, 1, "инъекция роняет ровно одно правило: %v", findings)
			assert.Contains(t, findings[0], tc.want)
		})
	}

	t.Run("empty-walk", func(t *testing.T) {
		c, findings, err := censusCeremonyWriterOpeners(map[string]string{}, nil)
		require.NoError(t, err)
		assert.Zero(t, c.files)
		assert.Zero(t, c.writerBuilds)
		// Пустой обход — не «зелёное»: открытий нет, и перепись это называет.
		assert.Len(t, findings, 2, "пустой обход обязан называть отсутствие обоих открытий: %v", findings)
	})
}

// Узкая проверка новой цепочки: имя helper само по себе не даёт исключения.
// Четыре фактические двери, закрытый selector и настоящий coordinator/callback
// проверяются вместе. Старые инъекции без этой цепочки сохраняют свой предмет.
func admissionCeremonyChain(srcs map[string]string) []string {
	funcs := map[string]*ast.FuncDecl{}
	constants := map[string]ast.Expr{}
	for name, src := range srcs {
		f, err := parser.ParseFile(token.NewFileSet(), name, src, 0)
		if err != nil {
			return []string{"admission parse failed"}
		}
		for _, d := range f.Decls {
			switch d := d.(type) {
			case *ast.FuncDecl:
				_, key := declName(d)
				funcs[key] = d
			case *ast.GenDecl:
				if d.Tok == token.CONST {
					for _, spec := range d.Specs {
						values := spec.(*ast.ValueSpec)
						if len(values.Names) == 1 && len(values.Values) == 1 {
							constants[values.Names[0].Name] = values.Values[0]
						}
					}
				}
			}
		}
	}
	if funcs["HumanAdmissionParticipant.begin"] == nil {
		return nil
	}
	render := func(n ast.Node) string {
		var b bytes.Buffer
		_ = format.Node(&b, token.NewFileSet(), n)
		return b.String()
	}
	calls := func(f *ast.FuncDecl, name string) int {
		n := 0
		if f != nil {
			ast.Inspect(f.Body, func(node ast.Node) bool {
				if c, ok := node.(*ast.CallExpr); ok && render(c.Fun) == name {
					n++
				}
				return true
			})
		}
		return n
	}
	openingCalls := func(f *ast.FuncDecl) int {
		n := 0
		ast.Inspect(f.Body, func(node ast.Node) bool {
			if c, ok := node.(*ast.CallExpr); ok {
				name := ""
				switch fn := ast.Unparen(c.Fun).(type) {
				case *ast.Ident:
					name = fn.Name
				case *ast.SelectorExpr:
					name = fn.Sel.Name
				}
				switch name {
				case sessionWriterOpener, admissionOpener, personalAdmissionOpener, "begin", "beginCeremonyTx",
					"coordinatedAuthorityWriter", "coordinatedAuthorityWriterWithBegin", "Begin", "BeginTx", "BeginFunc", "BeginTxFunc":
					n++
				}
			}
			return true
		})
		return n
	}
	var findings []string
	fail := func(s string) { findings = append(findings, "R6 admission "+s) }
	for _, door := range []struct {
		name, opener string
		entry        int
	}{
		{"RegistrationStore.Writer", `s.beginPersonalAdmissionSession(ctx, "fresh", "", noPersonalAdmissionQueueLock)`, 0},
		{"RegistrationStore.verificationWriter", `s.beginPersonalAdmissionSession(ctx, "verification", userID, queueLock)`, 2},
		{"RegistrationStore.EmailChangeWriter", `s.beginAdmissionSession(ctx)`, 0},
		{"RecoveryCompletionStore.RecoveryCompletionWriter", `s.registration.beginPersonalAdmissionSession(ctx, "recovery", userID, personalAdmissionBothLocks)`, 0},
	} {
		f := funcs[door.name]
		if f == nil || f.Body == nil {
			fail("missing door " + door.name)
			continue
		}
		if len(f.Body.List) <= door.entry || render(f.Body.List[door.entry]) != "w, err := "+door.opener || openingCalls(f) != 1 {
			fail("door bypass " + door.name)
		}
	}
	verification := funcs["RegistrationStore.VerificationWriter"]
	if verification == nil || len(verification.Body.List) != 1 ||
		render(verification.Body.List[0]) != "return s.verificationWriter(ctx, userID, humansession.VerificationActivateInvite)" {
		fail("ordinary verification writer bypass")
	}
	for name, lock := range map[string]string{
		"noPersonalAdmissionQueueLock": `""`,
		"personalAdmissionMailLock":    "`LOCK TABLE ONLY kaname.invite_mail_outbox IN ROW EXCLUSIVE MODE NOWAIT`",
		"personalAdmissionAuditLock":   "`LOCK TABLE ONLY kaname.audit_outbox IN ROW EXCLUSIVE MODE NOWAIT`",
		"personalAdmissionBothLocks":   "`LOCK TABLE ONLY kaname.audit_outbox, ONLY kaname.invite_mail_outbox IN ROW EXCLUSIVE MODE NOWAIT`",
	} {
		if constants[name] == nil || render(constants[name]) != lock {
			fail("personal queue reservation")
		}
	}
	personal := funcs[personalAdmissionHelper]
	if personal == nil || personal.Body == nil || len(personal.Body.List) != 12 || openingCalls(personal) != 2 {
		fail("personal opener bypass")
	} else {
		// Ветка без билета возвращает писателя напрямую. Ветка с билетом
		// открывает писателя через тот же селектор и прикрепляет к нему билет.
		body := personal.Body.List
		fallback, ok := body[0].(*ast.IfStmt)
		if !ok || fallback.Init != nil || fallback.Else != nil || render(fallback.Cond) != personalFallbackCondition ||
			len(fallback.Body.List) != 1 || render(fallback.Body.List[0]) != "return s.beginAdmissionSession(ctx)" {
			fail("personal fallback bypass")
		}
		absent, ok := body[2].(*ast.IfStmt)
		if render(body[1]) != "ticketUser := user" || !ok || absent.Init != nil || absent.Else != nil ||
			render(absent.Cond) != `branch == "recovery" && user == ""` || len(absent.Body.List) != 1 ||
			render(absent.Body.List[0]) != `ticketUser = "usr-recovery-no-row-"` ||
			!strings.Contains(render(body[4]), "branch, string(ticketUser))") {
			fail("personal recovery ticket subject")
		}
		if render(body[6]) != "w, err := s.beginAdmissionSession(ctx)" {
			fail("personal ticket opener bypass")
		}
		onError, ok := body[7].(*ast.IfStmt)
		reserve, reserves := body[8].(*ast.IfStmt)
		if !reserves || reserve.Init != nil || reserve.Else != nil || len(reserve.Body.List) != 1 ||
			render(reserve.Cond) != `queueLock != noPersonalAdmissionQueueLock` {
			fail("personal queue reservation")
		} else {
			lock, ok := reserve.Body.List[0].(*ast.IfStmt)
			const acquire = "_, err := w.tx.Exec(ctx, string(queueLock))"
			if !ok || lock.Init == nil || render(lock.Init) != acquire || render(lock.Cond) != "err != nil" ||
				lock.Else != nil || len(lock.Body.List) != 4 || render(lock.Body.List[0]) != "ticket.close()" ||
				render(lock.Body.List[1]) != "var e *pgconn.PgError" ||
				render(lock.Body.List[3]) != "return nil, preparedEntryFailure(err, policyRollback(ctx, w.tx))" {
				fail("personal queue reservation")
			} else if busy, ok := lock.Body.List[2].(*ast.IfStmt); !ok || busy.Init != nil || busy.Else != nil ||
				render(busy.Cond) != `errors.As(err, &e) && e.Code == "55P03"` || len(busy.Body.List) != 1 ||
				render(busy.Body.List[0]) != "err = errors.Join(kaname.ErrAuthorityClassificationChanged, err)" {
				fail("personal queue conflict")
			}
		}
		discard, discards := body[9].(*ast.IfStmt)
		if !ok || onError.Init != nil || onError.Else != nil || render(onError.Cond) != "err != nil" ||
			len(onError.Body.List) != 2 || render(onError.Body.List[0]) != "ticket.close()" || render(onError.Body.List[1]) != "return nil, err" ||
			!discards || discard.Init != nil || discard.Else != nil || render(discard.Cond) != `ticketUser != user || (branch == "verification" && queueLock != personalAdmissionBothLocks)` ||
			len(discard.Body.List) != 2 || render(discard.Body.List[0]) != "ticket.close()" || render(discard.Body.List[1]) != "return w, nil" ||
			render(body[10]) != "w.personal = ticket" || render(body[11]) != "return w, nil" {
			fail("personal writer substitution")
		}
	}
	selectFn := funcs[admissionSelector]
	if selectFn == nil || len(selectFn.Body.List) != 6 || calls(selectFn, "s.participant.begin") != 1 || calls(selectFn, sessionWriterOpener) != 1 {
		fail("explicit configured selector")
	} else {
		branch, ok := selectFn.Body.List[1].(*ast.IfStmt)
		if !ok || render(branch.Cond) != "s.participantConfigured" || len(branch.Body.List) != 1 || render(branch.Body.List[0]) != "return s.participant.begin(ctx, s.pool)" {
			fail("configured fallback")
		}
	}
	begin := funcs["HumanAdmissionParticipant.begin"]
	if calls(begin, "p.repo.coordinatedAuthorityWriterWithBegin") != 1 {
		fail("coordinator required")
	}
	parallel := funcs["HumanAdmissionParticipant.beginParallelRegistration"]
	if parallel == nil || openingCalls(parallel) != 1 || calls(parallel, "p.beginCeremonyTx") != 1 ||
		calls(parallel, "tx.QueryRow") != 1 || !strings.Contains(render(parallel.Body), "SELECT kaname.authority_parallel_registration_enter_v1(") ||
		!strings.Contains(render(parallel.Body), "SELECT kaname.authority_parallel_registration_enter_v2(") ||
		!strings.Contains(render(parallel.Body), "if p.orderedRegistration {") ||
		!strings.Contains(render(parallel.Body), "tx.QueryRow(ctx, entry,") {
		fail("fresh registration ceremony callback")
	}
	fresh := false
	for _, stmt := range begin.Body.List {
		branch, ok := stmt.(*ast.IfStmt)
		if ok && branch.Init != nil && render(branch.Init) == "candidate, ok := kaname.RegistrationCandidateFromContext(ctx)" &&
			render(branch.Cond) == "ok && p.parallelRegistration" && len(branch.Body.List) == 3 &&
			render(branch.Body.List[0]) == "tx, err := p.beginParallelRegistration(ctx, candidate)" {
			fresh = true
		}
	}
	if !fresh || calls(begin, "p.beginParallelRegistration") != 1 {
		fail("fresh registration candidate entry")
	}

	found := false
	identityGlobal := false
	ast.Inspect(begin.Body, func(n ast.Node) bool {
		if a, ok := n.(*ast.AssignStmt); ok && len(a.Rhs) == 1 {
			if c, ok := a.Rhs[0].(*ast.CallExpr); ok && render(c.Fun) == "p.repo.coordinatedAuthorityWriterWithBegin" {
				found = len(a.Lhs) == 2 && render(a.Lhs[0]) == "w" && len(c.Args) == 4 && render(c.Args[0]) == "ctx" && render(c.Args[1]) == "intent" && render(c.Args[2]) == "\"participant\"" && render(c.Args[3]) == "p.beginCeremonyTx"
			}
		}
		if c, ok := n.(*ast.CompositeLit); ok && render(c.Type) == "kaname.AuthorityWriteIntent" {
			fields := map[string]ast.Expr{}
			for _, e := range c.Elts {
				if kv, ok := e.(*ast.KeyValueExpr); ok {
					fields[render(kv.Key)] = kv.Value
				}
			}
			plan, ok := fields["Plan"].(*ast.CompositeLit)
			identityGlobal = len(fields) == 3 && render(fields["Kind"]) == "kaname.AuthorityIdentity" && render(fields["Bundle"]) == "p.bundle" && ok && render(plan.Type) == "kaname.AuthorityFencePlan" && len(plan.Elts) == 1 && render(plan.Elts[0]) == "Mode: kaname.AuthorityFenceGlobal"
		}
		if c, ok := n.(*ast.CompositeLit); ok && isIdentNamed(c.Type, sessionWriterType) {
			if len(c.Elts) != 1 || (render(c.Elts[0]) != "tx: w.tx" && (!fresh || render(c.Elts[0]) != "tx: tx")) {
				fail("foreign transaction constructor")
			}
		}
		return true
	})
	if !found {
		fail("coordinator purpose/callback")
	}
	if !identityGlobal {
		fail("GLOBAL Identity intent")
	}
	callback := funcs["HumanAdmissionParticipant.beginCeremonyTx"]
	if callback == nil || len(callback.Body.List) != 2 || calls(callback, "p.repo.master.BeginTx") != 1 {
		fail("ceremony callback")
	} else if render(callback.Body.List[1]) != "return p.repo.master.BeginTx(ctx, ceremonyWriterTx())" {
		fail("ceremony options")
	}
	return findings
}

func TestHumanAdmissionCeremonyChainRejectsBypasses(t *testing.T) {
	original := packageSources(t)
	require.Empty(t, admissionCeremonyChain(original))
	for _, tc := range []struct{ name, path, old, new, want string }{
		{"recovery_direct", "recovery_completion_store.go",
			`s.registration.beginPersonalAdmissionSession(ctx, "recovery", userID, personalAdmissionBothLocks)`, `beginHumanSessionWriter(ctx, s.registration.pool)`,
			"door bypass RecoveryCompletionStore.RecoveryCompletionWriter"},
		{"recovery_receiver", "recovery_completion_store.go",
			`s.registration.beginPersonalAdmissionSession(ctx, "recovery", userID, personalAdmissionBothLocks)`, `s.beginPersonalAdmissionSession(ctx, "recovery", userID, personalAdmissionBothLocks)`,
			"door bypass RecoveryCompletionStore.RecoveryCompletionWriter"},
		{"registration_branch", "registration_store.go",
			`s.beginPersonalAdmissionSession(ctx, "fresh", "", noPersonalAdmissionQueueLock)`, `s.beginPersonalAdmissionSession(ctx, "recovery", "", noPersonalAdmissionQueueLock)`,
			"door bypass RegistrationStore.Writer"},
		{"verification_user", "registration_store.go",
			`s.beginPersonalAdmissionSession(ctx, "verification", userID, queueLock)`, `s.beginPersonalAdmissionSession(ctx, "verification", "", queueLock)`,
			"door bypass RegistrationStore.verificationWriter"},
		{"personal_fallback", "personal_bootstrap_command.go",
			`return s.beginAdmissionSession(ctx)`, `return beginHumanSessionWriter(ctx, s.pool)`, "personal fallback bypass"},
		{"personal_fallback_predicate", "personal_bootstrap_command.go",
			personalFallbackCondition, `true`, "personal fallback bypass"},
		{"personal_ticket_opener", "personal_bootstrap_command.go",
			`w, err := s.beginAdmissionSession(ctx)`, `w, err := beginHumanSessionWriter(ctx, s.pool)`, "personal ticket opener bypass"},
		{"personal_empty_recovery_ticket_attached", "personal_bootstrap_command.go",
			`ticketUser != user || (branch == "verification" && queueLock != personalAdmissionBothLocks)`, `false`, "personal writer substitution"},
		{"personal_queue_skip_recovery", "recovery_completion_store.go",
			`s.registration.beginPersonalAdmissionSession(ctx, "recovery", userID, personalAdmissionBothLocks)`,
			`s.registration.beginPersonalAdmissionSession(ctx, "recovery", userID, noPersonalAdmissionQueueLock)`,
			"door bypass RecoveryCompletionStore.RecoveryCompletionWriter"},
		{"personal_queue_missing_mail", "personal_bootstrap_command.go",
			`ONLY kaname.audit_outbox, ONLY kaname.invite_mail_outbox`, `ONLY kaname.audit_outbox`, "personal queue reservation"},
		{"personal_queue_waits", "personal_bootstrap_command.go",
			`IN ROW EXCLUSIVE MODE NOWAIT`, `IN ROW EXCLUSIVE MODE`, "personal queue reservation"},
		{"personal_queue_missing_rollback", "personal_bootstrap_command.go",
			`preparedEntryFailure(err, policyRollback(ctx, w.tx))`, `err`, "personal queue reservation"},
		{"personal_queue_wrong_conflict", "personal_bootstrap_command.go",
			`e.Code == "55P03"`, `e.Code == "42501"`, "personal queue conflict"},
		{"personal_recovery_issuer_subject", "personal_bootstrap_command.go",
			`branch, string(ticketUser))`, `branch, string(user))`, "personal recovery ticket subject"},
		{"personal_extra_opener", "personal_bootstrap_command.go",
			`if err != nil || len(ticket.key)`, `if _, _ = s.pool.Begin(ctx); err != nil || len(ticket.key)`, "personal opener bypass"},
		{"personal_writer_substitution", "personal_bootstrap_command.go",
			`return w, nil`, `return &humanSessionWriter{tx: w.tx}, nil`, "personal writer substitution"},
		{"purpose", "human_admission_participant.go",
			`ctx, intent, "participant", p.beginCeremonyTx`, `ctx, intent, "decision", p.beginCeremonyTx`, "coordinator purpose/callback"},
		{"wrong_level", "human_admission_participant.go",
			`return p.repo.master.BeginTx(ctx, ceremonyWriterTx())`, `return p.repo.master.BeginTx(ctx, pgx.TxOptions{})`, "ceremony options"},
		{"configured_fallback", "human_admission_participant.go",
			`return s.participant.begin(ctx, s.pool)`, `return beginHumanSessionWriter(ctx, s.pool)`, "explicit configured selector"},
		{"foreign_tx", "human_admission_participant.go", `tx: w.tx`, `tx: nil`, "foreign transaction constructor"},
		{"fresh_without_candidate", "human_admission_participant.go",
			`ok && p.parallelRegistration`, `true`, "fresh registration candidate entry"},
		{"fresh_unsigned", "admission_parallel.go",
			`SELECT kaname.authority_parallel_registration_enter_v1(`, `SELECT kaname.an_ordinary_entry(`, "fresh registration ceremony callback"},
		{"ordered_unsigned", "admission_parallel.go",
			`SELECT kaname.authority_parallel_registration_enter_v2(`, `SELECT kaname.an_ordinary_entry(`, "fresh registration ceremony callback"},
		{"ignore_ordered", "admission_parallel.go",
			`if p.orderedRegistration {`, `if false {`, "fresh registration ceremony callback"},
		{"kind", "human_admission_participant.go", `kaname.AuthorityIdentity`, `kaname.AuthorityGroup`, "GLOBAL Identity intent"},
		{"scope", "human_admission_participant.go", `kaname.AuthorityFenceGlobal`, `kaname.AuthorityFenceAccounts`, "GLOBAL Identity intent"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			copy := map[string]string{}
			for k, v := range original {
				copy[k] = v
			}
			require.Contains(t, copy[tc.path], tc.old)
			copy[tc.path] = strings.Replace(copy[tc.path], tc.old, tc.new, 1)
			require.Contains(t, admissionCeremonyChain(copy), "R6 admission "+tc.want)
		})
	}
}
