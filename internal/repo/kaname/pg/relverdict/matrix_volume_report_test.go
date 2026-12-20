// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package relverdict_test

// matrix_volume_report_test.go — отчёт прибора объёма.
//
// Вынесен из файла замера, чтобы замер читался как замер: сборка текста и
// снятие величин — разные предметы, и смешивать их в одном файле значит
// прятать второй за первым.

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/scalegrid"
	"github.com/PRO-Robotech/kaname/internal/testsupport/platformtree"
)

// matrixReportAbsPath — абсолютный путь отчёта, разрешённый от КОРНЯ дерева.
//
// Корень спрашивается у git, а не собирается из `..`: рабочая копия может быть
// где угодно, и относительный путь уехал бы мимо дерева молча. Команда идёт
// через `pkg/gitenv` — прямой вызов git унаследовал бы `GIT_DIR` и увёл бы
// вопрос в чужой репозиторий.
// РАЗРЕШИТЕЛЬ ОДИН НА ВСЕ ТРИ ОТЧЁТА, и здесь стояла ТРЕТЬЯ его копия.
//
// Копия склеивала вершину git с координатой, несущей историческую приставку
// модуля. После выноса службы отдельным репозиторием читатель находил файл,
// а писатель пытался открыть его в несуществующем подкаталоге.
//
// Цена измерена дважды, оба раза полным прогоном: замер объёма отрабатывал все
// четыре точки сетки (944 с и 974 с) и не мог записать результат. Второй раз —
// уже ПОСЛЕ починки общего разрешителя: соседние два отчёта чинились ею, а этот
// шёл мимо, потому что нёс свою копию.
func matrixReportAbsPath() (string, error) {
	return scalegrid.AbsPathOf(matrixReportPath)
}

// humanBytes — байты в читаемом виде. Само число печатается рядом: округление
// удобно читать, но сверять по нему нельзя.
func humanBytes(b int64) string {
	switch {
	case b >= 1<<30:
		return fmt.Sprintf("%.2f ГиБ", float64(b)/float64(int64(1)<<30))
	case b >= 1<<20:
		return fmt.Sprintf("%.1f МиБ", float64(b)/float64(int64(1)<<20))
	case b >= 1<<10:
		return fmt.Sprintf("%.1f КиБ", float64(b)/float64(int64(1)<<10))
	default:
		return fmt.Sprintf("%d Б", b)
	}
}

// ratioOf — отношение верхней величины к нижней. Ноль в знаменателе даёт ноль:
// «во столько-то раз» от нуля не считается, и печатать там бесконечность
// значило бы выдать отсутствие основания за результат.
func ratioOf(hi, lo int64) float64 {
	if lo == 0 {
		return 0
	}
	return float64(hi) / float64(lo)
}

// growthVerdict — ответ на главный вопрос ОДНОЙ строкой, по сумме отданных и отброшенных строк.
//
// Порог назван ДО прогона и здесь же: до двух — «не растёт» (дребезг плана и
// смена способа доступа дают такой разброс без всякой деградации); до
// логарифма от кратности объёма — «логарифмически»; дальше — «линейно или
// хуже». Порог, подобранный ПОСЛЕ прогона, описывал бы полученное число, а не
// свойство запроса.
func growthVerdict(hi, lo int64, volumeFactor float64) string {
	switch {
	case hi <= 0 || lo <= 0 || volumeFactor <= 1:
		return "не установлено (нужны положительные замеры на обеих границах и рост объёма)"
	case ratioOf(hi, lo) <= matrixFlatCeiling:
		return "НЕ РАСТЁТ (плоско)"
	case ratioOf(hi, lo) <= logCeiling(volumeFactor):
		return "растёт ЛОГАРИФМИЧЕСКИ"
	default:
		return "растёт ЛИНЕЙНО или хуже"
	}
}

// matrixFlatCeiling — во сколько раз несущая величина вправе вырасти, чтобы
// это ещё считалось «не растёт».
//
// Два — тот же запас, что у соседних приборов этого дерева. Деградация этого
// класса даёт ПОРЯДКИ, а не проценты, и двойка отделяет её от дребезга с
// огромным запасом.
const matrixFlatCeiling = 2.0

// logCeiling — потолок логарифмического роста при данной кратности объёма.
//
// Кратность объёма между нижней и верхней точкой равна 1000; логарифм по
// основанию 2 от неё ≈ 10. Множитель 1.5 — тот же запас на дребезг.
func logCeiling(volumeFactor float64) float64 {
	if volumeFactor <= 1 {
		return matrixFlatCeiling
	}
	l := 1.0
	for v := volumeFactor; v > 1; v /= 2 {
		l++
	}
	return l * 1.5
}

func matrixProvenance() scalegrid.Provenance {
	prov := scalegrid.TakeProvenanceOf(matrixRunCommand, nil, matrixFingerprint)
	prov.GridText = matrixGridText()
	prov.GridDigest = matrixGridDigest()
	return prov
}

// renderMatrixReport — отчёт целиком.
func renderMatrixReport(prov scalegrid.Provenance, results []matrixResult, wall time.Duration) (string, error) {
	if len(results) < 2 {
		return "", fmt.Errorf("для сравнения нужны минимум две точки объёма")
	}
	header, err := prov.Header("R7-3 — ПРИБОР ОБЪЁМА: ОДНА ОПЕРАЦИЯ ПРОТИВ НАЛИТОЙ МАТРИЦЫ")
	if err != nil {
		return "", err
	}

	var b strings.Builder
	w := func(f string, a ...any) { fmt.Fprintf(&b, f, a...) }
	w("%s", header)

	w("\nЧТО ЭТОТ ОТЧЁТ ИЗМЕРЯЕТ И ЧЕГО НЕ ИЗМЕРЯЕТ (дословно)\n")
	w("  ИЗМЕРЯЕТ   стоимость ОДНОЙ операции при налитой матрице прав: объекты и\n")
	w("             выдачи растут ВМЕСТЕ, операций делается по одной. Четыре\n")
	w("             операции: запись выдачи · вердикт (allow) · отзыв выдачи ·\n")
	w("             вердикт после отзыва (deny). Запись и отзыв идут ПРОДУКТОВЫМ\n")
	w("             путём (repo.Writer → AccessBindingsW), вердикт — реляционной\n")
	w("             формой relverdict поверх настоящего Postgres.\n")
	w("  НЕ ИЗМЕРЯЕТ материализацию прав (reconcile.Reconciler) — она не\n")
	w("             запускается, и это не пропуск: отзыв даёт отказ немедленно,\n")
	w("             потому что ветвь выдач вердикта читает состояние строки;\n")
	w("             сеть, край и кэши вердиктов.\n")
	w("  НЕ МЕРИТ ОСЬ ПРЯМЫХ ФАКТОВ, и это надо знать при чтении вердиктов ниже.\n")
	w("             Сетка растит объекты и выдачи; таблица прямых фактов\n")
	w("             (kaname.relation_fact) держится на ОДНОЙ строке во всех\n")
	w("             четырёх точках — это видно в разбивке по таблицам выше.\n")
	w("             Между тем безусловное основание вердикта читается именно из\n")
	w("             неё, а наполняет её триггер журнала намерений, то есть её\n")
	w("             размер растёт со всяким владением и всяким указателем области.\n")
	w("             Значит «плоско» и «логарифмически» ниже сказаны про ОСИ ЭТОЙ\n")
	w("             СЕТКИ, а не про все. Предикат снятия оговорки: завести точку,\n")
	w("             где растёт число фактов, и снять её тем же прибором.\n")
	w("             Прежде здесь стояла строка про внешний движок отношений («его\n")
	w("             здесь нет, он требует поднятого стенда»). Движка нет нигде —\n")
	w("             он снят стадией S6 эпика kacho#747, — и оговорка о нём стала бы\n")
	w("             утверждением о существовании снятого.\n")
	w("  Числа этого отчёта НЕЛЬЗЯ складывать с числами приборов R7-1 и R7-2:\n")
	w("  у R7-1 варьируется ОДНА ось при неподвижных остальных, у R7-2 — размер\n")
	w("  одной выдачи. Единицы совпадают, предметы — нет.\n")

	w("\nЧЕМ СНЯТА КАЖДАЯ КОЛОНКА (единицы не складываются между собой)\n")
	w("  строк(несущая)  — Actual Rows × Actual Loops листовых узлов плана\n")
	w("                    (EXPLAIN ANALYZE BUFFERS VERBOSE FORMAT JSON, pg/planrows)\n")
	w("                    У записи суммируются ОБА верхних плана: выдача и субъекты.\n")
	w("                    Это не полная физическая стоимость транзакции: SQL триггеров\n")
	w("                    сохранён отдельно с контекстом функций и backendPID ниже.\n")
	w("                    Буферы и время родителя включают потомков и повторно не суммируются.\n")
	w("  отброшено       — Rows Removed by Filter/Index Recheck/Join Filter, тем же прибором\n")
	w("  тронуто         — отданные и отброшенные строки. По их сумме оценивается рост\n")
	w("  сверочная       — pg_stat_xact_all_tables (seq_tup_read + idx_tup_fetch),\n")
	w("                    считает Postgres. Снимается ТОЛЬКО на чтениях: запись и\n")
	w("                    отзыв идут в собственной транзакции продукта, изнутри\n")
	w("                    которой прибор не спрашивает. Прочерк здесь означает\n")
	w("                    «не спрашивали», а НЕ «ноль прочитано».\n")
	w("  обращений       — круговых обращений к БД на ОДНУ операцию, трассировщиком\n")
	w("                    pgx. Счёт идёт ОТ ПЕРВОГО СТЕЙТМЕНТА операции: открытие\n")
	w("                    транзакции пулом в него не входит, как и собственные\n")
	w("                    запросы прибора. Отсюда 3 у записи (вставка выдачи ·\n")
	w("                    вставка её субъектов · фиксация) и 2 у отзыва\n")
	w("                    (обновление · фиксация). Это вызовы клиента, не число SQL триггеров.\n")
	w("  p50/p95         — часы; нулевой цикл прогревочный и в выборку не входит.\n")
	w("                    НАБЛЮДЕНИЕ, не вердикт: миллисекунда на этой машине\n")
	w("                    устаревает раньше, чем свойство запроса.\n")

	w("\nПЛАН ЗАПИСИ И ОТЗЫВА СНЯТ НА ДВОЙНИКЕ — сказано, а не спрятано\n")
	w("  `EXPLAIN ANALYZE` ИСПОЛНЯЕТ то, что планирует. Повторить настоящую вставку\n")
	w("  значило бы нарушить уникальность действующей выдачи, а повторить отзыв —\n")
	w("  получить отказ по состоянию. Поэтому планы записи и отзыва сняты на ТОМ ЖЕ\n")
	w("  захваченном операторе с другим идентификатором, в транзакции, которая\n")
	w("  затем откачена. Настоящие операции закоммичены; их часы и обращения сняты\n")
	w("  отдельно, на них самих. Планы чтений сняты на настоящем состоянии —\n")
	w("  вопрос идемпотентен, и повторять его безопасно.\n")
	w("  После всех операторов записи выполняется SET CONSTRAINTS ALL IMMEDIATE:\n")
	w("  так отложенные ограничения исполняются до отката. COMMIT/WAL/fsync этим\n")
	w("  не измеряются; часы настоящего COMMIT входят только в выборку операции.\n")
	w("  auto_explain собирает вложенный SQL с sample_rate=1 только на плановых\n")
	w("  двойниках, вне замера часов. Верхние JSON EXPLAIN и вложенные JSON\n")
	w("  сохранены целиком. Полный физический итог строк здесь не объявляется.\n")

	// ── таблица объёма
	w("\n\nОБЪЁМ БАЗЫ ПО ТОЧКАМ (перепись по каждой таблице порознь, счётом ПО ФАКТУ)\n")
	w("%s\n", strings.Repeat("-", 126))
	w("%-12s %12s %14s %14s %14s %12s\n",
		"точка", "объектов", "рёбер", "выдач", "строк ВСЕГО", "места")
	for _, r := range results {
		w("%-12s %12d %14d %14d %14d %12s\n",
			r.point.Name, r.census.MirrorObjects, r.census.Edges, r.census.Bindings,
			r.dbRows, humanBytes(r.dbBytes))
	}

	w("\nПЕРЕПИСЬ ПО ТАБЛИЦАМ (строк / места) — по каждой точке\n")
	for _, r := range results {
		w("  %s · посев %s\n", r.point, r.seedIn.Round(time.Millisecond))
		for _, tc := range r.tables {
			w("    %-26s %12d строк %12s\n", tc.table, tc.rows, humanBytes(tc.bytes))
		}
		w("    %-26s %12d строк %12s\n", "ИТОГО", r.dbRows, humanBytes(r.dbBytes))
		w("    выдач, называющих спрашиваемого %d · членств в группах %d · "+
			"ролей/глаголов/правил %d/%d/%d · фактов %d\n",
			r.census.BindingsNamingSubject, r.census.GroupMemberships,
			r.census.Roles, r.census.RoleVerbs, r.census.RoleRules, r.census.Facts)
	}

	// ── по операциям
	w("\n\nСТОИМОСТЬ ОДНОЙ ОПЕРАЦИИ ПО ТОЧКАМ ОБЪЁМА\n")
	for _, k := range matrixOps() {
		w("\n%s\n%s\n", strings.ToUpper(string(k)), strings.Repeat("-", 126))
		w("%-12s %14s %10s %10s %10s %11s %8s %12s %12s\n",
			"точка", "строк ВСЕГО", "строк", "отброш.", "тронуто", "сверочная",
			"обращ.", "p50", "p95")
		for _, r := range results {
			o := r.ops[k]
			corr := "        —"
			if o.tuplesTaken {
				corr = fmt.Sprintf("%9d", o.tuples)
			}
			w("%-12s %14d %10d %10d %10d %11s %8d %12s %12s\n",
				r.point.Name, r.dbRows, o.rows, o.removed, o.touched, corr, o.calls,
				o.p50.Round(time.Microsecond), o.p95.Round(time.Microsecond))
		}
		lo, hi := results[0].ops[k], results[len(results)-1].ops[k]
		volFactor := ratioOf(results[len(results)-1].dbRows, results[0].dbRows)
		w("\n  отношение верхней точки к нижней:\n")
		w("    строк(несущая) %.2f · тронуто %.2f · p50 %.2f\n",
			ratioOf(hi.rows, lo.rows), ratioOf(hi.touched, lo.touched),
			ratioOf(int64(hi.p50), int64(lo.p50)))
		w("    при росте объёма базы в %.0f раз\n", volFactor)
		w("  ВЕРДИКТ по «тронуто» — %s\n", growthVerdict(hi.touched, lo.touched, volFactor))
		if o := results[0].ops[k]; o.verdict != "" {
			w("  исход вердикта по точкам:")
			for _, r := range results {
				w(" %s→%s", r.point.Name, r.ops[k].verdict)
			}
			w("  (утверждается, а не печатается: несовпадение роняет прогон)\n")
		}
		w("  план по точкам:\n")
		for _, r := range results {
			o := r.ops[k]
			if !o.planTaken || strings.TrimSpace(o.plan) == "" {
				w("    %-12s план не снимался\n", r.point.Name)
				continue
			}
			w("    %-12s [%s]\n", r.point.Name, o.plan)
		}
		w("  Полные SQL-свидетельства (верхние планы и вложенный SQL раздельно):\n")
		for _, r := range results {
			o := r.ops[k]
			body, err := json.MarshalIndent(struct {
				Roots              []matrixRootPlan  `json:"roots"`
				PhysicalSQL        []matrixSQLNotice `json:"physicalSQL"`
				ConstraintsChecked bool              `json:"constraintsChecked"`
			}{o.roots, o.physicalSQL, o.constraintsChecked}, "", "  ")
			if err != nil {
				return "", fmt.Errorf("отчёт не собран: SQL-свидетельство %s/%s: %w", r.point.Name, k, err)
			}
			w("    %s\n%s\n", r.point.Name, body)
		}
	}

	// ── главный вопрос
	w("\n\nГЛАВНЫЙ ВОПРОС: РАСТЁТ ЛИ СТОИМОСТЬ ОДНОЙ ОПЕРАЦИИ С ОБЪЁМОМ БАЗЫ\n")
	w("%s\n", strings.Repeat("-", 126))
	volFactor := ratioOf(results[len(results)-1].dbRows, results[0].dbRows)
	w("  объём базы вырос в %.0f раз (%d → %d строк, %s → %s)\n",
		volFactor, results[0].dbRows, results[len(results)-1].dbRows,
		humanBytes(results[0].dbBytes), humanBytes(results[len(results)-1].dbBytes))
	w("\n%-34s %14s %14s %14s %14s\n",
		"операция", "несущая ×", "тронуто ×", "p50 ×", "вердикт")
	for _, k := range matrixOps() {
		lo, hi := results[0].ops[k], results[len(results)-1].ops[k]
		w("%-34s %14.2f %14.2f %14.2f   %s\n", k,
			ratioOf(hi.rows, lo.rows), ratioOf(hi.touched, lo.touched),
			ratioOf(int64(hi.p50), int64(lo.p50)),
			growthVerdict(hi.touched, lo.touched, volFactor))
	}
	w("\n  Потолки объявлены ДО прогона и стоят константами в коде:\n")
	w("    «не растёт» — отношение «тронуто» ≤ %.1f\n", matrixFlatCeiling)
	w("    «логарифмически» — отношение «тронуто» ≤ %.1f при этой кратности объёма\n",
		logCeiling(volFactor))
	w("  Потолок, подобранный ПОСЛЕ прогона, описывал бы полученное число, а не\n")
	w("  свойство запроса, — поэтому он здесь, а не в выводах.\n")

	w("%s", clocksSection(results))

	w("\n\nЧЕГО ЭТОТ ЗАМЕР НЕ ДОСТИГ — названо числом, а не умолчанием\n")
	w("%s\n", strings.Repeat("-", 126))
	w("  РАЗЛИЧНЫХ СУБЪЕКТОВ — %d, а не 10 000.\n", results[len(results)-1].tables[9].rows)
	w("    Предел заведён посевщиком, которым прибор пользуется (пул на 1000\n")
	w("    различных пользователей), и причина названа в его коде: сторож\n")
	w("    существования субъекта берёт блокировку строки НА КАЖДУЮ вставку обеих\n")
	w("    таблиц выдачи, и миллион различных субъектов означает миллион различных\n")
	w("    блокировок в одной транзакции — измерено соседом: 58 минут без\n")
	w("    завершения. Поднимать предел значило бы завести ВТОРУЮ копию посевщика,\n")
	w("    которая разошлась бы с первой молча. Ось субъектов остаётся НЕ\n")
	w("    ИЗМЕРЕННОЙ; на стоимость вердикта она, по устройству запроса, влияет\n")
	w("    через ЧИСЛО СТРОК выдач (оно измерено), а не через число различных\n")
	w("    значений в них.\n")
	w("  ОТПЕЧАТОК ПРЕДМЕТА покрывает путь ЧТЕНИЯ, но не путь ЗАПИСИ.\n")
	w("    Он вычисляется общей с прибором R7-1 функцией и охватывает не-тестовые\n")
	w("    файлы relverdict и scalegrid плюс миграции. Файлы продуктового писателя\n")
	w("    выдач (`access_binding_repo.go` и соседние) под него НЕ попадают, значит\n")
	w("    их правка НЕ сделает этот отчёт несвежим автоматически. Заводить второй\n")
	w("    отпечаток здесь было бы двумя местами об одном предмете; предмет назван,\n")
	w("    чтобы следующий читатель не принял молчание гейта за неизменность\n")
	w("    пути записи.\n")

	w("\n\nОБЪЁМ ОСМОТРЕННОГО\n")
	w("  точек исполнено %d, операций на точку 4, полных циклов на точку %d\n",
		len(results), matrixRepeats)
	w("  основных операций цикла исполнено %d, настенное время %s\n",
		len(results)*4*matrixRepeats, wall.Round(time.Second))
	w("  Посев, подготовка allow, Ask при снятии планов, EXPLAIN ANALYZE,\n")
	w("  проверка ограничений, очистка и SQL триггеров в это число не входят.\n")
	return b.String(), nil
}

// clocksSection сопоставляет два измеренных отношения и публикует только
// подтверждённый результат. Запас берётся из установленного потолка прибора.
func clocksSection(results []matrixResult) string {
	var b strings.Builder
	lo, hi := results[0].ops[opCheck], results[len(results)-1].ops[opCheck]
	rowsFactor := ratioOf(hi.rows, lo.rows)
	timeFactor := ratioOf(int64(hi.p50), int64(lo.p50))
	if rowsFactor <= 0 || timeFactor <= 0 {
		fmt.Fprintln(&b, "\n\nЧАСЫ И НЕСУЩАЯ ВЕЛИЧИНА: ОТНОШЕНИЕ НЕ УСТАНОВЛЕНО")
		fmt.Fprintf(&b, "  Нужны положительные замеры на обеих границах: несущая %d → %d, p50 %s → %s.\n",
			lo.rows, hi.rows, lo.p50, hi.p50)
		return b.String()
	}

	ratio := rowsFactor / timeFactor
	spread := max(ratio, 1/ratio)
	if spread <= matrixFlatCeiling {
		fmt.Fprintln(&b, "\n\nЧАСЫ И НЕСУЩАЯ ВЕЛИЧИНА НЕ РАСХОДЯТСЯ")
	} else {
		fmt.Fprintln(&b, "\n\nЧАСЫ РАСХОДЯТСЯ С НЕСУЩЕЙ ВЕЛИЧИНОЙ")
	}
	fmt.Fprintln(&b, strings.Repeat("-", 126))
	fmt.Fprintf(&b, "  Отрицательное чтение: несущая ×%.2f, p50 ×%.2f, отношение ×%.2f при допуске %.1f.\n",
		rowsFactor, timeFactor, spread, matrixFlatCeiling)
	plans := matrixDistinctPlans(results, opCheck)
	if plans == 1 && everyPointHasPlan(results, opCheck) {
		fmt.Fprintln(&b, "  План НЕ МЕНЯЛСЯ, сняты все точки.")
	} else {
		fmt.Fprintf(&b, "  Снято различных форм плана: %d. Формы приведены по точкам.\n", plans)
	}
	fmt.Fprintln(&b, "  Причину изменения часов этот замер не устанавливает. Для сравнения с p50 взяты отданные строки, для оценки роста — «тронуто».")
	return b.String()
}

func everyPointHasPlan(results []matrixResult, kind opKind) bool {
	for _, result := range results {
		if o := result.ops[kind]; !o.planTaken || strings.TrimSpace(o.plan) == "" {
			return false
		}
	}
	return true
}

func matrixDistinctPlans(results []matrixResult, k opKind) int {
	shapes := map[string]bool{}
	for _, r := range results {
		if o := r.ops[k]; o.planTaken && strings.TrimSpace(o.plan) != "" {
			shapes[o.plan] = true
		}
	}
	return len(shapes)
}

// TestMatrixReportPathResolvesWhereTheFreshnessGateReadsIt — писатель отчёта
// объёма приводит координату ТУДА ЖЕ, куда её читает гейт свежести.
//
// Проба заведена потому, что копия разрешителя здесь БЫЛА, и цена её измерена
// полным прогоном дважды: замер отрабатывал четыре точки сетки и выбрасывал
// результат. Соседние два отчёта чинились общим разрешителем, а этот шёл мимо.
func TestMatrixReportPathResolvesWhereTheFreshnessGateReadsIt(t *testing.T) {
	t.Parallel()
	byWriter, err := matrixReportAbsPath()
	if err != nil {
		t.Fatalf("проверка НЕ ИСПОЛНЯЛАСЬ: писатель не разрешил координату: %v", err)
	}
	byReader := platformtree.RequirePath(t, matrixReportPath)
	if byWriter != byReader {
		t.Fatalf("координата %s приводится к РАЗНЫМ местам:\n  писатель: %s\n  читатель: %s\n"+
			"Гейт свежести объявит отчёт устаревшим, а исполнить его требование будет нечем: "+
			"замер отработает и не запишется.", matrixReportPath, byWriter, byReader)
	}
	if st, serr := os.Stat(filepath.Dir(byWriter)); serr != nil || !st.IsDir() {
		t.Fatalf("каталог артефакта %s не существует (%v) — запись отчёта отказала бы",
			filepath.Dir(byWriter), serr)
	}
	t.Logf("координата %s → %s", matrixReportPath, byWriter)
}
