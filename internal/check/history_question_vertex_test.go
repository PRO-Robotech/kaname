// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

// history_question_vertex_test.go — ГЕЙТ КЛАССА: вопрос об истории задаётся
// СТВОЛУ, а не рабочей вершине (задача PRO-Robotech/kaname#63).
//
// Предмет, перечень глаголов и границы разбора — в шапке
// `history_question_vertex.go`; здесь они не пересказываются.
//
// # ЧТО ТРЕБУЕТ ГЕЙТ
//
// Вопрос об истории, чья вершина НЕ СТВОЛ, обязан нести записанный довод. Два
// состояния, оба требуют записи, и второе не мягче первого:
//
//   - вершина названа рабочей (`HEAD`) — вердикт до вливания и после него
//     относится к РАЗНЫМ деревьям;
//   - вершина не названа литералом (переменная либо умолчание: `git log` без
//     ревизии есть `git log HEAD`) — тогда «судит ствол или вершину» вообще
//     никем не сказано, и молчание здесь стоит дороже находки.
//
// # ПЕРЕПИСЬ ЗАДАЧИ #63 — ОНА ЖЕ ВЕДОМОСТЬ, А НЕ ВТОРОЕ МЕСТО О НЕЙ
//
// Задача просит переписи: «по каждой сказано, судит она ствол или рабочую
// вершину, и если вторую — назван довод». Перепись прозой разошлась бы с деревом
// молча, поэтому она записана ВЕДОМОСТЬЮ ниже: каждая запись держит свой довод,
// своё точное число вызовов и самоистекает — запись, которой нечего прощать,
// находка.
//
// Способность гейта упасть и смолчать доказана инъекцией —
// history_question_vertex_injection_test.go.
package check_test

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/PRO-Robotech/corelib/treecorpus"

	"github.com/PRO-Robotech/kaname/internal/check"
	"github.com/PRO-Robotech/kaname/internal/testsupport/platformtree"
)

// historyTrunkRefs — имена, объявленные в этом дереве СТВОЛОМ.
//
// Перечень один на гейт и совпадает с тем, что объявляют сами проверки
// (`serviceTrunkRef`, `trunkRefName`). Второй копией это не становится: там
// объявлено, ЧЕМ судить, здесь — что считать стволом при чтении; разойтись они
// не могут, потому что расхождение и есть находка этого гейта.
var historyTrunkRefs = []string{"origin/main"}

// historyCorpusSuffixes — языки, в которых вызов git в этом дереве встречается.
// Перечень ВЫПИСАН, а не выведен: обход отвечает «что там лежит», а вопрос здесь
// обратный — «где мы вообще смотрим». Пустой каталог обход прошёл бы молча.
//
// Исполняемый сценарий БЕЗ РАСШИРЕНИЯ (`scripts/hooks/pre-push`,
// `scripts/hooks/commit-msg`) суффиксом не опознаётся; его признак — первая
// строка `#!`, и он читается вторым правилом переписи (`isExtensionlessScript`).
// До kaname#371 такие файлы были слепой зоной: `install.sh` рядом судился, а
// хуки — нет.
var historyCorpusSuffixes = []string{".go", ".sh", ".py", ".yml", ".yaml", ".mk", "Makefile"}

// isExtensionlessScript — файл без расширения, чья первая строка `#!`.
func isExtensionlessScript(rel string, body []byte) bool {
	base := filepath.Base(rel)
	return !strings.Contains(base, ".") && base != "Makefile" && strings.HasPrefix(string(body), "#!")
}

// vertexWaiver — запись ведомости: почему вопрос задан ИМЕННО этой вершине.
type vertexWaiver struct {
	// Why — довод. Не «так исторически», а свойство ПРЕДМЕТА вопроса.
	Why string
	// Issue — номер задачи, если это НЕ довод, а отсрочка: вершина выбрана
	// неверно, предмет заведён, правка идёт своим изменением. Ноль означает
	// довод; ненулевое печатается переписью ОТДЕЛЬНОЙ величиной, чтобы
	// отсрочка не пряталась среди доводов.
	Issue int
	// Calls — сколько вызовов запись прощает. ТОЧНОЕ число, а не потолок:
	// потолок не краснеет никогда и потому не истекает. Появился в файле новый
	// вызов тем же глаголом — число разошлось, и адъюдикация названа устаревшей.
	Calls int
}

// vertexLedger — ПЕРЕПИСЬ задачи #63, машинно удерживаемая.
//
// Ключ — `файл#глагол`: он переживает движение строк, а номер строки не
// переживает. Файл с двумя вызовами одного глагола прощается ОДНОЙ записью с
// числом 2 — и третий вызов сделает число неверным.
func vertexLedger() map[string]vertexWaiver {
	return map[string]vertexWaiver{
		// ── ВЕРШИНА НАЗВАНА РАБОЧЕЙ ────────────────────────────────────────────
		"internal/check/docs_measurement_dating_injection_test.go#merge-base": {Calls: 1,
			Why: "предмет вопроса — САМО ДЕРЕВО ПРОГОНА: несёт ли этот чекаут объявленную " +
				"историю службы. Корень истории предок и ствола, и рабочей вершины в любом " +
				"клоне этого репозитория; спрашивать ствол значило бы требовать ссылки на " +
				"origin там, где вопрос про локальный состав объектов"},
		"internal/check/docs_measurement_dating_test.go#rev-list": {Calls: 1,
			Why: "граница усечения — свойство истории в этом клоне. Вершина задана параметром " +
				"`trunk`: это ссылка ствола либо HEAD в копии без ссылки на ствол"},
		"tests/newman/scripts/preclean_execution_proof_test.py#rev-list": {Calls: 2,
			Why: "предмет — родители HEAD двух изолированных shallow-клонов СИНТЕТИЧЕСКОГО " +
				"репозитория фикстуры: глубина 1 обязана скрыть родителей checkout-коммита, " +
				"а глубина 2 — открыть ровно отдельные base и PR head. Эти два вызова держат " +
				"настоящий file:// transport и провенанс прогона; вопрос стволу Kaname судил бы " +
				"чужую историю, а подстановка иной ссылки вместо HEAD не проверяла бы сам " +
				"checkout, который получает producer"},
		"internal/check/migration_not_a_writer_of_module_role_test.go#diff": {Calls: 1,
			Why: "предмет — САМО ИЗМЕНЕНИЕ (`<ствол>...HEAD`), а не дерево. Состав добавленного " +
				"живёт между стволом и рабочей вершиной by construction; вершина здесь — второй " +
				"операнд диапазона, и стволом он быть не может, иначе диапазон пуст всегда"},

		"internal/check/migration_version_monotonic_test.go#log": {Calls: 1,
			Why: "вершина ЕСТЬ ствол и передана аргументом — постоянной `trunkRefName`, " +
				"единственным объявлением имени ствола в этом пакете. Разрешить её разбор " +
				"не может: постоянные он берёт ПОФАЙЛОВО, а объявление живёт в соседнем " +
				"файле пакета, и завести здесь вторую копию строки значило бы получить " +
				"два расходящихся молча объявления одного имени ради того, чтобы " +
				"распознаватель увидел литерал. Предмет вопроса — исторический остаток " +
				"каталога миграций, то есть свойство ПРИЛЕТЕВШЕГО: рабочая вершина дала " +
				"бы в него собственную добавленную миграцию"},

		// ── ВЕРШИНА ЛИТЕРАЛОМ НЕ НАЗВАНА ──────────────────────────────────────
		"internal/check/acceptance_edit_after_verdict.go#log": {Calls: 3,
			Why: "вершина умолчания (`git log` без ревизии), и это ВЕРНО: вопрос сравнивает " +
				"ПОРЯДОК ДВУХ правок внутри одной истории, а не принадлежность названной " +
				"ревизии. Squash объединяет отметки правок, внесённых одним запросом. " +
				"Проверка рабочей ветки обнаруживает правки после вердикта до объединения, " +
				"а опубликованный ствол сохраняет порядок между запросами " +
				"(`TestHistoryQuestions_AcceptanceVerdictAcrossSquash`)"},
		"internal/check/docs_measurement_dating_test.go#merge-base": {Calls: 2,
			Why: "оба вызова проверяют вхождение в `trunk`, заданный `serviceTrunkRef`. " +
				"Параметр позволяет проверить синтетический ствол. Копия без ссылки на ствол " +
				"явно проверяет HEAD (`TestGitAncestry_WithoutTrunkJudgesAvailableHistory`)"},
		"internal/check/docs_measurement_dating_test.go#cat-file": {Calls: 1,
			Why: "вопрос о РЕЗОЛВЕ объекта, а не о вхождении: вершины у него нет by construction. " +
				"Вхождение спрашивается следующим оператором — у `merge-base` выше"},
		"internal/check/docs_measurement_dating_test.go#rev-parse": {Calls: 1,
			Why: "`--verify` над самой ссылкой ствола: это и есть проверка, разрешается ли ствол " +
				"в этом клоне. Аргумент — постоянная `serviceTrunkRef` со склейкой `^{commit}`"},
		"internal/check/people_address_writers_test.go#cat-file": {Calls: 1,
			Why: "вершина ЕСТЬ ствол и передана переменной — ответом `trunkRef`, который разрешает " +
				"постоянную `trunkRefName` соседнего файла пакета (довод о второй копии — у записи " +
				"migration_version_monotonic_test.go выше). Предмет вопроса — лежит ли файл " +
				"ведомости применённых миграций в СТВОЛЕ: рабочая вершина ответила бы «да» о " +
				"миграции самой полосы и узаконила бы её"},
		"internal/check/docs_measurement_dating_injection_test.go#cat-file": {Calls: 1,
			Why: "тот же резолв объявленного корня истории, что и у гейта: предпосылка, а не " +
				"вхождение"},
		"internal/check/history_question_vertex_injection_test.go#log": {Calls: 3,
			Why: "вершина — СИНТЕТИЧЕСКИЙ репозиторий, который фикстура строит сама, и ставит " +
				"её она переключением ветки: сперва полоса, затем ствол после слияния. " +
				"Вершина здесь и есть предмет замера, а ствола `origin/main` в таком дереве " +
				"нет вовсе — спрашивать о нём было бы вопросом к тому, чего фикстура не заводит",
		},
		"tests/newman/scripts/preclean_execution_proof_test.py#cat-file": {Calls: 1,
			Why: "предмет — доступность commit-объекта PR head в изолированном shallow-клоне " +
				"глубины 2 СИНТЕТИЧЕСКОЙ фикстуры: head взят из её event, отдельно от base и " +
				"checkout-коммита слияния. Это предпосылка проверки провенанса producer, " +
				"а не вопрос о вхождении в историю Kaname; ствол вместо head проверил бы " +
				"другой объект и не доказал бы доступность именно головы PR"},
		"internal/check/history_question_vertex_parent_test.go#merge-base": {Calls: 1,
			Why: "вершина — коммит слияния СИНТЕТИЧЕСКОГО репозитория, который фикстура строит " +
				"сама: спрашивается, предком какого его родителя (`HEAD^1`/`HEAD^2`) стал " +
				"коммит соседней полосы. Родители вершины и есть предмет замера, а ствола " +
				"`origin/main` в таком дереве нет вовсе"},
		// ── ЗАПИСИ РЕВЬЮ: предмет вопроса — ветка PR и её сливаемость в линию ────
		"docs/specs/reviews/passwordless-login-with-access-key/833470690aff167314d54fec332810f34c3aab2e4574a0e3e871ee9184841099.yaml#diff": {Calls: 1,
			Why: "рецензент сверяет ДВЕ РЕДАКЦИИ одного документа внутри ветки PR (прежняя " +
				"голова → новая): оба операнда — ревизии полосы by construction, ствол ни " +
				"одной из них не является — в стволе этой редакции ещё нет"},
		"docs/specs/reviews/passwordless-login-with-access-key/833470690aff167314d54fec332810f34c3aab2e4574a0e3e871ee9184841099.yaml#merge-base": {Calls: 1,
			Why: "вопрос о СЛИВАЕМОСТИ ветки PR в накопительную линию: оба операнда названы " +
				"(`origin/release/iam-lines`, ветка приёмки) и стволом быть не могут — база " +
				"PR здесь линия, не ствол, по решению владельца об одном MR"},
		// ── ЗАПИСИ РЕВЬЮ: предмет вопроса — ДЕЛЬТА ДВУХ РЕДАКЦИЙ ОДНОЙ ВЕТКИ ─────
		"docs/specs/reviews/login-lane-issues-our-session-and-logout-ends-it-server-side/4ee03c398152d87b4cdb74646b2ca34a513476d8d4e31799fec4f453d541cd22.yaml#diff": {Calls: 1,
			Why: "рецензент сверяет ДВЕ РЕДАКЦИИ одного документа внутри ветки PR (прежняя " +
				"голова → новая): оба операнда — ревизии полосы by construction, и ствол ни " +
				"одной из них быть не может — в стволе этой редакции ещё нет. Коммит слияния " +
				"переносит обе в ствол как есть, и ответ о дельте двух редакций не меняется"},
		// ── ЗАПИСИ РЕВЬЮ: предмет вопроса — ЛЕЖИТ ЛИ РЕДАКЦИЯ В НАКОПИТЕЛЬНОЙ ЛИНИИ ──
		"docs/specs/reviews/second-factor-totp-and-recovery-codes/06984af979a6d7a1ca384e5d356d075627cb9a2c56a42942dff75a17a5fae1ad.yaml#merge-base": {Calls: 2,
			Why: "рецензент устанавливает, что редакция 6 (769aa56a) и её реализация (вливание " +
				"92695c64 PR kaname#228) лежат в накопительной линии `origin/release/iam-lines` — " +
				"базе ветки полосы по решению владельца об одном MR. Ствол операндом быть не " +
				"может: в стволе этой редакции ещё нет (тот же документ там — редакция 5, " +
				"b71c3ff7…), и вопрос стволу отвечен в той же записи отдельной строкой (→ 1). " +
				"Два вызова — два предмета: редакция и её реализация"},
		"docs/specs/reviews/second-factor-totp-and-recovery-codes/6bc95772bcb5b9f2f2db0789aefca17513a4d21e626b5827011094313f9176ea.yaml#merge-base": {Calls: 2,
			Why: "рецензент круга 4 устанавливает провенанс редакции 7 (74a0f1a1): она лежит " +
				"ПОВЕРХ головы накопительной линии `origin/release/iam-lines` (7c3b493d — её " +
				"предок) и в самой линии ещё не лежит (PR не открыт). Ни один из двух вопросов " +
				"стволу не задаётся by construction: ствол несёт редакцию 5, линия — редакцию 6, " +
				"а редакция 7 — только ветка задачи; вопрос стволу отвечен в той же записи " +
				"отдельной строкой (→ 1). Два вызова — два предмета: база и линия"},
		"docs/specs/reviews/second-factor-totp-and-recovery-codes/2582c5e1101c44cda591e7c2745645b8989b595a8f000b32ec8d729927055364.yaml#merge-base": {Calls: 3,
			Why: "рецензент круга 5 устанавливает провенанс редакции 8 (d5209448): база линии " +
				"7c3b493d — её предок; запись круга 4 (f4bcc391, черри-пик) — её предок (история " +
				"ревью добавляется, не переписывается); в линии `origin/release/iam-lines` её " +
				"ещё нет (PR не открыт). Ни один из трёх вопросов стволу не задаётся by " +
				"construction: ствол несёт редакцию 5, линия — редакцию 6, редакция 8 — только " +
				"ветка задачи; вопрос стволу отвечен в той же записи отдельной строкой (→ 1). " +
				"Три вызова — три предмета: база, предшествующая запись, линия"},
		"docs/specs/reviews/own-account-and-identity-are-removed-in-order/6d5b9ef672c041d613ebbad511b1b391f18a3542dfae9c478c74c6fa4d7ce754.yaml#merge-base": {Calls: 1,
			Why: "вопрос о вхождении в ветку эпика 296, а не в ствол: рецензент устанавливает, " +
				"что коммит dd11462a2 лежит в `origin/296` — базе ветки приёмки по каскаду " +
				"«задача → волна → эпик → main». Ствол операндом быть не может: до посадки " +
				"эпика в main этого коммита в стволе нет by construction"},
		"docs/specs/reviews/password-verifier-follows-the-stored-value/93515d23a58bf0a1e533abf6f247d4452c8e431d181d9637b630664d85af60eb.yaml#log": {Calls: 1,
			Why: "рецензент устанавливает последнюю правку документа приёмки там, где документ " +
				"ЛЕЖИТ и судится, — в `origin/296`, ветке эпика по каскаду «задача → волна → " +
				"эпик → main» (поле `judged_on` записи). Редакции 7 в стволе до посадки эпика " +
				"нет by construction: вопрос стволу ответил бы о другом документе"},
		"docs/specs/reviews/password-verifier-follows-the-stored-value/93515d23a58bf0a1e533abf6f247d4452c8e431d181d9637b630664d85af60eb.yaml#cat-file": {Calls: 1,
			Why: "`cat-file -t` по двум ревизиям, которые цитирует документ, — предпосылка " +
				"перемера (объект есть и он коммит), а не вопрос о вхождении: вершины у вызова " +
				"нет, операнды — сами цитируемые ревизии; вхождение в `origin/296` записано " +
				"той же строкой отдельным утверждением"},
		// ── ЗАПИСИ РЕВЬЮ: предмет вопроса — БЫЛ ЛИ ПИСАТЕЛЬ ХОТЬ В ОДНОЙ ВЕТВИ ────
		"docs/specs/reviews/client-revocation-has-its-own-family-revocation-reason/fc7ef13d0c45d600def660986ee73795c88d339c805e97e2b250da88d121797d.yaml#log": {Calls: 1,
			Why: "рецензент перемеряет посылку приёмки «писателя у слова не было НИ В ОДНОЙ " +
				"ревизии» поиском `-S` по всем ссылкам клона (`--all`, 2292 коммита). Вершин " +
				"у вопроса много by construction: ствол среди них, но его одного мало — " +
				"писатель мог жить в ветви полосы и уйти с неё, не дойдя до ствола, и " +
				"вопрос одному стволу этого не увидел бы. Ответ «ноль» на всех ссылках " +
				"сильнее ответа стволу, а не слабее"},
		// ── ЗАПИСИ РЕВЬЮ: предмет вопроса — ДЕЛЬТА ВЕТКИ ПОЛОСЫ ПОСЛЕ ПРОГОНА ─────
		"docs/specs/reviews/passwordless-login-with-access-key/5dc1753eaf0c575576f8407884f9face0983dd2d262cd8819b4a555660911834.yaml#log": {Calls: 1,
			Why: "рецензент редакции 13 Ф13 перечисляет правки модуля кейсов и пробы, легшие " +
				"в ветку полосы 468 МЕЖДУ прогоном (85e1983c2) и судимой головой (3172ef7b1): " +
				"оба конца диапазона — ревизии полосы by construction, и вопрос о том, что " +
				"изменилось после прогона, задаётся её истории. Ствол операндом быть не может: " +
				"до посадки эпика 746 в main ни одного коммита диапазона в нём нет"},
		"docs/specs/reviews/recovery-of-access/cbd1885a865a751493cd280e8101e11ba70bd72fb76afed6cfb978f0ed2ae6b2.yaml#log": {Calls: 1,
			Why: "рецензент редакции 13 Ф5 устанавливает, какие коммиты ветки полосы 468 " +
				"тронули пробу времени от прежней судимой головы (b800272d5) до новой " +
				"(3172ef7b1, `git ls-remote origin refs/heads/468` той же строкой): координаты " +
				"таблицы §22 читаются из файла пробы ЭТОЙ ревизии. Оба конца — ревизии " +
				"полосы, ствол этой пробы до посадки эпика 746 в main не несёт"},
		// ── ЗАПИСИ РЕВЬЮ: предмет вопроса — ВЛИТО ЛИ В ВЕТКУ ЭПИКА ДРУГОГО РЕПОЗИТОРИЯ ─
		"docs/specs/reviews/passwordless-login-with-access-key/5dc1753eaf0c575576f8407884f9face0983dd2d262cd8819b4a555660911834.yaml#merge-base": {Calls: 1,
			Why: "вопрос задан клону kacho, а не kaname: рецензент устанавливает, что пробы " +
				"kacho#3273 влиты в ветку эпика платформы `origin/3172-identity-own-2` " +
				"(8daff6097d) — посылка редакции 13 Ф13 именно об этой ветке. Ствол kaname " +
				"здесь не операнд вовсе, а ствол kacho этих проб до посадки эпика 3172 в " +
				"main не несёт by construction"},
		// ── СТРАЖИ ПРАВИЛА GIT: предмет вопроса — то, что УЕЗЖАЕТ или ЗАПРАШИВАЕТСЯ ──
		"scripts/hooks/branch-rule.sh#log": {Calls: 3,
			Why: "предикат судит коммиты, которые ему ПОДАЁТ потребитель: отправляемые (вершина " +
				"отправки минус опубликованное) и коммиты запроса (голова минус база), а T0 — " +
				"момент коммита правила в истории СУДИМОЙ ревизии. Ствол не несёт ни " +
				"неопубликованных коммитов, ни — до посадки — коммита правила; спросить его " +
				"значило бы судить пустой диапазон"},
		"scripts/hooks/commit-msg#log": {Calls: 1,
			Why: "предмет — коммит, который ПЕРЕПИСЫВАЕТСЯ ЭТИМ вызовом хука (`--amend`, п.9 " +
				"правила): отпечаток автора и даты нового сообщения сверяется с текущей " +
				"вершиной, чтобы отличить перепись истории от нового коммита с датой в " +
				"прошлом. Ствол этого коммита не несёт by construction — он ещё не отправлен; " +
				"вопрос стволу судил бы чужой коммит. В перепись вошёл с kaname#371 (сценарий " +
				"без расширения, признак — первая строка `#!`)"},
		"scripts/hooks/pre-push#rev-parse": {Calls: 2,
			Why: "первый вызов фиксирует main выбранного git remote (`${1:-origin}`) один раз " +
				"до сборки: `refs/remotes/${1:-origin}/main^{commit}` становится неизменным " +
				"снимком базы новых ссылок. Второй разрешает `local_sha^{commit}` из единожды " +
				"прочитанного stdin протокола pre-push: судится отправляемый коммит, который " +
				"может отличаться от HEAD. Неразрешимый tip даёт отказ условия; подмена его " +
				"стволом судила бы другое содержимое. Runtime-связь держат пробы " +
				"`scripts/hooks/prepush-lint-inject.sh`, включая отправку отличного от HEAD tip"},
		"scripts/hooks/pre-push#merge-base": {Calls: 1,
			Why: "предмет — база дельты НОВОЙ отправляемой ссылки: при нулевом remote_sha " +
				"общий предок вычисляется между захваченным до сборки `lint_main_sha` и " +
				"`local_sha` из stdin git pre-push. Сам main без общего предка дал бы другую " +
				"дельту, HEAD вместо local_sha — другой отправляемый коммит. Отсутствие " +
				"снимка или общего предка включает полный lint; снимок не перечитывается. " +
				"Проба нового ref в `scripts/hooks/prepush-lint-inject.sh` держит эту ветвь"},
		"scripts/hooks/pre-push#cat-file": {Calls: 1,
			Why: "проверяется существование выбранной базы как commit (`base^{commit}`), " +
				"а не вхождение в ствол: base — прежний remote_sha из stdin git pre-push " +
				"либо общий предок снимка main и отправляемого local_sha для новой ссылки. " +
				"Пустая или недоступная база включает полный lint, а не пустую дельту. " +
				"Подстановка ствола вместо базы скрыла бы отсутствие объекта; этот исход " +
				"держит `scripts/hooks/prepush-lint-inject.sh`"},
		"scripts/hooks/prepush-rule.sh#rev-list": {Calls: 1,
			Why: "предмет — коммиты, которые уезжают ЭТОЙ отправкой: вершина, поданная git на " +
				"вход хука, за вычетом всего опубликованного (`--not --remotes`). Ствол " +
				"опубликован by construction и операндом-вершиной быть не может"},
		"scripts/hooks/prepush-rule.sh#rev-parse": {Calls: 1,
			Why: "резолв вершины отправки (`local_sha^{commit}`), которую подал git: " +
				"предпосылка суждения, а не вопрос о вхождении — вершины у него нет"},
		"scripts/hooks/prepush-rule.sh#cat-file": {Calls: 1,
			Why: "резолв прежней вершины удалённой ветки (`remote_sha`), чтобы вычесть её из " +
				"диапазона: предпосылка отрицания, а не вопрос о вхождении"},
		".github/scripts/stand-own.sh#rev-parse": {Calls: 1,
			Why: "резолв головы рабочей копии (`HEAD^{commit}`), которую раннер отдаёт в pod " +
				"потоком `git archive`: pod исполняет ровно закоммиченное отправителем, и ствол " +
				"здесь был бы другим деревом. Предпосылка доставки, а не вопрос о вхождении"},
		".github/scripts/pr-rule-check.sh#rev-list": {Calls: 1,
			Why: "предмет — САМ ЗАПРОС: свои первые родители головы (`HEAD_SHA --not BASE_SHA`). " +
				"База запроса в ветку-номер — ветка линии, а не ствол, и диапазон строится от " +
				"неё; вершина-ствол дала бы пустой диапазон всегда"},
		".github/scripts/pr-rule-check.sh#log": {Calls: 1,
			Why: "читаются родители коммитов самого запроса (`HEAD_SHA --not BASE_SHA`), " +
				"чтобы сверить с площадкой исторические слияния и squash в ветку-номер. " +
				"По стволу нельзя судить коммиты запроса, который ещё не влит"},
		".github/scripts/pr-rule-check.sh#cat-file": {Calls: 1,
			Why: "резолв базы и головы запроса в клоне конвейера — предпосылка построения " +
				"диапазона: коммита нет, и судить не по чему (исход 2), а не вопрос о вхождении"},
		"scripts/hooks/branch-rule-inject.sh#rev-parse": {Calls: 1,
			Why: "вершина — СИНТЕТИЧЕСКИЙ репозиторий фикстуры: вход хука строится из вершин её " +
				"веток и удалённых ссылок голого назначения. Ствола `origin/main` в таком " +
				"дереве нет вовсе — спрашивать о нём было бы вопросом к тому, чего фикстура " +
				"не заводит"},
		"internal/check/probe_home.go#cat-file": {Calls: 1,
			Why: "судится ЧУЖОЙ дом по НАЗВАННОЙ ревизии, и вершина приходит параметром. " +
				"Умолчание параметра — ствол чужого дома (`HomeRef` возвращает `origin/main`), " +
				"то есть вопрос и так задан стволу, только не своему"},
	}
}

// TestHistoryQuestionsAreAskedOfTheTrunk — несущее утверждение.
func TestHistoryQuestionsAreAskedOfTheTrunk(t *testing.T) {
	t.Parallel()

	corpusRoot, modulePrefix := platformtree.RequireCorpus(t)
	ownDir := corpusRoot
	if modulePrefix != "" {
		ownDir = filepath.Join(corpusRoot, filepath.FromSlash(modulePrefix))
	}

	corpus := readHistoryCorpus(t, corpusRoot, ownDir)
	if len(corpus) == 0 {
		t.Fatalf("обход дерева %s пуст — вердикт беспредметен: «ноль находок» означало бы "+
			"«ноль прочитанного»", ownDir)
	}

	questions, c := check.ScanHistoryQuestions(corpus, historyTrunkRefs)
	findings, applied, stale := judgeHistoryVertices(questions, vertexLedger())

	t.Logf("ОБЪЁМ ОСМОТРЕННОГО: файлов прочитано %d · Go разобрано %d · не разобрано %d · "+
		"строк комментария снято %d · глагол вне запускателя %d · вопросов об истории %d · "+
		"ствол %d · рабочая вершина %d · вершина не названа %d · по глаголам %s · "+
		"записей ведомости %d (применено %d, из них отсрочек %d) · находок %d",
		c.FilesRead, c.GoParsed, len(c.GoUnparsed), c.LinesStripped, c.VerbOutsideRunner,
		c.Questions, c.Trunk, c.Head, c.Unnamed, censusByVerb(c), len(vertexLedger()), applied,
		countDeferrals(vertexLedger()), len(findings))

	// ПРЕДПОСЫЛКИ ГЕЙТА — каждая своим утверждением, а не одной строкой.
	if len(c.GoUnparsed) > 0 {
		t.Fatalf("файлов Go не разобрано %d (%s) — неразобранный файл НЕВИДИМ, и его молчание "+
			"неотличимо от чистоты", len(c.GoUnparsed), strings.Join(c.GoUnparsed, ", "))
	}
	if c.Questions == 0 {
		t.Fatal("вопросов об истории не найдено НИ ОДНОГО — разбор перестал видеть предмет, " +
			"и его молчание сказано ни о чём")
	}
	// ЗАКОННЫЙ БЛИЗНЕЦ ОБЯЗАН ПРИСУТСТВОВАТЬ: вопрос, заданный СТВОЛУ, в дереве
	// есть и находкой быть не должен. Не встретив ни одного, гейт доказывает лишь
	// то, что умеет краснеть, — и ничего о том, что умеет молчать.
	if c.Trunk == 0 {
		t.Fatal("гейт не встретил НИ ОДНОГО вопроса, заданного стволу, а они в дереве есть. " +
			"Значит он либо не дочитал, либо не отличает ствол от вершины — и его молчание о " +
			"находках ничего не стоит")
	}

	for _, s := range stale {
		t.Errorf("запись ведомости ПЕРЕЖИЛА свой предмет: %s. Прощать нечего — снимите запись", s)
	}
	for _, f := range findings {
		t.Error(f)
	}
}

// judgeHistoryVertices — вердикт по вопросам и ведомости. Вынесено ЧИСТОЙ
// функцией затем, чтобы падучесть доказывалась подачей входа, а не чтением.
func judgeHistoryVertices(questions []check.HistoryQuestion,
	ledger map[string]vertexWaiver) (findings []string, applied int, stale []string) {

	// Сколько вызовов в дереве приходится на каждый ключ ведомости.
	got := map[string]int{}
	first := map[string]check.HistoryQuestion{}
	for _, q := range questions {
		if q.Vertex == check.VertexTrunk {
			continue
		}
		key := q.File + "#" + q.Verb
		got[key]++
		if _, ok := first[key]; !ok {
			first[key] = q
		}
	}

	keys := make([]string, 0, len(got))
	for k := range got {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	for _, key := range keys {
		q := first[key]
		w, forgiven := ledger[key]
		switch {
		case !forgiven:
			findings = append(findings, fmt.Sprintf(
				"%s:%d: вопрос об истории задан НЕ СТВОЛУ (вершина: %s, глагол %s, вызовов %d).\n"+
					"    После squash ствол получает новый коммит, а SHA рабочих коммитов полосы "+
					"могут остаться только в её истории.\n"+
					"    Исходов два: перевести вершину на ствол (%s) — либо записать в ведомость "+
					"`vertexLedger` довод, почему для ЭТОГО вопроса вершина верна, с точным числом "+
					"вызовов.",
				q.File, q.Line, q.Vertex, q.Verb, got[key], strings.Join(historyTrunkRefs, ", ")))
		case strings.TrimSpace(w.Why) == "":
			findings = append(findings, fmt.Sprintf(
				"%s: запись ведомости БЕЗ ДОВОДА — послабление без предиката снятия не истечёт "+
					"никогда", key))
		case w.Calls != got[key]:
			findings = append(findings, fmt.Sprintf(
				"%s:%d: запись ведомости прощает %d вызов(ов), а их в файле %d — адъюдикация "+
					"устарела, и новый вызов прошёл бы под чужим доводом",
				q.File, q.Line, w.Calls, got[key]))
		default:
			applied++
		}
	}

	for key := range ledger {
		if got[key] == 0 {
			stale = append(stale, key)
		}
	}
	sort.Strings(stale)
	return findings, applied, stale
}

// countDeferrals — записей, которые доводом НЕ являются: вершина выбрана неверно,
// предмет заведён задачей. Печатается отдельной величиной намеренно — отсрочка,
// сосчитанная вместе с доводами, невидима.
func countDeferrals(ledger map[string]vertexWaiver) int {
	n := 0
	for _, w := range ledger {
		if w.Issue != 0 {
			n++
		}
	}
	return n
}

// censusByVerb — перепись по глаголам в устойчивом порядке.
func censusByVerb(c check.HistoryCensus) string {
	verbs := make([]string, 0, len(c.ByVerb))
	for v := range c.ByVerb {
		verbs = append(verbs, v)
	}
	sort.Strings(verbs)
	parts := make([]string, 0, len(verbs))
	for _, v := range verbs {
		parts = append(parts, fmt.Sprintf("%s %d", v, c.ByVerb[v]))
	}
	return strings.Join(parts, " · ")
}

// readHistoryCorpus — корпус из ИНДЕКСА git, а не обходом диска: вердикт обязан
// быть свойством коммита, а не рабочего каталога.
func readHistoryCorpus(t *testing.T, corpusRoot, ownDir string) map[string][]byte {
	t.Helper()
	out := map[string][]byte{}
	// Второе правило переписи — сценарий без расширения по первой строке `#!`.
	all, err := treecorpus.Under(ownDir)
	if err != nil {
		t.Fatalf("проверка НЕ ИСПОЛНЯЛАСЬ: состав дерева не прочитан: %v", err)
	}
	for _, abs := range all {
		if strings.Contains(filepath.Base(abs), ".") {
			continue
		}
		b, readErr := os.ReadFile(abs) // #nosec G304 -- путь взят индексом git, не вводом снаружи
		if readErr != nil {
			t.Fatalf("чтение %s: %v", abs, readErr)
		}
		rel, rerr := filepath.Rel(corpusRoot, abs)
		if rerr != nil {
			t.Fatalf("относительный путь для %s: %v", abs, rerr)
		}
		if isExtensionlessScript(rel, b) {
			out[filepath.ToSlash(rel)] = b
		}
	}
	for _, suffix := range historyCorpusSuffixes {
		paths, err := treecorpus.UnderWithSuffix(ownDir, suffix)
		if err != nil {
			t.Fatalf("проверка НЕ ИСПОЛНЯЛАСЬ: состав дерева (%s) не прочитан: %v", suffix, err)
		}
		for _, abs := range paths {
			rel, rerr := filepath.Rel(corpusRoot, abs)
			if rerr != nil {
				t.Fatalf("относительный путь для %s: %v", abs, rerr)
			}
			b, readErr := os.ReadFile(abs) // #nosec G304 -- путь взят индексом git, не вводом снаружи
			if readErr != nil {
				t.Fatalf("чтение %s: %v", rel, readErr)
			}
			out[filepath.ToSlash(rel)] = b
		}
	}
	return out
}
