// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package modulecatalog — ПРИМЕНИТЕЛЬ КАТАЛОГА модуля: читает манифест как данные
// и приводит строки `kaname.catalog_module` / `catalog_resource` /
// `catalog_verb` к объявленному состоянию (задача продукта kacho#1034).
//
// ─────────────────────────────────────────────────────────────────────────────
// ЗАЧЕМ ГЛАГОЛ, ЕСЛИ СТРОКИ УЖЕ ЕСТЬ
//
// Сегодня каталог наполняет ПОСЕВ МИГРАЦИИ, а сходство посева с объявлением
// держит СВЕРКА на старте (`seed.AssertCatalogParity`). Сверка отвечает на вопрос
// «разошлись ли они», и это верный вопрос — но у него нет производителя строк:
// новый ресурс модуля по-прежнему требует ПЕРЕСБОРКИ ОБРАЗА iam, потому что
// миграции встроены в образ (`//go:embed *.sql`), а исполняет их initContainer
// того же образа. Обхода нет: `embed` разрешается на этапе сборки.
//
// Применитель и есть недостающий производитель. Со сверкой он не спорит и её не
// заменяет: перевод опорной стороны сверки с литерала на применённые манифесты —
// отдельный предмет (kacho#1861), и до него применитель обязан производить РОВНО то
// множество, которое называет литерал. Что он его производит — утверждает не эта
// строка, а гейт `rows_test.go`: шесть доставляемых манифестов дают 27 ресурсов и
// 135 глаголов, расхождений с литералом ноль в обе стороны.
//
// ─────────────────────────────────────────────────────────────────────────────
// ПОРЯДОК ВНУТРИ ТРАНЗАКЦИИ — ЕГО ДЕРЖИТ КЛЮЧ, А НЕ ПАМЯТЬ АВТОРА
//
//  0. АКТОР — до транзакции: кто применяет, есть предусловие глагола
//  1. глобальный консультативный замок
//  2. ПОДТВЕРЖДЕНИЕ состояния модуля — одним оператором, только у глагола
//     2р. СРАВНЕНИЕ-И-ЗАПИСЬ редакции — одним оператором, первым пишущим
//     2а. ЗАМКИ: строка модуля, затем строки ресурсов в порядке базы
//  3. чтение живых строк ЭТОГО модуля
//  4. оживление/заведение: модуль → ресурсы → глаголы
//  5. переселение проекций арендаторских ролей, теряющих референт
//  6. снятие глаголов, которых манифест больше не объявляет
//  7. снятие ресурсов, которых манифест больше не объявляет
//  8. приведение третьей проекции правила к каталожному факту
//  9. ПОТОЛКИ последствий — до коммита, только у глагола
//  10. сверка ОПОРЫ стража паритета — до коммита, только у глагола
//  11. СЛЕД применения — в той же транзакции, ровно когда что-то изменилось
//
// Шаг 2 стоит СРАЗУ ЗА ЗАМКОМ, и это несущее: между ними второго писателя быть
// не может, поэтому вердикт подтверждения относится к состоянию, которое
// доживёт до коммита. Стой оно до замка — это был бы обычный check-then-act с
// окном ровно там, где оно опасно. Довод целиком — `confirm.go`.
//
// Шаг 2р (kaname#865) — ПЕРВЫЙ пишущий оператор транзакции: сравнение пары
// (номер редакции, отпечаток) с применённой и её запись ОДНИМ оператором под
// замком каталога. Младшая редакция и конфликт содержимого не успевают
// записать ни одной строки, и отказ по редакции наступает раньше отказа опоры
// (шаг 10). Довод целиком — `revision.go`. Своего номера шаг, как и 2а, не
// получил по той же причине: номера цитируются извне.
//
// Шаг 2а НЕ ПОЛУЧИЛ своего номера намеренно: номера шагов цитируются отсюда
// четырьмя файлами, и сдвиг сделал бы ложными все ссылки разом — при том что
// предмет ни одного из шагов не изменился. Довод целиком —
// `catalogWriter.LockModuleResources`.
//
// ─────────────────────────────────────────────────────────────────────────────
// ПОРЯДОК СТРОЧНЫХ ЗАМКОВ — ПО ФАКТУ ИСПОЛНЕНИЯ
//
// Шаги 1 и 2 строк не держат: консультативный замок и чтение. ПЕРВЫЙ строчный
// замок транзакции с kaname#865 берёт шаг 2р, а ПЕРВЫЙ, за которым применитель
// может ждать другого писателя, с kaname#913 — строка модуля шага 2а:
//
//	2р  строка `catalog_module` модуля   FOR NO KEY UPDATE (ON CONFLICT DO UPDATE)
//	2а  строка `catalog_module` модуля   FOR UPDATE (`LockModuleRow`)
//	2а  строки `catalog_resource` модуля FOR UPDATE, ORDER BY dotted, одним оператором
//	4   строка `catalog_module` модуля   уже взята шагом 2а (`UpsertModule`)
//	4   строки `catalog_verb` модуля     по объявленным глаголам
//	5–8 проекции правил арендаторских ролей
//
// Замок 2р берётся, только когда оператор упирается в существующую строку: без
// ключа `revision` вставлять нечего и строка не берётся вовсе, а у модуля без
// строки она заводится вставкой, конкурента у которой нет — второго применителя
// не пускает шаг 1. Режим `FOR NO KEY UPDATE`, потому что присваиваются только
// `applied_revision` и `applied_digest`, а в уникальные ключи строки ни одна не
// входит. Шаг 4 присваивает `live` (ключ `catalog_module_live_uk`) и потому
// требует `FOR UPDATE`; с kaname#913 этот режим берётся заранее, на шаге 2а, и
// ДО строк ресурсов — повышение на шаге 4 больше ничего не ждёт.
//
// Порядок трёх других писателей тех же строк:
//
//   - применитель ролей модуля (`moduleroles.Applier`): строка `catalog_module`
//     своего модуля `FOR KEY SHARE` первым оператором транзакции
//     (`roleWriter.LockOwnerModule`, kaname#913), затем строка роли (ключ на
//     модуль — тот же ключевой замок) и проекции правил — строки
//     `catalog_resource` и `catalog_verb` своего модуля проверкой ключей;
//   - `roleWriter.ReplaceRuleSelectors` (правка правил роли арендатора): строки
//     `catalog_resource` типов селектора, `FOR KEY SHARE`, `ORDER BY dotted`,
//     одним оператором, ДО строк селекторов (kacho#1996);
//   - `LockLiveTargetTypes` выдачи с пообъектной целью (kaname#904): строки
//     `catalog_resource` типов цели, `FOR KEY SHARE`, `ORDER BY dotted`, одним
//     оператором, первым оператором транзакции выдачи.
//
// Почему цикла между ними нет. Писатель роли арендатора и выдача строку
// `catalog_module` не берут вовсе (у роли арендатора `owner_module` пуст, ключ
// на модуль не проверяется), а строки `catalog_resource` берут ОДНИМ
// оператором в порядке, который назначает база (`ORDER BY dotted`):
// подмножества одного порядка инверсии не дают (kacho#2012). Применитель ролей
// модуля берёт строку модуля РАНЬШЕ всего, что пишет, и применитель каталога —
// раньше строк ресурсов: оба идут «модуль → ресурсы», и тот, кто встал на
// строке модуля, не держит ничего, чего ждёт другой. Замок 2р с ключевым
// замком совместим и ребра ожидания не добавляет. Утверждается это
// исполнением, не чтением:
// `catalog_applier_lock_order_integration_test.go` (гонка применителя с
// писателем роли на двух типах в обратном порядке — без редакции и с
// объявленной редакцией, когда 2р держит строку модуля всю гонку),
// `catalog_applier_revision_lock_integration_test.go` (пока применитель стоит на
// строке модуля шага 2а, замок 2р уже взят и совместим с ключевым замком;
// близнец без редакции — замка 2р нет) и
// `catalog_applier_module_role_lock_order_integration_test.go` (применители
// каталога и ролей модуля — вставка и приведение ролей, по двадцать повторов).
//
// Шаг 11 стоит ПОСЛЕДНИМ, потому что след несёт ФАКТИЧЕСКИЕ числа последствий:
// величины третьей популяции появляются на шаге 8, и запись, поставленная
// раньше, назвала бы нули там, где вырезано. Довод целиком — `audit.go`.
//
// Шаги 4 и 6-7 разнесены НЕ ради красоты: ключ живости идёт от глагола к ресурсу
// (`catalog_verb_resource_live_fk`) и от ресурса к модулю
// (`catalog_resource_module_live_fk`), поэтому вверх порядок «модуль → ресурс →
// глагол», а вниз обратный — «глагол → ресурс». Перепутав, получишь `23503` на
// своём же операторе, а не тихо неверное состояние.
//
// Шаг 5 стоит ПЕРЕД 6-7 по той же причине и это ГЛАВНОЕ свойство применителя:
// проекция правила ссылается на живую строку каталога
// (`role_rule_ref_res_fk`, `role_rule_ref_verb_fk`, `role_verb_type_fk`), ключи
// объявлены `DEFERRABLE INITIALLY IMMEDIATE`, и применитель их НЕ откладывает.
// Значит снятие, поставленное раньше переселения, отвергается НА СВОЁМ
// ОПЕРАТОРЕ — порядок держится ключом, и проба это утверждает перестановкой.
//
// Откладывать ключи (`SET CONSTRAINTS … DEFERRED`) применитель не вправе: тогда
// отказ приехал бы на коммите, единственным свидетелем неверного порядка стал бы
// текст коммита, и «применитель написан верно» перестало бы быть проверяемым.
//
// ─────────────────────────────────────────────────────────────────────────────
// ЗАМОК ГЛОБАЛЬНЫЙ, А НЕ ПО МОДУЛЮ
//
// Ключ один на весь каталог, потому что переселение (шаг 5) трогает проекции
// ролей, а роль ЧУЖОГО модуля вправе называть ресурс этого: правило несёт пару
// «модуль.ресурс», и подстановка ресурса законна в пределах модуля-владельца
// роли, но САМА роль общая. Замок по модулю сериализовал бы два применения одного
// модуля и пропустил бы два применения разных — то есть ровно тот случай, ради
// которого он и берётся.
//
// Замок транзакционный (`pg_advisory_xact_lock`): он снимается коммитом и
// откатом, поэтому оборванный применитель не оставляет каталог запертым.
//
// ─────────────────────────────────────────────────────────────────────────────
// ЧЕГО ПРИМЕНИТЕЛЬ НЕ ДЕЛАЕТ — И ЭТО НЕСУЩЕЕ
//
//  1. **не снимает МОДУЛЬ.** Отсутствие файла манифеста снятием НЕ является
//     (kacho#1034 дословно, приёмка `module-withdrawal-is-described.md` §2.9): причина
//     отсутствия строки системе неизвестна — удаление, конфликт слияния, неполный
//     ConfigMap и откат правки выглядят одинаково. Применитель применяет ОДИН
//     названный манифест и о неназванных модулях не утверждает ничего;
//  2. **не удаляет ни одной строки.** Снятие — ПОМЕТКА (`retired_at`, `live =
//     false`), как и у роли модуля
//     (`docs/engineering/architecture/role-withdrawal-is-a-mark.md`).
//     Удаление строки каталога унесло бы каскадом проекции правил молча, а
//     обратимость стоит на том, что снятая строка занимает первичный ключ и
//     повторная установка её ОЖИВЛЯЕТ;
//  3. **не переселяет проекции СИСТЕМНЫХ ролей.** Роль системного яруса объявлена
//     манифестом; если манифест снимает ресурс, который его же роль называет, то
//     манифест противоречит сам себе, и это отвергается ключом — а не чинится
//     молчаливым отбором права у роли, которую применитель не объявлял;
//  4. **не заводит третьей популяции сироты.** Закрытый набор
//     (`role_grant_orphan_source_known`) знает две — выдачу и объявление правила,
//     — и третьей у него нет by construction. Селекторы применитель ПРИВОДИТ к
//     каталожному факту (шаг 8), а не переселяет: запись об отобранном праве уже
//     сделана второй проекцией того же правила, а у подстановочного правила
//     отбирать нечего — его массив есть рендер платформенного набора типов.
//     Довод целиком и то, чего это НЕ закрывает, — `prune.go`.
package modulecatalog

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/PRO-Robotech/corelib/operations"

	"github.com/PRO-Robotech/kaname/internal/catalog"
	"github.com/PRO-Robotech/kaname/internal/manifest"
	"github.com/PRO-Robotech/kaname/internal/transaction"
)

var (
	// ErrDerive — манифест не даёт строк каталога. Отдельный отказ: он приходит
	// ДО открытия транзакции и чинится правкой манифеста, а не состоянием базы.
	ErrDerive = errors.New("modulecatalog: manifest does not yield catalog rows")
	// ErrWriteFailed — писатель отказал. Несёт дословный отказ оператора: порядок
	// и живость держит БАЗА, и имя нарушенного ограничения — часть разбора.
	ErrWriteFailed = errors.New("modulecatalog: writing the declared catalog failed")
)

// CatalogWriter — то, что применителю нужно от писателя. Порт объявлен ЗДЕСЬ, в
// use-case: он описывает потребность, а не таблицу.
//
// Отказы приходят СЫРЫМИ (`*pgconn.PgError` достижим через errors.As), и это
// решение, а не упущение: применитель административный, его вызывающий —
// оператор установки, а имя нарушенного ограничения и есть то, чем он чинит.
// Приведение к статусу принадлежит транспорту, который у этого глагола появится
// вместе со своим предметом; приведя здесь, мы потеряли бы имя ограничения
// раньше, чем оно кому-нибудь пригодилось.
type CatalogWriter interface {
	// LockCatalog берёт ГЛОБАЛЬНЫЙ транзакционный консультативный замок каталога.
	LockCatalog(ctx context.Context) error
	// LockModuleRow берёт строку модуля замком, с которым не совместим ключевой
	// замок писателя ролей модуля, — РАНЬШЕ строк ресурсов: порядок «модуль →
	// ресурсы» у применителя тот же, что у транзакции ролей модуля (kaname#913).
	LockModuleRow(ctx context.Context, module string) error
	// LockModuleResources берёт замки на ВСЕ строки ресурсов модуля ОДНИМ
	// оператором и в порядке, который назначает БАЗА, — тем же, каким их берёт
	// писатель роли. Порт объявляет ПОТРЕБНОСТЬ («взять их в согласованном
	// порядке»), а не оператор: какой именно замок это выражает, знает адаптер.
	LockModuleResources(ctx context.Context, module string) error
	// ReadModule читает ЖИВЫЕ строки одного модуля ОДНИМ обращением: ресурс уже
	// снят, а его глаголы ещё живы — состояние, которого в базе не бывает ни при
	// каком порядке применения, и собранный из трёх моментов снимок его выдумал бы.
	ReadModule(ctx context.Context, module string) (catalog.Rows, error)
	// ReadCatalog читает ВЕСЬ каталог ОБЕИМИ половинами под той же транзакцией —
	// вход сверки опоры (шаг 8).
	//
	// Весь, а не один модуль: опора есть литерал ПЛАТФОРМЫ целиком, и строки
	// прочих модулей приехали бы сверке недостающими. Обе половины ОДНИМ методом:
	// подавший стражу одно живое множество получит законное снятие недостающей
	// строкой, а `CatalogState` требует обе позиционно — пропустить снятую
	// сторону нечем.
	ReadCatalog(ctx context.Context) (CatalogState, error)
	// AdvanceRevision сравнивает объявленную пару редакции с применённой и
	// записывает её ОДНИМ оператором (Д2 приёмки kaname#865): пишет ровно
	// тогда, когда применённой нет либо объявленная старше. `declared == nil`
	// (документ без ключа) не пишет ничего и только читает применённую пару.
	// Отдаёт пару, стоявшую ДО оператора, и что он сделал.
	AdvanceRevision(ctx context.Context, module string, declared *Edition) (RevisionWrite, error)
	// UpsertModule заводит либо ОЖИВЛЯЕТ строку модуля и приводит в ней признак
	// ключа S7 (`classGrantsOnly`, kaname#950). `changed` ложно, когда
	// объявленное состояние уже стоит в строке.
	UpsertModule(ctx context.Context, module string, classGrantsOnly bool) (bool, error)
	// UpsertResource заводит либо оживляет строку ресурса.
	UpsertResource(ctx context.Context, r catalog.ResourceRow) (bool, error)
	// UpsertVerb заводит либо оживляет строку действия, приводя и признак словаря.
	UpsertVerb(ctx context.Context, v catalog.VerbRow) (bool, error)
	// ResettleTenantProjections переселяет в `role_grant_orphan` проекции
	// АРЕНДАТОРСКИХ ролей, теряющих референт вместе со снимаемыми строками.
	// Системные роли не трогает — см. шапку, п. 3.
	//
	// `appliedBy` — АВТОР снятия: инициатор применения, разрешённый до открытия
	// транзакции. Обязательный параметр, а не поле писателя (kacho#2005): «строка
	// переселена без автора» обязано быть невыразимо.
	ResettleTenantProjections(ctx context.Context,
		resources []catalog.ResourceRow, verbs []catalog.VerbRow,
		reason string, appliedBy string) (Resettled, error)
	// RetireVerb помечает строку действия снятой.
	RetireVerb(ctx context.Context, v catalog.VerbRow, reason string) (bool, error)
	// RetireResource помечает строку ресурса снятой.
	RetireResource(ctx context.Context, r catalog.ResourceRow, reason string) (bool, error)
	// PruneRetiredSelectorTypes приводит ТРЕТЬЮ проекцию правила к каталожному
	// факту: вырезает из `role_rule_selectors.object_types` арендаторских ролей
	// элементы, не называющие ЖИВОЙ строки каталога. Трогает только строки,
	// пересекающиеся с названными ресурсами, — предмет вырезания есть снятие,
	// а не таблица целиком.
	//
	// `appliedBy` — тот же автор и по тому же доводу, что у соседа: вопрос «кто
	// снял» у обеих ведомостей общий.
	PruneRetiredSelectorTypes(ctx context.Context,
		resources []catalog.ResourceRow, appliedBy string) (Pruned, error)
	// ConfirmModuleState сверяет состояние каталога модуля с подтверждением,
	// названным вызывающим, ОДНИМ оператором, кардинальность которого есть
	// вердикт: строка нашлась — состояние то самое, ноль строк — сдвинулось.
	//
	// Сериализует ЗАМОК, взятый первым оператором той же транзакции, а не эта
	// сверка: между замком и ею второго писателя быть не может, он ждёт. Поэтому
	// это CAS конструкцией базы, а не software check-then-act — читающий и
	// пишущий здесь один и тот же держатель замка.
	//
	// Строку отпечатка наружу метод НЕ отдаёт: контракт подтверждения — только
	// равенство, а выдача значения завела бы вход, на котором вызывающий сверяет
	// его сам, по частям и не под замком.
	ConfirmModuleState(ctx context.Context, module, expected string) (bool, error)
	// EmitApplied записывает след применения В ТОЙ ЖЕ транзакции: откат ⇒ записи
	// нет, коммит ⇒ след есть. Второго пути записи в чужую транзакцию в дереве не
	// заводится — он там один.
	EmitApplied(ctx context.Context, ev AppliedEvent) error
}

// Pruned — сколько вырезано из третьей проекции.
//
// Две величины, а не одна: «тронута одна строка» не говорит, вырезан из неё один
// элемент или пять, а «вырезано пять» не говорит, у одной роли или у пяти. Для
// того, кто разбирает последствия, это разные ответы.
type Pruned struct {
	// Rows — строк селекторов УКОРОЧЕНО (живые типы в них остались).
	Rows int
	// Dropped — строк селекторов СНЯТО целиком: живого типа не осталось ни
	// одного, а пустой массив запрещён ограничением схемы. Отдельная величина, а
	// не часть Rows: укоротить правило и снять его проекцию — события разного
	// рода для того, кто разбирает последствия.
	Dropped int
	// Elements — элементов массива вырезано суммарно, по обеим ветвям.
	Elements int
}

// TxRunner — исполнение под ОДНОЙ транзакцией записи. Все шаги ложатся вместе
// либо не ложатся вовсе: между оживлением и снятием иначе помещается чужое
// чтение, и каталог был бы виден в состоянии, которого манифест не объявлял.
type TxRunner interface {
	RunInWriteTx(ctx context.Context, fn func(ctx context.Context, w CatalogWriter) error) error
}

// Resettled — сколько строк проекции переселено в сироты, по популяциям.
//
// Две величины, а не одна: «право отобрано» (`role_verb`) и «правило перестало
// резолвиться» (`role_rule_ref`) — разные события для того, кто разбирает
// последствия, и сложив их, мы потеряли бы именно это различие.
type Resettled struct {
	RuleRefs  int
	RoleVerbs int
}

// Report — перепись применения. Печатается числами, потому что «применено» без
// чисел неотличимо от «прошло мимо»: применитель, не нашедший ни одной своей
// строки, молчит ровно так же уверенно, как записавший все.
type Report struct {
	Module string
	// DeclaredResources / DeclaredVerbs — сколько объявил манифест.
	DeclaredResources int
	DeclaredVerbs     int
	// WrittenResources / WrittenVerbs — заведено либо оживлено.
	WrittenResources int
	WrittenVerbs     int
	// UnchangedResources / UnchangedVerbs — объявленное уже стояло в строке.
	UnchangedResources int
	UnchangedVerbs     int
	// ModuleWritten — строка модуля заведена, оживлена либо сменила признак
	// ключа S7 (kaname#950).
	ModuleWritten bool
	// RetiredResources / RetiredVerbs — строк помечено снятыми.
	RetiredResources int
	RetiredVerbs     int
	// Resettled — переселённые проекции арендаторских ролей.
	Resettled Resettled
	// PrunedSelectorRows / PrunedSelectorRowsDropped / PrunedSelectorTypes —
	// приведение ТРЕТЬЕЙ проекции к каталожному факту (см. `prune.go`).
	PrunedSelectorRows        int
	PrunedSelectorRowsDropped int
	PrunedSelectorTypes       int
	// Revision — исход сравнения редакций (revision.go). Сдвиг пары редакции
	// изменением каталога НЕ считается (Д2): `Changed` говорит о строках
	// модуля, ресурсов и глаголов, а пара едет этим полем.
	Revision RevisionReport
}

// Changed — применение изменило хоть одну строку.
//
// Это и есть ответ на вопрос идемпотентности: второе применение подряд обязано
// вернуть ложь. Не «прошло без ошибки» — прошло бы и притворство.
func (r Report) Changed() bool {
	return r.ModuleWritten ||
		r.WrittenResources > 0 || r.WrittenVerbs > 0 ||
		r.RetiredResources > 0 || r.RetiredVerbs > 0 ||
		r.Resettled.RuleRefs > 0 || r.Resettled.RoleVerbs > 0 ||
		r.PrunedSelectorRows > 0 || r.PrunedSelectorRowsDropped > 0
}

// String — перепись одной строкой.
func (r Report) String() string {
	return fmt.Sprintf(
		"модуль %s · объявлено ресурсов %d глаголов %d · записано %d/%d · без изменений %d/%d · "+
			"снято %d/%d · переселено правил %d выдач %d · селекторов укорочено %d "+
			"снято %d элементов вырезано %d · изменения %t · редакция %s",
		r.Module, r.DeclaredResources, r.DeclaredVerbs,
		r.WrittenResources, r.WrittenVerbs,
		r.UnchangedResources, r.UnchangedVerbs,
		r.RetiredResources, r.RetiredVerbs,
		r.Resettled.RuleRefs, r.Resettled.RoleVerbs,
		r.PrunedSelectorRows, r.PrunedSelectorRowsDropped, r.PrunedSelectorTypes,
		r.Changed(), r.Revision.Outcome)
}

// applyLane — ПОЛОСА применения. Их две, и обязанности у них разные.
//
// Тип НЕЭКСПОРТИРУЕМЫЙ намеренно: полосу выбирает КОНСТРУКТОР, а не значение,
// которое вызывающий передаёт. Экспортируй его — и появился бы вход, на котором
// глагол можно позвать без сверки, то есть ровно то состояние, ради запрета
// которого полосы и разведены.
//
// # Почему обязанности разные — по существу, а не ради удобства
//
//	путь СТАРТА    сверка паритета стоит СРАЗУ ПОСЛЕ применения (`serve.go`), и
//	               её отказ есть отказ пуска. Вред пойман тем самым механизмом,
//	               ради которого §2.4 написана, и пойман ДО приёма запросов
//	путь ГЛАГОЛА   второго рубежа нет вовсе: применение идёт в обслуживающем
//	               процессе, отказ не приходит НИКОМУ, а вред приезжает в другой
//	               процесс и другому человеку — на следующем перезапуске
//
// # Ноль значит СВЕРЯТЬ, и это выбор, а не совпадение
//
// Умолчание типа обязано быть fail-closed: забытая полоса означает «глагол
// проверил», а не «глагол не проверил». Обратный порядок констант дал бы
// молчание, означающее пропуск сверки, — то есть переключатель, который
// выключается невнимательностью.
type applyLane uint8

const (
	// laneVerbChecksAnchor — путь ГЛАГОЛА: сверка опоры безусловна и внутри
	// транзакции. Ноль типа, см. выше.
	laneVerbChecksAnchor applyLane = iota
	// laneBootLeavesTheAnchorToTheGuard — путь СТАРТА: сверку делает страж
	// ПОСЛЕ применения, и его отказ есть отказ пуска.
	laneBootLeavesTheAnchorToTheGuard
)

// Applier — применитель на пути СТАРТА. Состояния не держит: повторный прогон —
// штатный режим.
//
// Путь ГЛАГОЛА — отдельный тип (`VerbApplier`), а не поле-переключатель этого:
// см. `applyLane`.
type Applier struct {
	tx       TxRunner
	contract manifest.Contract
	// obs — наблюдатель применения; nil означает «не наблюдаем» (см. observe.go).
	obs Observer
	// lane — полоса. У этого типа она всегда одна и та же, и ставит её
	// конструктор; поле существует затем, чтобы у обоих путей было ОДНО тело
	// применения, а не две копии, которые разойдутся молча.
	lane applyLane
}

// NewApplier собирает применитель ПУТИ СТАРТА над исполнителем транзакций.
//
// Сверку опоры он не делает — её делает страж сразу после него (`serve.go`), и
// его отказ есть отказ пуска. Заводишь ВТОРОГО вызывающего — бери
// `NewVerbApplier`: у него второго рубежа нет.
func NewApplier(tx TxRunner) *Applier {
	return &Applier{tx: tx, lane: laneBootLeavesTheAnchorToTheGuard}
}

// VerbApplier — применитель на пути ГЛАГОЛА: сверка опоры безусловна.
//
// Отдельный ТИП, а не флаг, и не встраивание `*Applier`: встроив, мы отдали бы
// наружу его `Apply`, и «позвали глаголом и не проверили» снова стало бы
// выразимым — одним лишним селектором. Ядро лежит НЕЭКСПОРТИРУЕМЫМ полем и
// несёт полосу глагола, поэтому у держателя этого типа пути мимо сверки нет ни
// одного.
//
// `ApplyAll` у него НЕТ намеренно: глагол применяет ОДИН названный манифест
// (шапка пакета, п. 1), а доставку целиком обходит путь старта.
type VerbApplier struct{ core *Applier }

// NewVerbApplier собирает применитель ПУТИ ГЛАГОЛА над исполнителем транзакций.
func NewVerbApplier(tx TxRunner) *VerbApplier {
	return &VerbApplier{core: &Applier{tx: tx, lane: laneVerbChecksAnchor}}
}

// WithObserver навешивает наблюдателя, возвращая тот же применитель.
func (v *VerbApplier) WithObserver(obs Observer) *VerbApplier {
	if v != nil && v.core != nil {
		v.core.obs = obs
	}
	return v
}

// Apply применяет манифест, ПОДТВЕРЖДАЯ состояние и СВЕРЯЯ опору внутри
// транзакции.
//
// Вход — `Request`, а не голый манифест: подтверждение (§2.5) и оба потолка
// последствий (§2.6) суть обязательные части входа глагола, и метод, их не
// принимающий, был бы входом, на котором глагол зовут без них. Отсутствие
// любого — отказ по имени поля, до открытия транзакции.
//
// Нулевое значение типа отвергается ОТКАЗОМ, а не паникой и не тихим пропуском:
// собранный литералом `VerbApplier{}` ядра не имеет, и молчаливое «применение
// прошло» здесь было бы худшим из исходов.
func (v *VerbApplier) Apply(ctx context.Context, req Request) (Report, error) {
	return v.ApplyWithOperationResult(ctx, req, nil)
}

// ApplyWithOperationResult records a successful verb outcome while the catalog
// changes and all of their checks are still in the same transaction.
func (v *VerbApplier) ApplyWithOperationResult(ctx context.Context, req Request,
	record func(context.Context, transaction.Tx, Report) error,
) (Report, error) {
	if v == nil || v.core == nil {
		return Report{}, fmt.Errorf("%w: применитель глагола собран литералом, а не "+
			"конструктором: исполнителя транзакций у него нет", ErrWriteFailed)
	}
	conf, err := req.validate()
	if err != nil {
		return Report{Module: moduleNameOf(req.Manifest)}, err
	}
	rep, err := v.core.apply(ctx, req.Manifest, conf, record)
	if err != nil {
		return rep, err
	}
	// Исход редакции становится ОТКАЗОМ здесь и только здесь: на полосе
	// старта младшая редакция и конфликт — строки переписи, а не отказ пуска
	// (Д3), на полосе глагола — `FAILED_PRECONDITION` с текстом Д7 (Д4).
	// Транзакция при этом уже закрыта и не записала ничего: сравнение пары —
	// первый пишущий оператор, и на этих исходах он не пишет.
	if rerr := refusalOf(rep.Module, rep.Revision); rerr != nil {
		return rep, rerr
	}
	return rep, nil
}

// Apply приводит строки каталога модуля к объявленному манифестом состоянию.
//
// Причина снятия пишется В СТРОКУ: снятая строка без причины — строка, за
// которую никто не отвечает, а `retired_reason` для того и заведена.
func (a *Applier) Apply(ctx context.Context, m *manifest.Manifest) (Report, error) {
	return a.apply(ctx, m, nil, nil)
}

// moduleNameOf — имя модуля манифеста, устойчивое к отсутствию манифеста.
//
// Перепись отказа обязана называть модуль там, где он известен: «применение
// отвергнуто» без имени неотличимо от «отвергнуто у всех».
func moduleNameOf(m *manifest.Manifest) string {
	if m == nil {
		return ""
	}
	return m.Module
}

// apply — ОДНО тело применения на обе полосы.
//
// `conf` непуст ровно на пути глагола: подтверждение и потолки суть вход
// глагола, и путь старта их не имеет by construction (см. `confirm.go`).
func (a *Applier) apply(ctx context.Context, m *manifest.Manifest, conf *confirmation,
	record func(context.Context, transaction.Tx, Report) error,
) (Report, error) {
	// АКТОР — ПЕРВЫМ, до чтения манифеста и до открытия транзакции.
	//
	// «Кто применяет» есть предусловие глагола, а не деталь записи: применение
	// отбирает права арендатора необратимо, и запрос без проверенной личности
	// обязан быть отвергнут прежде, чем что-нибудь будет прочитано. Довод целиком
	// — `audit.go`.
	var principal operations.Principal
	var established bool
	if a.lane != laneBootLeavesTheAnchorToTheGuard {
		principal, established = operations.PrincipalFromContextOK(ctx)
	}
	who, err := actorOf(a.lane, principal, established)
	if err != nil {
		return Report{Module: moduleNameOf(m)}, err
	}
	if err := a.checkDelivery(m); err != nil {
		return Report{Module: moduleNameOf(m)}, err
	}

	declared, err := RowsOf(m)
	if err != nil {
		return Report{Module: m.Module}, fmt.Errorf("%w: %w", ErrDerive, err)
	}

	rep := Report{
		Module:            declared.Module,
		DeclaredResources: len(declared.Resources),
		DeclaredVerbs:     len(declared.Verbs),
	}

	err = a.tx.RunInWriteTx(ctx, func(ctx context.Context, w CatalogWriter) error {
		// Каждая попытка считает только собственные записи.
		rep = Report{Module: declared.Module, DeclaredResources: len(declared.Resources), DeclaredVerbs: len(declared.Verbs)}
		// Замок — ПЕРВЫМ оператором транзакции. Взятый позже, он оставил бы окно,
		// в котором два применения уже прочитали каталог и оба считают свой снимок
		// действительным.
		if lerr := w.LockCatalog(ctx); lerr != nil {
			return fmt.Errorf("%w: замок каталога: %w", ErrWriteFailed, lerr)
		}

		if err := a.applyLocked(ctx, w, declared, m, who, conf, &rep); err != nil {
			return err
		}
		if record == nil || rep.Revision.Outcome.Refused() {
			return nil
		}
		tx, err := catalogOperationTx(w)
		if err != nil {
			return err
		}
		return record(ctx, tx, rep)
	})
	// Доклад — ПОСЛЕ закрытия транзакции и на обоих исходах: строки, сосчитанные
	// откаченной транзакцией, в базе не появились, а «отказов ноль» без
	// знаменателя неотличимо от «применений не было вовсе».
	a.observe(rep, err)
	if err != nil {
		return rep, err
	}
	return rep, nil
}

func catalogOperationTx(w CatalogWriter) (transaction.Tx, error) {
	writer, ok := w.(interface{ CatalogOperationTx() transaction.Tx })
	if !ok {
		return nil, fmt.Errorf("%w: catalog writer cannot record an operation result", ErrWriteFailed)
	}
	return writer.CatalogOperationTx(), nil
}

// applyLocked исполняет изменения с удерживаемым замком каталога.
// Владелец транзакции завершает её и сообщает результат после фиксации или отката.
func (a *Applier) applyLocked(
	ctx context.Context, w CatalogWriter, declared Declared, m *manifest.Manifest,
	who actor, conf *confirmation, rep *Report,
) error {
	// ПОДТВЕРЖДЕНИЕ — ВТОРЫМ оператором, сразу за замком и до первого чтения.
	//
	// Порядок несущий: между замком и сверкой второго писателя быть не может
	// — он ждёт на замке, — поэтому вердикт сверки относится к состоянию,
	// которое доживёт до коммита. Стой она до замка, это был бы обычный
	// check-then-act с окном ровно там, где оно опасно.
	if conf != nil {
		same, cerr := w.ConfirmModuleState(ctx, declared.Module, conf.expectedState)
		if cerr != nil {
			return fmt.Errorf("%w: подтверждение состояния модуля %s: %w",
				ErrWriteFailed, declared.Module, cerr)
		}
		if !same {
			return fmt.Errorf("%w: модуль %s: каталог модуля сдвинулся с момента плана; "+
				"повторите `Plan` и пришлите показанное им состояние (kacho#1034, IAM-MA-1-14)",
				ErrStateMoved, declared.Module)
		}
	}

	// Шаг 2р — СРАВНЕНИЕ-И-ЗАПИСЬ РЕДАКЦИИ (kaname#865), первым пишущим
	// оператором транзакции.
	//
	// Решает ОПЕРАТОР (его `WHERE`), а решатель здесь пересчитывает, что он
	// обязан был сделать: разошлись — значит предикат базы и решатель
	// описывают разное, и выбрать одного молча нельзя.
	declaredEdition := DeclaredEdition(m)
	wr, rerr := w.AdvanceRevision(ctx, declared.Module, declaredEdition)
	if rerr != nil {
		return fmt.Errorf("%w: редакция модуля %s: %w", ErrWriteFailed, declared.Module, rerr)
	}
	outcome := JudgeRevision(wr.Previous, declaredEdition)
	if outcome.Writes() != wr.Written {
		return fmt.Errorf("%w: редакция модуля %s: решатель назвал исход %s, а оператор "+
			"сравнения-и-записи записал пару: %t", ErrWriteFailed, declared.Module, outcome, wr.Written)
	}
	rep.Revision = RevisionReport{Outcome: outcome, Declared: declaredEdition, Previous: wr.Previous}
	// Строка модуля, заведённая оператором редакции, — изменение каталога
	// (условие CE-08): без этой строки модуля не было, и `UpsertModule`
	// ниже найдёт её уже живой.
	if wr.RowCreated {
		rep.ModuleWritten = true
	}
	if outcome.Refused() {
		// Младшая редакция либо конфликт содержимого: оператор не записал
		// ничего, и дальше не пишется ничего. Транзакция закрывается пустой.
		return nil
	}

	if err := applyCatalogRowsLocked(ctx, w, declared, who, rep); err != nil {
		return err
	}

	// Шаг 9 — ПОТОЛКИ последствий, до коммита и только на пути глагола.
	//
	// После переселения и до коммита: превышение обязано ОТКАТЫВАТЬ
	// применение, а не сообщаться после того, как права уже отобраны.
	// Популяции считаются порознь — довод в `confirm.go`.
	if lerr := conf.checkCeilings(*rep); lerr != nil {
		return fmt.Errorf("модуль %s: %w", declared.Module, lerr)
	}

	// Шаг 10 — СВЕРКА ОПОРЫ, до коммита, и ТОЛЬКО на пути глагола.
	//
	// Судится состояние, которое применение ПРОИЗВЕЛО, а не предсказанное:
	// строки читаются той же транзакцией, поэтому вердикт относится к тому,
	// что ляжет.
	//
	// Пути старта шаг не нужен, и это не послабление: там сверка стоит
	// сразу после применения и её отказ есть отказ пуска — то есть вред
	// пойман тем же механизмом, только вторым рубежом. У глагола второго
	// рубежа нет вовсе (см. `applyLane`).
	if a.lane == laneVerbChecksAnchor {
		state, cerr := w.ReadCatalog(ctx)
		if cerr != nil {
			return fmt.Errorf("%w: чтение каталога для сверки опоры: %w", ErrWriteFailed, cerr)
		}
		plan, aerr := AnchorVerdictOf(ctx, state, conf.anchor)
		if aerr != nil {
			return fmt.Errorf("%w: сверка опоры: %w", ErrWriteFailed, aerr)
		}
		if plan.Verdict != VerdictWouldApply {
			return fmt.Errorf("%w: модуль %s: живыми остались бы строки, которых опора не "+
				"знает [%s]; опора называет, а строки не было бы ни живой, ни снятой [%s]. "+
				"Снято решением %d строк — они расхождением НЕ считаются. Пройди такое "+
				"применение, следующий пуск отказал бы страж паритета, и починить это можно "+
				"было бы только прямым SQL — поэтому оно отвергнуто ДО коммита "+
				"(kacho#1034, IAM-MA-1-11)",
				ErrBeyondAnchor, declared.Module,
				strings.Join(plan.BeyondAnchorExtra, ", "),
				strings.Join(plan.BeyondAnchorMissing, ", "),
				len(plan.WithdrawnRows))
		}
	}

	// Шаг 11 — СЛЕД, В ТОЙ ЖЕ транзакции и ПОСЛЕДНИМ.
	//
	// Последним, потому что след несёт ФАКТИЧЕСКИЕ числа последствий, а не
	// обещанные: величины третьей популяции появляются на шаге 8, и запись,
	// поставленная раньше, назвала бы нули там, где вырезано.
	//
	// Ровно когда транзакция ИЗМЕНИЛА хоть одну строку. Не «прошла без
	// ошибки»: прошло бы и притворство, а след, означающий «нас звали», не
	// означает ничего — по нему нельзя отличить починку от холостого пуска.
	//
	// Отката ждать не надо: запись идёт той же транзакцией, поэтому отказ
	// любого шага выше уносит её вместе с применением. Второго пути записи
	// (после коммита, отдельным соединением) не заводится — он и был бы тем
	// самым dual-write, при котором след расходится с делом.
	if !rep.Changed() {
		return nil
	}
	if eerr := w.EmitApplied(ctx, appliedEventOf(who, *rep, conf)); eerr != nil {
		return fmt.Errorf("%w: след применения модуля %s: %w",
			ErrWriteFailed, declared.Module, eerr)
	}
	return nil
}

// applyCatalogRowsLocked меняет строки каталога под уже взятым общим замком.
// Решение о редакции, проверку последствий и аудит ведёт владелец транзакции.
func applyCatalogRowsLocked(ctx context.Context, w CatalogWriter, declared Declared, who actor, rep *Report) error {
	changes, err := prepareCatalogChangesLocked(ctx, w, declared)
	if err != nil {
		return err
	}
	return applyCatalogChanges(ctx, w, changes, who, rep)
}

// catalogChanges содержит те же снятия, которые выполнит запись каталога.
// Значение используется до снятия замков строки модуля и строк её ресурсов.
type catalogChanges struct {
	declared       Declared
	staleResources []catalog.ResourceRow
	staleVerbs     []catalog.VerbRow
}

func prepareCatalogChangesLocked(ctx context.Context, w CatalogWriter, declared Declared) (catalogChanges, error) {
	// Шаг 2а — ЗАМКИ НА СТРОКУ МОДУЛЯ И СТРОКИ РЕСУРСОВ, до первой записи
	// строк ресурсов и глаголов (kacho#2012, kaname#913).
	//
	// Применение трогает строки каталога ДВУМЯ проходами — upsert объявленных
	// (шаг 4) и retire снимаемых (шаг 7), — и каждый проход возрастающий, а их
	// конкатенация нет: снимаемое имя, сортирующееся раньше сохраняемого,
	// достаётся применению последним. Писатель роли берёт те же строки одним
	// оператором по `ORDER BY dotted`; расходящиеся порядки давали взаимную
	// блокировку, и отвергалась ею СТОРОНА ПРИМЕНЕНИЯ — то есть выкатка.
	//
	// Строка МОДУЛЯ — раньше строк ресурсов (kaname#913): транзакция ролей
	// модуля берёт её первой (ключевым замком), а строки ресурсов — потом,
	// записью проекции правил. Строку модуля применитель прежде брал лишь на
	// шаге 4 (`UpsertModule`, `FOR UPDATE`), то есть ПОСЛЕ строк ресурсов, и
	// обратный порядок давал взаимную блокировку с транзакцией ролей.
	//
	// Порядок между этими операторами и остальными несущий, поэтому он назван:
	// раньше них транзакция держит из строк только строку модуля (шаг 2р,
	// `FOR NO KEY UPDATE`, и лишь при объявленной редакции), а с ней писатели
	// роли и выдачи не конфликтуют — они берут её только ключевым замком.
	// Значит замок строки модуля — первый, за которым применитель может ЖДАТЬ
	// другого писателя строк каталога, а строки ресурсов — второй; ни на
	// одном из них применитель не держит того, чего ждёт писатель, стоящий за
	// ним. Порядок целиком — шапка файла, «ПОРЯДОК СТРОЧНЫХ ЗАМКОВ».
	if lerr := w.LockModuleRow(ctx, declared.Module); lerr != nil {
		return catalogChanges{}, fmt.Errorf("%w: замок строки модуля %s: %w",
			ErrWriteFailed, declared.Module, lerr)
	}
	if lerr := w.LockModuleResources(ctx, declared.Module); lerr != nil {
		return catalogChanges{}, fmt.Errorf("%w: замок строк ресурсов модуля %s: %w",
			ErrWriteFailed, declared.Module, lerr)
	}

	live, rerr := w.ReadModule(ctx, declared.Module)
	if rerr != nil {
		return catalogChanges{}, fmt.Errorf("%w: чтение каталога модуля: %w", ErrWriteFailed, rerr)
	}

	staleResources, staleVerbs := Withdrawn(live, declared)
	return catalogChanges{
		declared:       declared,
		staleResources: staleResources,
		staleVerbs:     staleVerbs,
	}, nil
}

func applyCatalogChanges(ctx context.Context, w CatalogWriter, changes catalogChanges, who actor, rep *Report) error {
	declared := changes.declared
	reason := "не объявлен манифестом модуля " + declared.Module

	if changed, uerr := w.UpsertModule(ctx, declared.Module, declared.ClassGrantsOnlyOnContainers); uerr != nil {
		return fmt.Errorf("%w: модуль %s: %w", ErrWriteFailed, declared.Module, uerr)
	} else if changed {
		rep.ModuleWritten = true
	}
	for _, r := range declared.Resources {
		changed, uerr := w.UpsertResource(ctx, r)
		if uerr != nil {
			return fmt.Errorf("%w: ресурс %s.%s: %w", ErrWriteFailed, r.Module, r.Resource, uerr)
		}
		if changed {
			rep.WrittenResources++
		} else {
			rep.UnchangedResources++
		}
	}
	for _, v := range declared.Verbs {
		changed, uerr := w.UpsertVerb(ctx, v)
		if uerr != nil {
			return fmt.Errorf("%w: действие %s.%s.%s: %w",
				ErrWriteFailed, v.Module, v.Resource, v.Verb, uerr)
		}
		if changed {
			rep.WrittenVerbs++
		} else {
			rep.UnchangedVerbs++
		}
	}

	staleResources, staleVerbs := changes.staleResources, changes.staleVerbs
	if len(staleResources) > 0 || len(staleVerbs) > 0 {
		resettled, serr := w.ResettleTenantProjections(ctx, staleResources, staleVerbs, reason, who.id)
		if serr != nil {
			return fmt.Errorf("%w: переселение проекций: %w", ErrWriteFailed, serr)
		}
		rep.Resettled = resettled
	}

	// Вниз порядок обратный: глагол ссылается на живой ресурс, поэтому ресурс
	// снимается ПОСЛЕ своих глаголов.
	for _, v := range staleVerbs {
		retired, terr := w.RetireVerb(ctx, v, reason)
		if terr != nil {
			return fmt.Errorf("%w: снятие действия %s.%s.%s: %w",
				ErrWriteFailed, v.Module, v.Resource, v.Verb, terr)
		}
		if retired {
			rep.RetiredVerbs++
		}
	}
	for _, r := range staleResources {
		retired, terr := w.RetireResource(ctx, r, reason)
		if terr != nil {
			return fmt.Errorf("%w: снятие ресурса %s.%s: %w",
				ErrWriteFailed, r.Module, r.Resource, terr)
		}
		if retired {
			rep.RetiredResources++
		}
	}

	// Шаг 8 — ПОСЛЕ снятия, и это несущее: вырезание оставляет в массиве
	// только элементы, называющие ЖИВУЮ строку каталога. Стой оно раньше,
	// снимаемая строка была бы ещё жива и уцелела бы ровно та, ради которой
	// вырезание и делается. Довод целиком — `prune.go`.
	if len(staleResources) > 0 {
		pruned, perr := w.PruneRetiredSelectorTypes(ctx, staleResources, who.id)
		if perr != nil {
			return fmt.Errorf("%w: вырезание снятых типов из селекторов: %w",
				ErrWriteFailed, perr)
		}
		rep.PrunedSelectorRows = pruned.Rows
		rep.PrunedSelectorRowsDropped = pruned.Dropped
		rep.PrunedSelectorTypes = pruned.Elements
	}
	return nil
}

// Withdrawn — живые строки модуля, которых манифест больше не объявляет.
//
// Сравнение идёт по ТОМУ ЖЕ ключу, каким строку адресует схема (пара для ресурса,
// тройка для действия). Признак словаря в ключ снятия НЕ входит намеренно: строка
// с тем же именем и другим признаком — та же строка первичного ключа, и она
// приводится оживлением, а не снимается и заводится заново.
//
// # Экспортировано ради ОДНОГО отбора у плана и применения
//
// План обязан оценивать последствия ТОГО ЖЕ множества, которое снимет
// применение. Второй отбор — хоть выписанный у плана, хоть выписанный пробой —
// разошёлся бы с этим МОЛЧА: на манифесте, ничего не снимающем, обе копии
// отвечают «пусто», и расхождение стало бы видно ровно там, где его уже нечем
// заметить — план обещал бы одно, применение делало другое, и оба были бы
// «правы».
func Withdrawn(live catalog.Rows, declared Declared) ([]catalog.ResourceRow, []catalog.VerbRow) {
	declaredRes := make(map[string]bool, len(declared.Resources))
	for _, r := range declared.Resources {
		declaredRes[r.Module+"."+r.Resource] = true
	}
	declaredVerb := make(map[string]bool, len(declared.Verbs))
	for _, v := range declared.Verbs {
		declaredVerb[v.Module+"."+v.Resource+"."+v.Verb] = true
	}

	var staleResources []catalog.ResourceRow
	for _, r := range live.Resources {
		if !declaredRes[r.Module+"."+r.Resource] {
			staleResources = append(staleResources, r)
		}
	}
	var staleVerbs []catalog.VerbRow
	for _, v := range live.Verbs {
		if !declaredVerb[v.Module+"."+v.Resource+"."+v.Verb] {
			staleVerbs = append(staleVerbs, v)
		}
	}
	return staleResources, staleVerbs
}
