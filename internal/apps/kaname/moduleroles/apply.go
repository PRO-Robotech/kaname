// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package moduleroles — ПРИМЕНИТЕЛЬ ролей модуля: читает манифест как данные и
// приводит строки системных ролей своего модуля к объявленному состоянию
// (приёмка `docs/engineering/acceptance/roles-come-as-data-not-migrations.md`,
// §3.1, §3.3, §3.5, §3.7; задача kacho#1824).
//
// # Почему писателем не может быть миграция
//
// Миграции встроены в образ (`//go:embed *.sql` → `migrations.FS`), а исполняет
// их initContainer ТОГО ЖЕ образа. Значит между «модуль объявил роль» и «роль
// есть в базе» стоит пересборка образа iam. Обхода нет: `embed` разрешается на
// этапе сборки. Требование «iam — стандартный образ, модуль привозит своё
// данными» при исполнителе-миграции невыполнимо BY CONSTRUCTION, а не по
// недосмотру.
//
// # Почему писателем не может быть публичный API
//
// `RoleService.Create` системную роль произвести не может: путь пользовательской
// роли не пишет `cluster_id`, а `is_system` вычисляется ровно из него. Это не
// дефект, а решение — иначе арендатор получил бы запись в кластерный ярус.
//
// # Что применитель НЕ делает — и это несущее
//
//  1. **не удаляет ничего.** Роль с выдачами удалить нельзя (`ON DELETE
//     RESTRICT`), а если бы было можно, каскад унёс бы селекторы, проекцию
//     глаголов и проекцию сегментов МОЛЧА. Отзыв роли — предмет kacho#1913, и он
//     выражается ПОМЕТКОЙ снятия, а не удалением строки
//     (`docs/engineering/architecture/role-withdrawal-is-a-mark.md`);
//  2. **не приводит имя к другому написанию.** Имя роли — аргумент хеша,
//     дающего `id`; «нормализация» дала бы другой `id` и разорвала бы выдачи
//     (§3.7). Имя берётся ДОСЛОВНО;
//  3. **не досевает две проекции из трёх.** Глаголы и селекторы самолечатся на
//     старте, и второй их писатель запрещён (kacho#1028). ТРЕТЬЮ — проекцию
//     объявленных сегментов правила — применитель пишет сам и в той же
//     транзакции: досева у неё нет ни одной строкой, и без записи правило
//     пережило бы свой референт;
//  4. **не трогает роли без модуля-владельца** (`admin`, `edit`, `view`,
//     `owner`, `system.*`): их первый сегмент не член закрытого набора
//     модулей платформы, поэтому манифестом они невыразимы by construction.
//
// # Правила роли ПРОИЗВОДИТ ЭКСПОРТЁР, а не перевод манифеста (kacho#1998)
//
// Форм записи права две, и к классу сводится только ПРОВЕРЕННЫЙ поимённый
// перечень: сведение требует каталога прав, которого у загрузчика нет. Значит у
// поимённой формы ровно один законный производитель — `roleexport.ExportRoleRules`,
// и применитель берёт правила у него.
//
// Здесь стоял прямой перевод (`manifest.Rule.DomainRule()`), и поимённое право
// он отдавал ПУСТЫМ. Дырой это не было — домен отвергает правило без глаголов, —
// но отказ говорил не о том: «политика роли не компилируется» посылает автора
// править форму правила, тогда как править надо перечень. И, что дороже: у
// полноты перечня не было читателя на пути ПРИМЕНЕНИЯ вовсе — она жила в
// исполнителе обхода дерева, а работающий процесс её не спрашивал.
//
// Следствие, названное прямо: `DomainRule()` перестал быть путём поимённой
// формы by construction — через применитель она проходит уже сведённой либо не
// проходит вовсе.
package moduleroles

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"google.golang.org/grpc/codes"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/manifest"
	"github.com/PRO-Robotech/kaname/internal/manifest/roleexport"
)

var (
	// ErrRoleRejectedByDomain — объявленная роль не проходит проверку домена.
	// Отдельный отказ: он приходит ДО писателя, и чинится он правкой манифеста,
	// а не состоянием базы.
	ErrRoleRejectedByDomain = errors.New("moduleroles: declared role is rejected by the domain")
	// ErrRolePolicyNotCompilable — правило роли не сворачивается в разрешения.
	ErrRolePolicyNotCompilable = errors.New("moduleroles: declared role policy does not compile")
	// ErrWriteFailed — писатель отказал. Несёт дословный отказ оператора:
	// инварианты держит БАЗА, и её текст — часть контракта.
	ErrWriteFailed = errors.New("moduleroles: writing the declared role failed")
	// ErrNamedRightIncomplete — поимённый перечень права роли не полон по своему
	// классу, и роль не произведена ЦЕЛИКОМ.
	//
	// Отдельный сентинел, а не «политика не компилируется»: у них разные
	// починки. Несворачиваемость правит ФОРМУ правила, неполнота — ПЕРЕЧЕНЬ, и
	// один отказ на два предмета отправил бы автора не туда.
	ErrNamedRightIncomplete = errors.New(
		"moduleroles: declared role named right is incomplete for its class")
	// ErrRightsExportNotWired — производитель правил роли не провязан.
	//
	// Отказ, а не пропуск: без экспортёра поимённое право либо не сводится, либо
	// сводится молча, и оба исхода означают право, отличное от просимого.
	// Виновата ПРОВЯЗКА, а не вход, поэтому полоса своя — следующий шаг у этих
	// двух отказов разный.
	ErrRightsExportNotWired = errors.New(
		"moduleroles: role rules producer is not wired")
	// ErrRetirementActorUnnamed — автор снятия не назван вызывающим.
	//
	// Отказ, а не умолчание: пометка снятия несёт автора, и подставленный
	// «system» сделал бы вопрос «кто у меня отобрал» безответным ровно тогда,
	// когда его задают. Тот же довод, по которому `applied_by` завели двум
	// ведомостям (kacho#1913, миграция 20260903215500).
	ErrRetirementActorUnnamed = errors.New(
		"moduleroles: retirement actor is not named by the caller")
)

// Сентинелы выше — ВТОРОЕ лицо отказа, для вызывающего в процессе. Первое —
// признак полосы в `google.rpc.ErrorInfo`, и оно единственное переживает
// приведение к статусу (`refusal.go`). Спрашивать полосу — `RefusalLane`: он
// знает оба источника, и вызывающему не надо знать, на каком берегу он стоит.

// RoleWriter — то, что применителю нужно от писателя. Порт объявлен ЗДЕСЬ, в
// use-case: он описывает потребность, а не таблицу.
type RoleWriter interface {
	// LockOwnerModule берёт строку каталога модуля-владельца — ПЕРВЫМ строчным
	// замком транзакции (kaname#913). Порядок «модуль → ресурсы» тот же, что у
	// применителя каталога; без этого замка транзакция приведения правил брала
	// бы строки ресурсов раньше строки модуля, и пара давала взаимную
	// блокировку.
	LockOwnerModule(ctx context.Context, module string) error
	// UpsertSystemRole заводит либо приводит строку системной роли. `changed`
	// ложно, когда объявленное состояние уже стоит в строке.
	UpsertSystemRole(ctx context.Context, r domain.Role) (domain.Role, bool, error)
	// ReplaceRuleRefs заменяет проекцию ОБЪЯВЛЕННЫХ сегментов правила ПОЛНОСТЬЮ:
	// сегмент, снятый из правил, обязан исчезнуть и отсюда.
	ReplaceRuleRefs(ctx context.Context, roleID domain.RoleID, refs []domain.RoleRuleRef) error

	// LiveSystemRoles — живые системные роли, какими их видит эта транзакция.
	// Нужны СВЕРКЕ: без них «живёт, не объявлена» не производится ничем.
	LiveSystemRoles(ctx context.Context) ([]domain.Role, error)

	// RetireRole снимает роль модуля: переселение, снятие проекций и пометка.
	// Порядок между ними держит схема, а не порядок этих вызовов.
	RetireRole(ctx context.Context, id domain.RoleID, ownerModule, reason, actor string) (
		domain.RoleRetirement, error)

	// ReviveRole оживляет снятую роль и очищает ведомость её собственной
	// причины. `false` означает «оживлять нечего», а не отказ.
	ReviveRole(ctx context.Context, id domain.RoleID) (bool, error)
}

// TxRunner — исполнение под ОДНОЙ транзакцией записи. Строка роли и её проекция
// сегментов пишутся вместе: между ними иначе помещается снятие строки каталога,
// и правило переживёт свой референт (запрет #10).
type TxRunner interface {
	RunInWriteTx(ctx context.Context, fn func(ctx context.Context, w RoleWriter) error) error
}

// RightsExport — ПРОИЗВОДИТЕЛЬ правил роли из манифеста. Порт объявлен ЗДЕСЬ, в
// use-case: он описывает потребность применителя, а не каталог прав.
//
// Возвращает правила по идентификатору роли и находки. Роль, чьё право
// произвести нельзя, в карту НЕ ПОПАДАЕТ ЦЕЛИКОМ — частичное производство дало
// бы роль ýже объявленной, и отличить её от работающей можно было бы только
// вызовом.
type RightsExport interface {
	ExportRoleRules(m *manifest.Manifest) (rules map[string][]domain.Rule, faults []error)
}

// Applier — применитель. Состояния не держит: повторный прогон — штатный режим.
type Applier struct {
	tx     TxRunner
	rights RightsExport
}

// NewApplier собирает применитель над исполнителем транзакций и производителем
// правил.
//
// Производитель — параметр КОНСТРУКТОРА, а не необязательное дополнение: без
// него применитель обязан отказать, и делать отказ следствием забытого вызова
// «с...» значило бы держать режим, в котором проверка полноты снята молча.
func NewApplier(tx TxRunner, rights RightsExport) *Applier {
	return &Applier{tx: tx, rights: rights}
}

// Report — перепись применения. Печатается числами, потому что «применено»
// без чисел неотличимо от «прошло мимо»: применитель, не нашедший ни одной
// своей роли, молчит ровно так же уверенно, как записавший все.
type Report struct {
	// Module — модуль манифеста.
	Module string
	// Declared — ролей ЭТОГО применителя: кластерного яруса и своего модуля.
	Declared int
	// Written — строк заведено либо приведено.
	Written int
	// Unchanged — объявленное состояние уже стояло в строке.
	Unchanged int
	// Skipped — ролей манифеста, которые применитель не пишет: иной ярус.
	// Считается отдельно, иначе «ноль записей» читалось бы как «нечего писать».
	Skipped int
	// Kept — роли платформы, уже стоящие в базе: применение образа службы
	// (`ApplyImage`) их не приводит. Считается отдельно от `Unchanged`: там
	// объявление совпало со строкой, здесь — не сравнивалось вовсе.
	Kept int
	// Names — имена записанных ролей в порядке объявления.
	Names []string

	// SectionDeclared — назвал ли документ раздел `roles` вообще.
	//
	// Печатается ОТДЕЛЬНО от `Declared`, потому что состояний у раздела ТРИ:
	// «не объявлен» и «объявлен и пуст» дают одинаковый ноль объявленных ролей и
	// означают ПРОТИВОПОЛОЖНОЕ — «сверять не с чем» против «ролей у модуля нет».
	SectionDeclared bool

	// Retired — строк помечено снятыми. Счётчик СВОЙ, а не часть `Written`:
	// снятие и запись — разные события, и «записано 0, снято 3» обязано быть
	// отличимо от «записано 3».
	Retired int

	// RetiredNames — имена снятых ролей в порядке сверки.
	//
	// Поимённо, а не одним счётчиком: оператору, читающему журнал старта, нужен
	// не вопрос «сколько», а вопрос «ЧТО именно перестало выдаваться». Снятие
	// проходит молча by construction — оно и заведено затем, чтобы не ронять
	// пуск, — поэтому единственное место, где его видно, это перепись.
	RetiredNames []string

	// Resettled — строк проекций переселено в ведомость отобранного. Число
	// печатается рядом со снятыми: «снято 3, переселено 0» означает, что роли
	// были уже без проекций, и это другое утверждение о платформе.
	Resettled int

	// Removed — строк проекций СНЯТО без переселения: отбор и состав цели.
	//
	// Число своё, а не часть `Resettled`: переселённое ушло в ведомость и
	// объяснено арендатору, снятое — нет. Слив их, перепись объявила бы
	// объяснённым то, чего никто не объяснял.
	Removed int

	// Census — объём, осмотренный СВЕРКОЙ: сколько живых строк прочитано, сколько
	// из них принадлежит этому модулю, чужим модулям и никому.
	//
	// Печатается рядом со счётчиком снятых, потому что счётчик его не закрывает:
	// «снято 0» при «живых осмотрено 0» и «снято 0» при «живых осмотрено 48» —
	// разные утверждения о платформе, а молчание у них одно.
	//
	// Нулевая перепись законна и означает, что сверка не звалась: раздел ролей
	// манифестом не объявлен. Отличить это от «звалась и ничего не нашла»
	// позволяет [ReconcileCensus.Void].
	Census ReconcileCensus
}

// String — перепись одной строкой.
func (r Report) String() string {
	section := "раздел ролей НЕ объявлен"
	if r.SectionDeclared {
		section = "раздел ролей объявлен"
	}
	return fmt.Sprintf("модуль %s · %s · объявлено кластерных %d · записано %d · "+
		"без изменений %d · иного яруса %d · снято %d %v · переселено %d · "+
		"снято без переселения %d · роль платформы оставлена %d",
		r.Module, section, r.Declared, r.Written, r.Unchanged, r.Skipped,
		r.Retired, r.RetiredNames, r.Resettled, r.Removed, r.Kept)
}

// Apply приводит строки системных ролей модуля к объявленному манифестом
// состоянию.
//
// # Что здесь ОБЪЯВЛЕННОЕ, а что ВЫВЕДЕННОЕ
//
// Объявлены имя (`roles[].id` дословно), назначение и правила. Выведены:
// `id` — функцией имени (`domain.SystemRoleID`), якорь — синглтоном кластера,
// разрешения — сворачиванием правил. Ничего из выведенного манифест не несёт, и
// принимать его оттуда было бы вторым объявлением одного предмета.
func (a *Applier) Apply(ctx context.Context, m *manifest.Manifest, actor string) (Report, error) {
	return a.apply(ctx, m, actor, m.Module)
}

// ApplyImage — тот же применитель для манифеста, встроенного в ОБРАЗ службы
// (`internal/servicemanifest`, модуль `iam`; kaname#1003).
//
// # Чем отличается от Apply — владельцем строки и тем, что стоящее не приводится
//
// Роли манифеста образа лежат в базе строками без владельца (`owner_module`
// NULL): их завела начальная миграция как роли платформы, и политика их правил —
// платформенная (`domain.PolicyOfRole`: правка влечёт удаление на листе). Перевод
// их под владельца-модуль — отдельное решение с ценой (приёмка
// `roles-come-as-data-not-migrations.md`, §3.4: «переезжают к применителю на
// общих основаниях»; kaname#1006 — у роли модуля правка удаления не влечёт), и
// применение образа его молча не делает. По той же причине образ НЕ ПРИВОДИТ
// стоящую роль платформы: приведение было бы правкой платформенной роли на
// каждом старте, а форма её правил расходится с объявлением и при равном
// праве (поимённое сводится к классам при экспорте); сверку объявления с
// живой базой держит гейт `moduleroleparity`, а не старт. Объявленные роли,
// которых в базе ещё нет (роль создателя
// `iam.service_account.creator`, kaname#1003), заводятся тем же путём, а не
// миграцией: новая миграция роль модуля с манифестом не вставляет
// (`TestMODRD23MigrationDoesNotWriteARoleOfAManifestBearingModule`).
//
// Стоящая роль считается в `Report.Kept`. Снятие идёт тем же путём, что у
// Apply, и сужено владельцем модуля — строк платформы оно не достаёт.
func (a *Applier) ApplyImage(ctx context.Context, m *manifest.Manifest, actor string) (Report, error) {
	return a.apply(ctx, m, actor, "")
}

// apply — тело Apply и ApplyImage; `owner` — владелец записываемых строк
// (пусто — роль платформы).
func (a *Applier) apply(ctx context.Context, m *manifest.Manifest, actor, owner string) (Report, error) {
	rep := Report{Module: m.Module, SectionDeclared: m.RolesDeclared()}

	// Автор — ПАРАМЕТР, а не умолчание. Подставить здесь «system» значило бы
	// сделать вопрос «кто у меня отобрал» безответным ровно тогда, когда его
	// задают, — тот же довод, по которому `applied_by` завели двум ведомостям
	// (20260903215500).
	//
	// ВЫЗЫВАЮЩИЙ СЕГОДНЯ ОДИН — путь старта, и он называет процессного актора
	// (`BootActorID`). Второй, глагол применения, придёт с `kacho#1034` и назовёт
	// проверенную личность вызывающего; параметризация заведена ПОД НЕГО, и это
	// сказано будущим временем намеренно: перепись значений актора по дереву
	// даёт сегодня одно.
	if actor == "" {
		return rep, retirementRefusal(m.Module,
			fmt.Errorf("%w: %s", ErrRetirementActorUnnamed, m.Module))
	}

	declared, skipped, err := CompileClusterRoles(m, owner, a.rights)
	rep.Skipped = skipped
	if err != nil {
		return rep, err
	}
	rep.Declared = len(declared)
	// РАННЕГО ВЫХОДА ПО НУЛЮ ЗДЕСЬ БОЛЬШЕ НЕТ, и это несущее.
	//
	// Он стоял тут, пока применитель умел только писать: писать нечего — идти
	// некуда. С появлением отзыва ноль объявленных стал ЗАКОННЫМ входом,
	// означающим «ролей у модуля нет», и выйти на нём значило бы не снять ни
	// одной роли ровно в том случае, ради которого §2.2 различает три состояния
	// раздела.
	if rep.Declared == 0 && !rep.SectionDeclared {
		// Раздел не объявлен ВОВСЕ: «сверять не с чем». Ни записи, ни снятия.
		return rep, nil
	}

	// failed — чья запись отказала. Величина полосы, а не украшение: без неё
	// вызывающий, применивший манифест с десятком ролей, узнаёт что «одна из них»
	// не легла. Имя известно ЗДЕСЬ и нигде больше: исполнитель транзакций о ролях
	// не знает, а восстанавливать имя разбором прозы — ровно то, против чего
	// полоса и заводится.
	var failed domain.RoleName
	err = a.tx.RunInWriteTx(ctx, func(ctx context.Context, w RoleWriter) error {
		// Строка модуля — ПЕРВЫМ строчным замком, до строки роли и проекций
		// (kaname#913). Ключ роли на модуль берёт тот же замок, но лишь на
		// вставке и оживлении; при приведении правил первыми шли бы строки
		// ресурсов — в порядке правил, а не базы, — и встреча с применителем
		// каталога, берущим «модуль → ресурсы», давала взаимную блокировку.
		if lerr := w.LockOwnerModule(ctx, m.Module); lerr != nil {
			return fmt.Errorf("%w: замок строки модуля %s: %w", ErrWriteFailed, m.Module, lerr)
		}
		// Образ службы (`owner` пуст) заводит только ОТСУТСТВУЮЩИЕ роли платформы:
		// стоящую строку он не приводит (см. ApplyImage). Живые читаются в этой же
		// транзакции и после замка — тем же снимком, в котором пишется новая.
		standing := map[domain.RoleID]bool{}
		if owner == "" {
			live, lerr := w.LiveSystemRoles(ctx)
			if lerr != nil {
				return fmt.Errorf("%w: живые системные роли: %w", ErrWriteFailed, lerr)
			}
			for _, r := range live {
				standing[r.ID] = true
			}
		}
		for _, r := range declared {
			if standing[r.ID] {
				rep.Kept++
				continue
			}
			// ОЖИВЛЕНИЕ идёт ПЕРВЫМ, до приведения полей, и это порядок, а не
			// вкус: проекция сегментов ссылается на «эту роль И она жива», и
			// запись её под снятой ролью отверг бы ключ.
			revived, verr := w.ReviveRole(ctx, r.ID)
			if verr != nil {
				failed = r.Name
				return fmt.Errorf("%w: %s: %w", ErrWriteFailed, r.Name, verr)
			}
			out, changed, uerr := w.UpsertSystemRole(ctx, r)
			if uerr != nil {
				failed = r.Name
				return fmt.Errorf("%w: %s: %w", ErrWriteFailed, r.Name, uerr)
			}
			// ОЖИВЛЁННАЯ роль пишет проекцию ДАЖЕ при совпадении полей.
			// Снятие унесло её строки, поэтому «объявленное состояние уже стоит»
			// здесь верно про КОЛОНКИ и ложно про ПРОЕКЦИЮ: без этой ветви роль
			// вернулась бы живой и без единого сегмента, то есть не дающей
			// ничего, — и отличить это от исправной работы было бы нельзя.
			if !changed && !revived {
				rep.Unchanged++
				continue
			}
			// Идентификатор и правила берутся у ОБЪЯВЛЕННОЙ роли, а не у ответа
			// писателя: при `changed=false` ответ пуст by construction —
			// предикат отличия не нашёл отличий, и `RETURNING` не отдал строки.
			id, rules := r.ID, r.Rules
			if changed {
				id, rules = out.ID, out.Rules
			}
			// Проекция ОБЪЯВЛЕННЫХ сегментов пишется ПОЛНОЙ заменой и в этой же
			// транзакции: ключи в каталог стоят на ней, а не на колонке `rules`,
			// поэтому приведение, тронувшее правила и не тронувшее проекцию,
			// оставило бы их несогласованными молча. Отказ ключа здесь и есть
			// производитель отказа «каталог такого ресурса не знает».
			if rerr := w.ReplaceRuleRefs(ctx, id, domain.RuleRefsOf(rules)); rerr != nil {
				failed = r.Name
				return fmt.Errorf("%w: %s: %w", ErrWriteFailed, r.Name, rerr)
			}
			if changed {
				rep.Written++
				rep.Names = append(rep.Names, string(r.Name))
			} else {
				rep.Unchanged++
			}
		}
		name, assigned, rerr := a.retire(ctx, w, m, actor, &rep)
		if assigned {
			failed = name
		}
		return rerr
	})
	if err != nil {
		// Всякий отказ ОТСЮДА принадлежит полосе писателя by construction:
		// проверки применителя стоят выше, до открытия транзакции. Отказ самого
		// исполнителя (открытие, коммит) — тоже отказ записи, и `failed` у него
		// пуст: имени роли у него нет, и выдумывать его нечем.
		return rep, writeRefusal(m.Module, string(failed), err)
	}
	return rep, nil
}

// CompileClusterRoles derives the cluster role roots used by the module
// applier. An empty owner selects an image role. The result carries no
// authority to write a role.
func CompileClusterRoles(m *manifest.Manifest, owner string, rights RightsExport) ([]domain.Role, int, error) {
	if rights == nil {
		werr := fmt.Errorf("%w: %s", ErrRightsExportNotWired, m.Module)
		return nil, 0, refuse(codes.FailedPrecondition, werr.Error(),
			LaneRightsExportNotWired, m.Module, "", werr)
	}
	exported, faults := rights.ExportRoleRules(m)
	declared := make([]domain.Role, 0, len(m.Roles))
	var skipped int
	for i := range m.Roles {
		mr := &m.Roles[i]
		if mr.Tier == nil || mr.Tier.TierType != domain.ScopeTypeClusterDotted {
			skipped++
			continue
		}
		rules, produced := exported[mr.ID]
		if !produced {
			return nil, skipped, namedRightRefusal(m.Module, mr.ID, faults)
		}
		r, err := roleOf(m.Module, owner, mr, rules)
		if err != nil {
			return nil, skipped, err
		}
		declared = append(declared, r)
	}
	return declared, skipped, nil
}

// roleOf — объявленная роль в форме домена. Проверка домена стоит ЗДЕСЬ, до
// писателя: отказ тогда называет роль и правило, а не приезжает SQLSTATE от
// оператора вставки.
//
// Правила приходят ПАРАМЕТРОМ, от производителя (kacho#1998), а не переводятся здесь:
// поимённая форма сводится к классу только после проверки полноты, и второй
// перевод разошёлся бы с первым молча — оба отвечают одинаково на форме классов,
// то есть на всяком входе, который сюда доезжал раньше.
//
// Полоса называется ЗДЕСЬ ЖЕ, а не восстанавливается вызывающим: обе причины
// известны в точке отказа, и разбирать собственный сентинел позже значило бы
// заводить классификатор своего же кода — с корзиной «прочее», которая молча
// приняла бы третью причину, если она когда-нибудь появится.
//
// Класс — INVALID_ARGUMENT: негодна ВХОДЯЩАЯ строка манифеста, а не состояние
// платформы. Полоса писателя отвечает FAILED_PRECONDITION, поэтому даже клиент,
// не читающий деталей, различает эти два отказа кодом.
//
// # Параметр `module` — ВЛАДЕЛЕЦ роли и адресат отказа, но НЕ предикат выдачи
//
// С задачи kacho#1032 он попадает в строку роли: `OwnerModule` — носитель владения,
// из которого выводится политика послабления подстановки ([domain.PolicyOfRole]).
// До неё послабление было следствием кластерного якоря, и роль модуля получала
// его вместе с системностью — то есть прямой путь к `*.*.*`.
//
// Сравнения с модулем ПРАВИЛА здесь по-прежнему нет ни одной строкой, и его тут
// быть не должно. Владение ВЫДАЧЕЙ судит ЗАГРУЗЧИК —
// `manifest.ErrRoleRuleForeignModule` (задача kacho#1902), — то есть раньше и с
// координатой `roles[i].rules[j].module`, которой у применителя нет: узла
// документа он не держит. Вторая проверка того же предмета разошлась бы с первой
// молча — обе отвечают одинаково на законном входе.
//
// Различие двух предметов названо, чтобы его не свели: kacho#1902 отвечает на «вправе
// ли модуль раздавать права в ЧУЖОМ домене» (не вправе), kacho#1032 — на «докуда
// достаёт ПОДСТАНОВКА в роли, которой модуль владеет» (до границы его модуля).
func roleOf(module, owner string, mr *manifest.Role, produced []domain.Rule) (domain.Role, error) {
	name := domain.RoleName(mr.ID)
	rules := domain.Rules(produced)
	compiled, cerr := domain.CompileRules(rules)
	if cerr != nil {
		werr := fmt.Errorf("%w: %s: %w", ErrRolePolicyNotCompilable, name, cerr)
		return domain.Role{}, refuse(codes.InvalidArgument, werr.Error(),
			LanePolicyNotCompilable, module, string(name), werr)
	}
	r := domain.Role{
		ID:          domain.SystemRoleID(name),
		ClusterID:   domain.ClusterSingletonID,
		Name:        name,
		Description: domain.Description(mr.Description),
		Rules:       rules,
		Permissions: compiled,
		IsSystem:    true,
		// Владелец — модуль МАНИФЕСТА, и другого источника у него нет. Отсюда
		// политика роли становится МОДУЛЬНОЙ: подстановка ресурса законна ровно
		// в пределах этого модуля, подстановка модуля — не законна вовсе.
		OwnerModule: owner,
	}
	// Набор — МОДУЛЬ ЭТОГО МАНИФЕСТА, и другого правило назвать не вправе:
	// раздача прав в чужом домене отвергается загрузчиком
	// (`manifest.ErrRoleRuleForeignModule`), а подстановку модуля не допускает
	// модульная политика роли. Значит перечень из одного имени — не сужение, а
	// точная граница представимого здесь.
	//
	// ЗДЕСЬ СТОЯЛ КАНОН — перечень, ПОРОЖДЁННЫЙ СБОРКОЙ из манифестов нашего
	// дерева (`authzmap.CatalogSeedModules()`), — с доводом «роль модуля
	// объявлена ДЕРЕВОМ, а не строкой». Довод пережил свой предмет: набор
	// модулей разомкнут (`manifest`, moduleset.go), манифест модуля оператора
	// доставку проходит, и канон отвергал бы ЕГО РОЛИ отказом «unknown module»
	// — то есть доставка грузилась бы и не применялась, а отказ приходил бы на
	// старте службы о модуле, который её же доставка только что объявила.
	if verr := r.Validate(domain.ModuleSetOf(module)); verr != nil {
		werr := fmt.Errorf("%w: %s: %w", ErrRoleRejectedByDomain, name, verr)
		return domain.Role{}, refuse(codes.InvalidArgument, werr.Error(),
			LaneRejectedByDomain, module, string(name), werr)
	}
	return r, nil
}

// namedRightRefusal — отказ полосы неполного поимённого перечня.
//
// Текст собирается из находок ИМЕННО ЭТОЙ роли: находки соседних принадлежат
// своим ролям, и приложить их сюда значило бы назвать автору починку, которая
// его роли не касается. Если находки по роли нет ни одной, отказ говорит об
// этом прямо — молчаливое «роль не произведена» без причины отправило бы
// читателя искать её перебором.
func namedRightRefusal(module, roleID string, faults []error) error {
	var own []string
	for _, f := range faults {
		var finding roleexport.Finding
		if errors.As(f, &finding) && finding.Role == roleID {
			own = append(own, finding.Detail)
		}
	}
	detail := strings.Join(own, "; ")
	if detail == "" {
		detail = fmt.Sprintf("роль %q не произведена производителем правил, и находки по ней "+
			"не названо ни одной", roleID)
	}
	werr := fmt.Errorf("%w: %s: %s", ErrNamedRightIncomplete, roleID, detail)
	return refuse(codes.InvalidArgument, werr.Error(),
		LaneNamedRightIncomplete, module, roleID, werr)
}
