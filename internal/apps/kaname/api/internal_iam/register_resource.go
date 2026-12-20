// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

// register_resource.go — RegisterResourceUseCase (внутренний прокси FGA).
//
// RegisterResource / UnregisterResource позволяют модулю, владеющему ресурсом,
// (vpc/compute/nlb) зарегистрировать или удалить кортеж иерархии владельца FGA *через
// IAM*: модуль никогда не пишет в FGA напрямую. Намерение записи кортежа
// ставится в kaname.fga_outbox в ОДНОЙ транзакции записи (атомарная запись в транзакции,
// запрет №10) и применяется асинхронно существующим исполнителем очереди
// (clients/fga_applier.go), чья идемпотентная классификация обеспечивает контракт:
//
// повторная регистрация того же кортежа → OK (already_exists → ErrAlreadyApplied)
// снятие отсутствующего кортежа → OK (cannot_delete → ErrAlreadyApplied)
//
// поэтому ни AlreadyExists, ни NotFound не выходят наружу (контракт proto).
//
// Синхронный унарный вызов по proto (RegisterResourceResponse пуст);
// гарантию повторной доставки хотя бы один раз даёт исполнитель очереди вызывающего,
// а не LRO. Кортеж берётся из запроса дословно: полезная нагрузка
// уже несёт готовые строки FGA ({subject_id, relation,
// object}), поэтому этот сценарий — общий ретранслятор кортежей владельца,
// а не составитель, знающий тип ресурса.
//
// Ретранслятор при этом НЕ доверчив (kaname#982, derive_parent.go): регистрацию
// судит закрытая политика записи модуля из живой строки каталога, а сведения
// модуля о родителе сверяются с иерархией, которую kaname выводит сам, — в
// транзакции регистрации, до первого оператора записи.
package internal_iam

import (
	"context"
	stderrors "errors"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"time"

	"github.com/PRO-Robotech/corelib/authz/proxytuple"
	corevalidate "github.com/PRO-Robotech/corelib/validate"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/authzmap"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	kanamerepo "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/service"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// relationOutboxEmitter — узкий порт записи: кортежи иерархии, которые пишет
// посредник (указатель области, родитель, владелец), в транзакции вызывающего,
// УПОРЯДОЧЕННЫЕ ВЕРСИЕЙ РЕГИСТРАЦИИ владельца. Реализация —
// *repo/kaname/pg.FGAOutboxEmitter.
//
// ВЕРСИЯ — ЧАСТЬ ПОРТА, А НЕ ОПЦИЯ (kaname#969). Без неё кортеж упорядочен меткой
// журнала, и снятие регистрации, дошедшее после повторной регистрации того же
// ключа, снимало владельца и указатель области НОВОГО объекта: метка снятия новее
// любого факта. С версией снятие v2 снимает факты не новее v2, и кортежи
// регистрации v3 остаются — тот же порядок, что у строки зеркала.
type relationOutboxEmitter interface {
	EmitOrderedWriteTx(ctx context.Context, tx service.Tx, tuples []service.RelationTuple, version time.Time) error
	EmitOrderedDeleteTx(ctx context.Context, tx service.Tx, tuples []service.RelationTuple, tombstone time.Time) error
}

// resourceMirrorEmitter — узкий порт записи
// зеркала только для вывода: UPSERT/DELETE строки kaname.resource_mirror внутри
// транзакции вызывающего (общий атомарный коммит с записью кортежа владельца, запрет №10).
// Реализация — *repo/kaname/pg.ResourceMirrorEmitter.
//
// UpsertTx сообщает ДВА уже вычисленных операторами вердикта: записалась ли строка
// вообще (защита монотонности: повторная доставка со СТАРОЙ версией обновляет
// ноль строк), и сохранила ли запись побайтово проекцию, значимую для селектора
// (повторная доставка с НОВЕЙШЕЙ версией применяется, но сам объект
// не меняется). Регистрации нужны оба вердикта: первый означает, что работы нет,
// второй — что нужная работа не может включать удаление чего-либо.
type resourceMirrorEmitter interface {
	UpsertTx(ctx context.Context, tx service.Tx, row service.ResourceMirrorRow) (applied, projectionUnchanged bool, err error)
	DeleteTx(ctx context.Context, tx service.Tx, objectType, objectID string, tombstone time.Time) (deleted bool, err error)
	// DescendantsTx и DropRegistrationTx — снятие потомков снимаемого объекта
	// (kaname#1002, см. шапку «Снятие потомков»). Часть ОБЯЗАТЕЛЬНОГО порта, а не опция:
	// «нет читателя — потомков не снимаем» и было дефектом.
	DescendantsTx(ctx context.Context, tx service.Tx, parentType, parentID string) ([]service.RegisteredDescendant, error)
	DropRegistrationTx(ctx context.Context, tx service.Tx, catalogType, modelType, objectID string) (deleted bool, version time.Time, err error)
}

// keyWithdrawal — узкий порт: снятие регистрации объекта снимает его выдачи
// (kaname#963, приёмка `unregistration-revokes-its-grants.md`). В ТОЙ ЖЕ
// транзакции, что удалила строку регистрации, отзывает выдачи, цель которых —
// только этот ключ, сужает выдачи с несколькими объектами и убирает ключ из
// `resourceNames` правил ролей. `key.Type` — точечный тип каталога, `actor` —
// проверенная личность вызывающего. Реализация —
// *access_binding.UnregisteredKeyWithdrawal.
//
// LockTx запирает выдачи и роли, называющие ЛЮБОЙ из ключей `keys`, ДО первой
// записи транзакции снятия (kaname#975): порядок родов снятия — выдачи и роли,
// строки зеркала, факты — тот же, что у прохода материализации. Ключи — родитель
// и все его потомки разом (kaname#1019): выдачи всех ключей берутся одним набором
// в порядке id, роли — следом, тоже одним набором.
type keyWithdrawal interface {
	LockTx(ctx context.Context, tx service.Tx, keys []domain.ResourceRef) error
	WithdrawTx(ctx context.Context, tx service.Tx, key domain.ResourceRef, actor string) error
}

// reconcileEventEmitter — узкий порт записи: ставит событие согласования
// в kaname.resource_reconcile_outbox в ТОЙ ЖЕ транзакции записи, что и
// UPSERT/DELETE зеркала (общий атомарный коммит, запрет №10). Работник согласования
// вычитывает события и заново оценивает каждого участника привязки, ссылающегося на изменённый
// объект (селектор + включение byName / проверка PENDING→ACTIVE). Необязателен,
// безопасен при nil: установка без работника всё равно правильно ведёт зеркало;
// периодический обход затем наверстывает отставание.
type reconcileEventEmitter interface {
	EmitTx(ctx context.Context, tx service.Tx, eventType, objectType, objectID string) error
}

// accountResolver — узкий порт чтения: получает account_id проекта
// В ТОЙ ЖЕ БАЗЕ (IAM владеет Project), чтобы заполнить parent_account_id зеркала, даже
// когда владелец (compute) передал только parent_project_id. БЕЗ межсервисного вызова:
// IAM читает собственную таблицу проектов. Необязателен, безопасен при nil: переданный
// владельцем parent_account_id используется как есть, если разрешитель не подключён.
type accountResolver interface {
	AccountForProjectTx(ctx context.Context, tx service.Tx, projectID string) (accountID string, ok bool, err error)
}

// objectReconciler — узкий порт немедленной видимости: запускает СИНХРОННУЮ материализацию
// после коммита, чтобы v_get владельца нового объекта появился ДО
// завершения операции создания у потребителя (создание→немедленный GET получает ALLOW
// без ожидания асинхронного разбора очереди согласования). Реализация — reconcile.Reconciler.
//
// Путь создания использует ДОБАВЛЯЮЩИЙ быстрый прямой проход (ReconcileObjectForward):
// он материализует ТОЛЬКО кортежи нового объекта для каждой подходящей
// привязки, БЕЗ рекомендательной блокировки привязки и полного пересчёта O(scope), поэтому N
// параллельных регистраций в одном проекте/аккаунте с общей привязкой editor/owner
// НЕ сериализуются на её блокировке (исправление пропускной способности). Событие
// resource_reconcile_outbox, записанное тем же коммитом, по-прежнему запускает ПОЛНЫЙ ReconcileObject
// асинхронного работника как страховку доставки хотя бы один раз (удаление устаревшего / аудит / обход),
// поэтому пропущенный или неудачный прямой проход в итоге сходится.
//
// Безопасен при nil, ошибка нефатальна: отсутствие работника или его ошибка не срывают Register;
// разбор очереди согласования и периодический обход остаются страховкой.
// ПРЯМОГО ПРИМЕНИТЕЛЯ УКАЗАТЕЛЯ ОБЛАСТИ ЗДЕСЬ БОЛЬШЕ НЕТ.
//
// Он существовал ради СРОКА: указатель «объект → проект» пишет только этот
// use-case, реконсайлер его не выводит, — а ярус администратора аккаунта достаёт
// объекты ЧЕРЕЗ него. Снятие, оставившее указатель в очереди, отвечало бы «доступ
// есть» целому ярусу на ресурсе, который продукт уже объявил снятым.
//
// Срок стал нулевым: строка журнала, положенная той же транзакцией, порождает
// прямой факт триггером — в момент коммита, в обе стороны. Ускорять нечего.

// residualTupleReader — узкий порт чтения: называет каждое отношение, ЕЩЁ стоящее на
// объекте, чтобы снятие довело работу до конца, а не удалило только один кортеж,
// который случайно получило.
//
// ПОЧЕМУ СНИМАЮЩАЯ СТОРОНА НЕ МОЖЕТ НАЗВАТЬ ИХ САМА. Регистрация пишет три вида
// отношений, а потребитель при удалении может назвать только одно. Указатель объект→область
// у него есть. Глаголы объекта выводятся из выдач и принадлежат
// работнику согласования. Третье отношение — собственный `owner` создателя — пишется через прокси
// при создании из личности вызывающего, и после этого НИЧТО её не хранит:
// ни строка потребителя, ни это зеркало не несут субъекта. Поэтому назвать
// этот кортеж при уничтожении ресурса может только сторона,
// владеющая хранилищем.
//
// Перекладывание на потребителя и породило дефект, который закрывает этот порт.
// Снятие записали, доставили и без ошибки отметили отправленным, а у создателя осталось
// отношение, из которого модель выводит ВСЕ ПЯТЬ глаголов: объект отвечает ALLOW
// до конца своего существования тому, кому продукт уже сообщил о его удалении.
// Такой дефект невидим утверждениям вида «мы вызвали»: на стенде
// 2026-08-04 остаток пережил доставленное снятие во всех 180 из 180 регистраций registry
// и во всех 60 из 60 регистраций repository.
type residualTupleReader interface {
	// ObjectTuples возвращает отношения, которые сейчас стоят на объекте.
	ObjectTuples(ctx context.Context, object string) ([]service.RelationTuple, error)
}

type objectReconciler interface {
	// ReconcileObjectForward — ЗАЩИЩЁННАЯ точка входа: сначала читает
	// материализованных участников объекта и при их наличии передаёт управление ПОЛНОМУ ИСКЛЮЧИТЕЛЬНОМУ
	// ReconcileObject, чья разница с удалением устаревшего отзывает уже неподходящую выдачу.
	ReconcileObjectForward(ctx context.Context, objectType, objectID string) error
	// ReconcileObjectForwardNoStale — тот же проход БЕЗ защиты, когда вызывающий
	// ДОКАЗАЛ отсутствие устаревших фактов. Здесь доказательство — собственный
	// SQL-вердикт зеркала: регистрация продвинула только source_version и не заменила ни части
	// проекции, которую читает селектор.
	ReconcileObjectForwardNoStale(ctx context.Context, objectType, objectID string) error
}

// materializationRecorder — узкий порт наблюдаемости ускорителей ПОСЛЕ КОММИТА,
// которые запускает этот сценарий (прямое согласование и прямое применение кортежа). Необязателен,
// безопасен при nil.
//
// ПОЧЕМУ ЭТО ЧАСТЬ КОНТРАКТА, А НЕ УКРАШЕНИЕ. Оба ускорителя по замыслу работают по возможности:
// за ними надёжная очередь, поэтому отказ стоит задержки, а не потери изменения.
// Именно поэтому постоянно сломанный ускоритель невидим: он пишет WARN,
// а продукт продолжает вечно работать медленнее. Счётчик И запусков,
// И исходов различает «никогда не отказывал» и «никогда не запускался», чего одна запись журнала
// не даёт (§Hardening-инвариант 8: «ноль отказов за всю жизнь контроля»
// обязано быть заметно). Метка `step` дополнительно показывает, какой путь материализации
// выбран, поэтому регрессия, молча возвращающая каждую регистрацию на
// ИСКЛЮЧИТЕЛЬНЫЙ пересчёт, видна как сдвиг между счётчиками, а не как задержка,
// которую кто-то должен заметить.
type materializationRecorder interface {
	ObserveRegisterPostCommit(step, outcome string)
}

// Шаги после коммита и их исходы, передаваемые через materializationRecorder. Это
// константы, чтобы набор меток метрики был закрыт и находился поиском с обеих сторон.
const (
	stepForwardAdditive = "forward_additive" // доказано отсутствие устаревшего → защита пропущена
	stepForwardGuarded  = "forward_guarded"  // защита сохранена → возможен переход к полному проходу
	stepRegistryRemoval = "registry_removal"
	// Двух шагов прямого применения кортежей здесь больше нет: их предметом было
	// ускорение доставки в чужое хранилище, а доставка стала тождеством коммита.
	// stepResidualRead — чтение отношений объекта при снятии, чтобы назвать то,
	// что ещё требуется убрать. Считается по той же причине, что и два шага выше:
	// его отказ может только отклонить снятие, поэтому «никогда не отказывал» и «никогда не запускался»
	// иначе выглядели бы одинаково, а именно второй случай позволил остатку
	// первоначально сохраниться незаметно.
	stepResidualRead = "residual_read"
	// stepResidualWithdraw — учитывается ОДИН РАЗ НА КОРТЕЖ, убранный сверх
	// переданного в запросе. Постоянный ноль в этом ряду означает, что путь удаления
	// перестал убирать дополнительные отношения, то есть вернулся ровно исходный дефект.
	stepResidualWithdraw = "residual_withdraw"

	outcomeOK    = "ok"
	outcomeError = "error"
)

// Поля RegisterResourceRequest / UnregisterResourceRequest, которые потребляет
// сценарий. На границе обработчика принимаем сообщения proto напрямую,
// а сюда передаём небольшую структуру значений, чтобы сценарий не зависел от транспорта.
type tupleIntent struct {
	subject  string
	relation string
	object   string
}

// splitObject разбирает объект FGA `<type>:<id>` на имя типа и непрозрачный
// идентификатор. `validateTuple` уже потребовал грамматику `<type>:<id>`,
// поэтому разрез по первому двоеточию безопасен.
//
// ПЕРЕВОДА ЗДЕСЬ БОЛЬШЕ НЕТ, и это несущее место (kacho#1990). Стоявший тут
// обратный перевод спрашивал словарь, ПОРОЖДЁННЫЙ СБОРКОЙ, и на промахе
// оставлял имя МОДЕЛИ там, где колонка названа словарём КАТАЛОГА, — то есть
// объект типа, заведённого применением манифеста в работающем процессе, в
// зеркало не попадал вовсе. Имя каталога теперь спрашивается у живой строки, в
// той же транзакции, что пишет зеркало (`catalog_type.go`).
func (t tupleIntent) splitObject() (fgaType, id string) {
	colon := strings.IndexByte(t.object, ':')
	return t.object[:colon], t.object[colon+1:]
}

// isPureGrant сообщает, открывает ли намерение объект только для анонимного
// чтения (`user:*` или `system_class:anonymous` `#v_get`), а не описывает состояние самого объекта.
//
// Такое намерение не несёт ни родительской области, ни меток: в самом
// ресурсе ничего не изменилось, но оно адресует ТОТ ЖЕ ключ, что и собственная
// регистрация ресурса. Проход через путь проекции затёр бы
// родительскую область ресурса пустой областью намерения, а при снятии
// удалил бы проекцию ещё существующего ресурса. Поэтому чистая выдача
// применяется только как публикация (см. publish).
func (t tupleIntent) isPureGrant() bool {
	return proxytuple.IsPublicReadGrant(t.subject, t.relation)
}

// publicReadPublisher — узкий порт записи ЕДИНСТВЕННОЙ чистой выдачи, допустимой прокси:
// публикации объекта для анонимного чтения (`user:*` или `system_class:anonymous` `#v_get`). Реализация —
// *repo/kaname/pg.PublicReadPublisher.
//
// ApplyTx применяет намерение владельца внутри транзакции вызывающего В ПОРЯДКЕ
// ВЕРСИЙ ВЛАДЕЛЬЦА: намерение не новее последнего применённого к объекту
// ничего не меняет и не пишет строку журнала, поэтому поздняя доставка не отменяет
// новейшую ни в одну сторону. `objectType` — имя словаря МОДЕЛИ
// (из самого кортежа), а не каталога. Нулевая `version` — доставка без маркера:
// она не доказывает порядка, поэтому снятие применяется с закрытым отказом, а публикация
// не перекрывает ничего, у чего есть версия.
//
// ПОРТ, А НЕ ЗАПИСЬ КОРТЕЖА, И ЭТО ВСЁ ИСПРАВЛЕНИЕ (kaname#107).
// Один журнал не может сказать «закрыто на v2»: удаление убирает факт, и позднее
// открытие на v1 найдёт пустое место. Публикация сохраняет эту метку удаления.
type publicReadPublisher interface {
	ApplyTx(ctx context.Context, tx service.Tx, objectType, objectID string, published bool, version time.Time) (applied bool, err error)
}

// admitsPublication сообщает, может ли объект данного типа МОДЕЛИ вообще иметь
// публикацию: ответ берётся из того же закрытого списка, который читает правило приёма
// прокси (corelib/authz/proxytuple), а не повторяется здесь.
func admitsPublication(modelType string) bool {
	for _, admitted := range proxytuple.PublicReadObjectTypes() {
		if admitted == modelType {
			return true
		}
	}
	return false
}

// RegisterResourceUseCase координирует ретрансляцию кортежей прокси FGA,
// общий коммит resource_mirror (метки и родительская область объекта владельца),
// постановку события согласования и заполнение parent_account_id.
type RegisterResourceUseCase struct {
	signedResourceDecisionsRequired bool

	resourceDecision           *resourceDecisionRoute
	resourceWithdrawalDecision *resourceDecisionRoute
	authority                  registrationAuthority
	emitter                    relationOutboxEmitter
	mirror                     resourceMirrorEmitter
	txb                        service.TxBeginner
	catalogTypes               catalogTypeReader       // ОБЯЗАТЕЛЕН, см. конструктор
	publications               publicReadPublisher     // ОБЯЗАТЕЛЕН, см. конструктор
	withdrawal                 keyWithdrawal           // ОБЯЗАТЕЛЕН, см. конструктор
	audit                      registrationAudit       // ОБЯЗАТЕЛЕН, см. конструктор
	scopes                     registrationScopeReader // ОБЯЗАТЕЛЕН, см. конструктор
	reconcile                  reconcileEventEmitter   // необязателен, безопасен при nil
	accounts                   accountResolver         // необязателен, безопасен при nil
	objRecon                   objectReconciler        // синхронно после коммита, необязателен, безопасен при nil
	residual                   residualTupleReader     // называет оставшиеся для снятия отношения, необязателен, безопасен при nil
	metrics                    materializationRecorder
	logger                     *slog.Logger
}

// NewRegisterResourceUseCase — конструктор. `mirror` записывает
// строку resource_mirror в той же транзакции записи, что и кортеж владельца.
//
// `catalogTypes` — ПАРАМЕТР, А НЕ ОПЦИЯ, и различие несущее. Необъявленный
// читатель означал бы запасной путь «переводим словарём сборки», то есть ровно
// тот дефект, ради снятия которого он заведён (kacho#1990): запасной путь
// молчалив — он даёт верный ответ на посеянных типах и неверный на заведённых
// применением, и отличить одно от другого по исходу нельзя. Обязательность
// проверяет КОМПИЛЯТОР: каждое место сборки use-case названо им поимённо, и
// забыть провязку нельзя.
//
// `publications` — ТОЖЕ ПАРАМЕТР, и по той же причине. Без него у публикации нет
// порядка: запасным путём здесь был бы голый кортеж в журнал, то есть ровно то
// состояние, в котором запоздавшая доставка открытия после закрытия возвращала бы
// анонимное чтение (kaname#107). Опция с «нет — значит голый кортеж» делала бы
// этот дефект молчаливым умолчанием.
//
// `withdrawal` — ТОЖЕ ПАРАМЕТР (kaname#963). Без него снятие регистрации
// оставляло бы выдачи и названия правил на освободившийся ключ, и повторная
// регистрация того же ключа другим владельцем наследовала бы их: опция с «нет —
// значит не отзываем» и была тем дефектом.
//
// `audit` — ТОЖЕ ПАРАМЕТР (kaname#1005). Регистрация и снятие объекта модулем
// меняют модель прав; опция с «нет — значит не пишем» оставила бы эти изменения
// вне журнала аудита молча, и кто завёл или снял объект, восстановить было бы
// нельзя.
//
// `scopes` — ТОЖЕ ПАРАМЕТР (kaname#982). Регистрация выводит родителя объекта из
// данных kaname и сверяет с ним сведения модуля; опция с «нет — значит верим
// модулю» и была признаком задачи.
func NewRegisterResourceUseCase(
	emitter relationOutboxEmitter,
	mirror resourceMirrorEmitter,
	txb service.TxBeginner,
	catalogTypes catalogTypeReader,
	publications publicReadPublisher,
	withdrawal keyWithdrawal,
	audit registrationAudit,
	scopes registrationScopeReader,
) *RegisterResourceUseCase {
	return &RegisterResourceUseCase{emitter: emitter, mirror: mirror, txb: txb, catalogTypes: catalogTypes,
		publications: publications, withdrawal: withdrawal, audit: audit, scopes: scopes}
}

// registrationAudit — узкий порт аудита регистрации объектов модулем
// (kaname#1005): вопрос «стоит ли кортеж» и строка журнала аудита — в
// транзакции изменения. Реализация — *repo/kaname/pg.RegistrationAudit.
type registrationAudit interface {
	TupleStandsTx(ctx context.Context, tx service.Tx, t service.RelationTuple) (bool, error)
	EmitTx(ctx context.Context, tx service.Tx, ev service.AuditEvent) error
}

// Виды событий аудита регистрации. Объявлены здесь: вид события — факт
// предметной области, а не деталь хранения.
const (
	AuditEventResourceRegistered   = "iam.resource_registration.registered"
	AuditEventResourceUnregistered = "iam.resource_registration.unregistered"
)

// Исход события аудита регистрации. Набор закрыт.
const (
	// auditOutcomeRegistered — регистрация изменила состояние: объект заведён,
	// перенесён или перемечен, либо лёг кортеж, которого не было.
	auditOutcomeRegistered = "registered"
	// auditOutcomeUnregistered — снятие удалило строку регистрации объекта.
	auditOutcomeUnregistered = "unregistered"
	// auditOutcomeSuperseded — надгробие старше хранимой регистрации: строка
	// регистрации осталась, сняты лишь кортежи регистрации не новее надгробия
	// (kaname#969).
	auditOutcomeSuperseded = "superseded"
)

// auditEvent — строка аудита регистрации: действие, объект, модуль-актор, исход.
//
// Актор — машинная личность модуля по подтверждённому сертификату (та, чьё право
// на запись проверили ворота обработчика), а не слово вызывающего; без неё —
// проверенная личность из контекста (путь без mTLS вне боевой посадки).
func auditEvent(ctx context.Context, eventType, outcome string, t tupleIntent, row service.ResourceMirrorRow, extra map[string]any) service.AuditEvent {
	actor, module, ok := authzguard.ModuleActor(ctx)
	if !ok {
		actor = authzguard.PrincipalUserID(ctx)
	}
	payload := map[string]any{
		"actor":    actor,
		"module":   module,
		"object":   map[string]any{"type": row.ObjectType, "id": row.ObjectID},
		"relation": t.relation,
		"subject":  t.subject,
		"outcome":  outcome,
	}
	if !row.SourceVersion.IsZero() {
		payload["source_version"] = row.SourceVersion.UTC().Format(time.RFC3339Nano)
	}
	for k, v := range extra {
		payload[k] = v
	}
	return service.AuditEvent{EventType: eventType, TenantAccountID: row.ParentAccountID, Payload: payload}
}

// WithReconcile подключает запись событий согласования: изменение зеркала
// ставит событие resource_reconcile_outbox в той же транзакции записи.
func (uc *RegisterResourceUseCase) WithReconcile(r reconcileEventEmitter) *RegisterResourceUseCase {
	uc.reconcile = r
	return uc
}

// WithAccountResolver подключает заполнение parent_account_id из той же базы.
func (uc *RegisterResourceUseCase) WithAccountResolver(a accountResolver) *RegisterResourceUseCase {
	uc.accounts = a
	return uc
}

// WithObjectReconciler подключает синхронный ReconcileObject после коммита
// (немедленная видимость). Безопасен при nil. Необязательный логгер показывает нефатальную
// ошибку согласования; разбор очереди и обход остаются страховкой.
func (uc *RegisterResourceUseCase) WithObjectReconciler(r objectReconciler, logger *slog.Logger) *RegisterResourceUseCase {
	uc.objRecon = r
	uc.logger = logger
	return uc
}

// WithResidualTupleReader подключает читателя отношений, ЕЩЁ стоящих на объекте,
// чью регистрацию снимают. Безопасен при nil: без него снимается только
// кортеж из запроса, как и до введения этого порта.
func (uc *RegisterResourceUseCase) WithResidualTupleReader(r residualTupleReader) *RegisterResourceUseCase {
	uc.residual = r
	return uc
}

// WithMetrics подключает НЕОБЯЗАТЕЛЬНЫЙ сборщик наблюдений после коммита. Безопасен при nil:
// без него ускорители всё равно запускаются и пишут журнал, но не считаются.
func (uc *RegisterResourceUseCase) WithMetrics(m materializationRecorder) *RegisterResourceUseCase {
	uc.metrics = m
	return uc
}

// observe сообщает исход одного шага после коммита, если сборщик подключён.
func (uc *RegisterResourceUseCase) observe(step string, err error) {
	if uc.metrics == nil {
		return
	}
	outcome := outcomeOK
	if err != nil {
		outcome = outcomeError
	}
	uc.metrics.ObserveRegisterPostCommit(step, outcome)
}

// Register проверяет кортеж и метки, затем выполняет UPSERT зеркала И ставит
// строку fga.tuple.write в ОДНОЙ транзакции записи (общий атомарный коммит, запрет №10).
func (uc *RegisterResourceUseCase) Register(ctx context.Context, in registerInput) error {
	if uc.authority == nil {
		return proxyWriteRefusal()
	}
	if module, err := uc.authority.Authorize(ctx); err != nil {
		return err
	} else if module == "" || strings.ContainsAny(module, "* \t\n") {
		return proxyWriteRefusal()
	}
	t, err := validateTuple(in)
	if err != nil {
		return err
	}
	labels := in.GetLabels()
	// Минимальная проверка меток владельца (дополнительная защита):
	// повторяет шаблон меток Kachō, чтобы произвольная или чрезмерная карта
	// никогда не попала в зеркало. Использует проверку corelib (шаблон ключа/значения, размер).
	if err := corevalidate.Labels("labels", labels); err != nil {
		return err
	}
	version := sourceVersion(in)
	var initialAccessLabels domain.Labels
	if values := in.GetAccessLabels(); len(values) != 0 {
		initialAccessLabels = make(domain.Labels, len(values))
		for key, value := range values {
			initialAccessLabels[domain.LabelKey(key)] = domain.LabelVal(value)
		}
		if err := initialAccessLabels.Validate(); err != nil {
			return shared.InvalidArg("access_labels", err.Error())
		}
		if t.isPureGrant() {
			return shared.InvalidArg("access_labels", "requires resource registration")
		}
		if version.IsZero() || in.GetSourceVersion().CheckValid() != nil {
			return shared.InvalidArg("source_version", "valid timestamp required for protected resource registration")
		}
	}
	fgaType, objID := t.splitObject()
	if t.isPureGrant() {
		// Только публикация: нет записи проекции и обхода привязок для запуска;
		// желаемый набор ни одной привязки не зависит от кортежа с wildcard. Повторную доставку
		// отсекает сама публикация: хранилище сравнивает версию владельца.
		return uc.publish(ctx, t, true, version)
	}
	objType, changed, projectionUnchanged, err := uc.emit(ctx, t, service.ResourceMirrorRow{
		ObjectType:      fgaType,
		ObjectID:        objID,
		ParentProjectID: in.GetParentProjectId(),
		ParentAccountID: in.GetParentAccountId(),
		ParentChain:     in.GetParentChain(),
		Labels:          labels,
		SourceVersion:   version,
	}, true, initialAccessLabels)
	if err != nil {
		return err
	}
	// ОТСЕЧКА ПОВТОРНОЙ ДОСТАВКИ. Каждый потребитель доставляет регистрацию ДВАЖДЫ:
	// синхронным вызовом после коммита и исполнителем очереди, повторяющим надёжно записанное
	// намерение хотя бы один раз. Оба несут ОДНУ монотонную линию source_version: синхронный путь
	// ставит время ПОСЛЕ коммита, а очередь повторяет версию, поставленную базой
	// ВНУТРИ транзакции записи, то есть строго раньше. Поэтому защита монотонности зеркала
	// уже узнаёт вторую доставку: та меняет ноль строк. Если ничего не изменилось,
	// то по построению нечего материализовать: доставка, ЗАПИСАВШАЯ
	// строку, уже записала кортеж владельца и событие согласования. Поэтому дорогой прямой
	// обход привязок пропускается. Прежде IAM заново выполнял всю материализацию
	// на каждом дубликате (замер: два побайтово одинаковых пакета fga_outbox по 27 строк через 6,7 мс
	// для одной созданной сети).
	//
	// Ключ здесь — ПРИМЕНЁННОЕ СОСТОЯНИЕ через МОНОТОННУЮ версию, а не содержимое очереди.
	// Устранение неотправленных дубликатов по (тип события, нагрузка) молча теряло бы
	// повторную выдачу: выдача → отзыв → выдача сворачивается в выдача → отзыв. Настоящая
	// повторная регистрация всегда несёт новую версию, а снятие полностью удаляет строку зеркала,
	// поэтому потеряться она не может. Путь отзыва намеренно НЕ
	// отсекается: потерянный отзыв оставляет лишний доступ, поэтому Unregister материализует всегда.
	//
	// ПРОИЗВОДИТЕЛИ БЕЗ ВЕРСИИ НИКОГДА НЕ ОТСЕКАЮТСЯ. Отсутствующий source_version превращается в
	// '-infinity' и проигрывает любое монотонное сравнение, поэтому запись сообщает `changed
	// = false` по причинам, НЕ связанным с повторной доставкой; отсечка подавила бы
	// НАСТОЯЩУЮ материализацию. По замеру синхронный регистратор registry версии не присылает,
	// поэтому любая регистрация после первой теряла бы быстрый путь и
	// попадала в асинхронную очередь: окно чтения своих записей расширялось бы без экономии.
	// Поэтому отсечке нужно положительное доказательство повторной доставки — сравнимая версия;
	// без него она разрешает выполнить работу (fail-open).
	if !changed && !version.IsZero() {
		return nil
	}
	// Немедленная видимость: после КОММИТА кортежа владельца, зеркала и события согласования запускаем
	// СИНХРОННУЮ ДОБАВЛЯЮЩУЮ прямую материализацию, чтобы v_get создателя для объекта
	// появился до завершения операции создания потребителя:
	// создание→немедленный GET получает ALLOW, не дожидаясь асинхронного
	// разбора очереди. Прямой путь НЕ берёт рекомендательных блокировок привязок, поэтому N параллельных
	// регистраций в одной области НЕ сериализуются (пропускная способность). Безопасен при nil, ошибка НЕФАТАЛЬНА:
	// ресурс уже надёжно зарегистрирован; ПОЛНЫЙ ReconcileObject асинхронного работника
	// из события того же коммита и периодический обход гарантируют повторную доставку,
	// поэтому ошибка прямого прохода только журналируется, а не возвращается: Register остаётся
	// успешным.
	//
	// КАКАЯ ТОЧКА ВХОДА И ПОЧЕМУ ОТСЕЧКИ ВЫШЕ НЕДОСТАТОЧНО. Отсечка узнаёт
	// только дубликат со СТАРОЙ версией. Какая доставка
	// придёт первой, не определено. Если выигрывает очередь, вызов синхронного регистратора
	// несёт НОВУЮ версию: запись применяется, отсечка пропускает, а
	// ЗАЩИЩЁННЫЙ прямой проход находит только что записанных участников и отправляет
	// объект на ПОЛНЫЙ ИСКЛЮЧИТЕЛЬНЫЙ пересчёт общей привязки всех объектов
	// аккаунта: один лишний ИСКЛЮЧИТЕЛЬНЫЙ проход на каждый объект по единственной
	// привязке, за которую спорят все объекты аккаунта.
	//
	// ЧТО ИМЕННО ПОДТВЕРЖДЕНО ЗАМЕРАМИ. Переход на полный проход реален, и правка его убирает,
	// но это не всё окно материализации: на стенде kind
	// (2026-08-04) гонка воспроизводилась только модульно, поскольку СИНХРОННАЯ
	// доставка всегда выигрывала. На 367 регистрациях `forward_additive` сработал НОЛЬ
	// раз, ветка не выполнялась, и окно до/после совпадало в пределах
	// шума между запусками. Там же окно, ПРЕВЫСИВШЕЕ бюджет клиента,
	// возникло в другом месте: при параллелизме синхронный прямой проход
	// отменяется по сроку вызова (`context canceled`), материализация
	// переходит к очереди, и невидимыми оставались именно отменённые
	// объекты. Эту составляющую правка НЕ устраняет. Счётчик шага ниже
	// показывает выполненный путь наблюдением, а не догадкой: именно так удалось
	// установить всё описанное выше.
	//
	// `projectionUnchanged` — собственный SQL-вердикт зеркала о том, что запись продвинула только
	// source_version: родительская область и метки — всё читаемое селектором — были
	// уже побайтово одинаковы. Ничто материализованное прежним проходом из этих фактов
	// не могло устареть, поэтому проходу с удалением устаревшего нечего делать,
	// и регистрация остаётся добавляющей. Это НЕ слово вызывающего: IAM выводит вердикт
	// из уже удерживаемой строки, поэтому потребитель не может попросить пропустить защиту.
	//
	// Регистрация, ЗАМЕНИВШАЯ проекцию (метка выключена, сменился
	// родитель), сохраняет защищённую точку входа: именно ради отзыва при обновлении
	// и существует защита.
	uc.syncReconcile(ctx, objType, objID, projectionUnchanged)
	return nil
}

// syncReconcile запускает необязательную прямую материализацию после коммита. `noStale` выбирает
// вход БЕЗ защиты удаления устаревшего и допустим только когда IAM сам
// установил, что ничто материализованное на объекте не могло устареть (см. Register).
// Безопасен при nil; ошибка нефатальна, журналируется при наличии логгера и считается
// при наличии сборщика: асинхронный полный ReconcileObject обеспечивает сходимость.
// Бюджет пост-коммитного прохода. Отвязка снимает ОТМЕНУ вызывающего, но не время:
// повисший на блокировке проход иначе держал бы горутину всю жизнь процесса
// (§«Per-call deadline на КАЖДОМ внешнем вызове»). Щедро относительно
// здорового прохода (миллисекунды — низкие секунды) и конечно; исчерпание бюджета —
// не потеря данных, дренаж и реконсайлер сходятся к тому же состоянию.
const postCommitForwardBudget = 30 * time.Second

func (uc *RegisterResourceUseCase) syncReconcile(ctx context.Context, objType, objID string, noStale bool) {
	if uc.objRecon == nil {
		return
	}

	// ПОЧЕМУ КОНТЕКСТ ОТВЯЗЫВАЕТСЯ ОТ ОТМЕНЫ ВЫЗЫВАЮЩЕГО.
	//
	// Этот проход исполняется ПОСЛЕ коммита writer-tx, и вызывающему он уже не нужен:
	// его ответ не зависит от исхода: отказ здесь нефатален по замыслу (VBC-15).
	// Но контекст запроса несёт per-call deadline кросс-сервисного регистратора
	// (services/<svc>/internal/clients/iam_sync_registrar.go, 5 с), и его истечение
	// отменяло не ответ, а САМУ МАТЕРИАЛИЗАЦИЮ: под конкуренцией замер дал 121 отказ
	// с `context canceled`, и невидимыми оставались ровно отменённые объекты —
	// создатель не видел свой свежий ресурс до асинхронного дренажа (p95 окна 82.6 с
	// при клиентском бюджете чтения-своих-записей 12.5 с).
	//
	// Отвязка законна ровно потому же, почему законна отвязка в shared/postcommit.go:
	// проход — УСКОРИТЕЛЬ, а не источник истины. Всё, что он материализует, уже
	// закоммичено в writer-tx выше (owner-tuple, строка зеркала, событие реконсайла),
	// поэтому пропущенный, упавший или убитый проход сходится через дренаж и
	// реконсайлер. Отвязка меняет, КОГДА работа наблюдается, а не ВЫПОЛНЯЕТСЯ ли она.
	//
	// Это НЕ барьер на видимость (ban #9): `Operation.done` у вызывающего по-прежнему
	// не ждёт материализации, а Register остаётся нефатальным к отказу прохода.
	//
	// Значения контекста (trace / request-id / slog-handler) сохраняются — иначе проход
	// потерял бы наблюдаемость ровно там, где она и нужна для разбора.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), postCommitForwardBudget)
	defer cancel()
	step := stepForwardGuarded
	var err error
	if noStale {
		step = stepForwardAdditive
		err = uc.objRecon.ReconcileObjectForwardNoStale(ctx, objType, objID)
	} else {
		err = uc.objRecon.ReconcileObjectForward(ctx, objType, objID)
	}
	uc.observe(step, err)
	if err != nil && uc.logger != nil {
		uc.logger.WarnContext(ctx, "register resource: post-commit forward reconcile failed (drain/sweep will retry)",
			slog.String("object_type", objType), slog.String("object_id", objID),
			slog.String("step", step), slog.Any("err", err))
	}
}

func (uc *RegisterResourceUseCase) syncRegistryRemoval(ctx context.Context, objectType, objectID string) {
	if uc.objRecon == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), postCommitForwardBudget)
	defer cancel()
	err := shared.ErrRegistryRemovalReconcilerAbsent
	if removal, ok := uc.objRecon.(shared.RegistryRemovalReconciler); ok {
		err = removal.ReconcileRegistryRemoval(ctx, objectType, objectID)
	}
	uc.observe(stepRegistryRemoval, err)
	if err != nil && uc.logger != nil {
		uc.logger.WarnContext(ctx, "unregister resource: post-commit Registry removal reconcile failed",
			slog.String("object_type", objectType), slog.String("object_id", objectID), slog.Any("err", err))
	}
}

// sourceVersion извлекает поставленную владельцем монотонную версию из запроса.
// Пустой или нулевой proto Timestamp → нулевой time.Time, который запись
// зеркала нормализует в '-infinity' (старый производитель, применяется безусловно).
func sourceVersion(in versionedInput) time.Time {
	ts := in.GetSourceVersion()
	if ts == nil {
		return time.Time{}
	}
	return ts.AsTime()
}

// Unregister проверяет кортеж, затем удаляет строку зеркала И ставит
// строку fga.tuple.delete в ОДНОЙ транзакции записи (симметрия). Метки и родитель
// из Unregister игнорируются: строка удаляется по первичному ключу (type,id).
func (uc *RegisterResourceUseCase) Unregister(ctx context.Context, in unregisterInput) error {
	if uc.authority == nil {
		return proxyWriteRefusal()
	}
	if module, err := uc.authority.Authorize(ctx); err != nil {
		return err
	} else if module == "" || strings.ContainsAny(module, "* \t\n") {
		return proxyWriteRefusal()
	}
	t, err := validateTuple(in)
	if err != nil {
		return err
	}
	if t.isPureGrant() {
		// Снятие публичной выдачи удаляет кортеж с wildcard. Сам ресурс
		// не затрагивается, и его проекция должна сохраниться.
		return uc.publish(ctx, t, false, sourceVersion(in))
	}
	fgaType, objID := t.splitObject()
	// С ОБЪЕКТОМ УХОДЯТ ВСЕ ОТНОШЕНИЯ, КОТОРЫЕ ЭТОТ ПРОКСИ МОГ НА НЁМ ЗАПИСАТЬ.
	//
	// Снятие кортежа иерархии означает не «убрать ребро», а «этого объекта
	// больше нет». Запрос называет одно ребро, поскольку только его потребитель
	// и знает; остальное, прежде всего `owner` создателя, писалось из личности,
	// которую никто не сохранил, поэтому назвать её может лишь сторона с хранилищем. Чтение
	// здесь превращает лишь ДОСТАВЛЕННОЕ снятие в снятие, которое
	// подействовало. Читаем ДО транзакции: это внешний вызов, нельзя удерживать
	// соединение базы во время его выполнения.
	var residual []service.RelationTuple
	signed := uc.resourceDecisionFor(kanamerepo.ResourceDecisionUnregister, false) != nil
	if !signed {
		residual, err = uc.residualTuples(ctx, t)
		if err != nil {
			return err
		}
	}
	// В final runner остатки входят в RR-подготовку той же lease, а не являются
	// отдельным pool-backed наблюдением до полной транзакционной попытки.
	// SourceVersion несёт версию метки снятия: DELETE зеркала
	// выполняется, только если она >= сохранённой регистрации (перестановка Delete после Update
	// не может стереть более свежую строку).
	//
	// Путь отзыва НИКОГДА не отсекается по признаку «изменилось ли зеркало»: потерянный отзыв
	// оставляет лишний доступ, поэтому удаление кортежа и событие согласования ставятся
	// безусловно (закрытый отказ). Экономим стоимость производителя только на пути выдачи,
	// где отсутствие изменений доказуемо означает повтор уже сделанной работы.
	objType, _, _, err := uc.emit(ctx, t, service.ResourceMirrorRow{
		ObjectType:    fgaType,
		ObjectID:      objID,
		SourceVersion: sourceVersion(in),
	}, false, nil, residual...)
	if err != nil {
		return err
	}
	if shared.IsRegistryRemovalType(objType) {
		// Changed can also mean that a stale withdrawal retired older tuples.
		// The removal pass checks the current mirror under the GLOBAL writer.
		uc.syncRegistryRemoval(ctx, objType, objID)
		return nil
	}
	if signed {
		// The signed transaction folds the lost member claims before commit.
		// Its durable event uses the exact absent-coordinate removal route.
		return nil
	}
	// СИММЕТРИЯ С Register. Регистрация запускает материализацию в процессе сразу
	// после коммита; снятие прежде полностью передавало материализацию
	// очереди согласования. Получался продукт, быстрый при выдаче и медленный при отзыве:
	// глаголы объекта появлялись внутри запроса создания и продолжали
	// отвечать ALLOW намного позже того, как сам ресурс отвечал 404 (по замеру
	// на стенде — двенадцать секунд, ограниченных только глубиной очереди, а не тем,
	// что вызывающий мог наблюдать или дождаться).
	//
	// Прямая точка входа верна и здесь, несмотря на имя добавляющего
	// быстрого пути: защита удаления устаревшего направляет объект с УЖЕ материализованными
	// участниками на ПОЛНЫЙ проход, а строка зеркала удалена транзакцией выше, поэтому
	// проход выводит пустой желаемый набор и снимает кортежи объекта — именно
	// это и есть снятие. Событие того же коммита остаётся страховкой повторной доставки,
	// поэтому отказ здесь возвращает прежнюю задержку, а не теряет отзыв.
	//
	// Защита здесь НИКОГДА не снимается (noStale = false): это механизм,
	// а не осторожность. Удаление И ЕСТЬ разница с удалением устаревшего; добавляющий проход
	// не снял бы вообще ничего.
	uc.syncReconcile(ctx, objType, objID, false)
	return nil
}

// residualTuples называет всё, что удаление должно убрать ПОМИМО кортежа из
// запроса: каждое ещё стоящее на объекте отношение, которое этот прокси
// имеет право писать. Набор здесь не повторяется, а запрашивается у декларации
// (corelib/authz/proxytuple.IsProxyWritable), поэтому изменение набора не оставляет остатка
// за комментарием со старым перечнем. Возвращает nil для снятия чистой выдачи
// и при отсутствии подключённого читателя.
//
// ПОЧЕМУ НАБОР — ИМЕННО ДОСТУПНЫЙ ДЛЯ ЗАПИСИ ПРОКСИ, А НЕ «ВСЁ НА ОБЪЕКТЕ».
// Глаголы объекта удалять НЕ нам: они выводятся из выдач, а снимает их
// проход удаления устаревшего работника, уже запускаемый отсюда.
// Удаление здесь состязалось бы с ним и, хуже того, создало бы второе место
// решения одного вопроса. Записываемый прокси набор — ровно дополнение:
// отношения, за которые после исчезновения объекта больше никто не отвечает.
// Именованные указатели добавляются отдельно в транзакции по надёжно сохранённому происхождению, а
// не расширением IsProxyWritable и не по текущему каталогу.
//
// ПОЧЕМУ ОТКАЗ ЧТЕНИЯ — ОШИБКА, А НЕ ПОВОД ПОЖАТЬ ПЛЕЧАМИ. Молчаливый пропуск вернул бы
// исходный дефект навсегда И незаметно: вызывающий услышал бы,
// что снятие успешно, при сохранившемся доступе. Намерение снятия надёжно записано
// в очереди потребителя, повтор у исполнителя ничего не меняет, поэтому отказ здесь стоит
// только повторной доставки (§Hardening-инвариант 8: контроль,
// деградирующий при отказе, обязан отличать краткий сбой от постоянной неверной настройки;
// здесь мы вообще не принимаем риск, поскольку отказ оставляет постоянный лишний доступ).
func (uc *RegisterResourceUseCase) residualTuples(ctx context.Context, t tupleIntent) ([]service.RelationTuple, error) {
	if uc.residual == nil {
		return nil, nil
	}
	standing, err := uc.residual.ObjectTuples(ctx, t.object)
	uc.observe(stepResidualRead, err)
	if err != nil {
		// Повтор допустим, текст непрозрачен: очередь потребителя повторит то же намерение.
		// Никогда не возвращаем транспортный текст хранилища: он раскрывает адрес и его идентификатор.
		return nil, iamerr.Wrapf(iamerr.ErrUnavailable, "authz backend unavailable")
	}
	var out []service.RelationTuple
	for _, have := range proxyOwned(standing) {
		if have.Relation == t.relation && have.User == t.subject {
			continue // этот кортеж уже есть в запросе
		}
		out = append(out, have)
	}
	for range out {
		uc.observe(stepResidualWithdraw, nil)
	}
	return out, nil
}

// proxyOwned — из отношений, стоящих на объекте, те, что вправе снять снятие его
// регистрации: записанные этим посредником, кроме публикации (её снимает свой путь
// в порядке версий владельца). Одно правило на снимаемый объект и на его потомков
// (kaname#1002): второе изложение разошлось бы с первым молча.
func proxyOwned(standing []service.RelationTuple) []service.RelationTuple {
	var out []service.RelationTuple
	for _, have := range standing {
		// ХРАНИМАЯ публикация узнаётся по хранимой паре, а не по входному слову
		// соседа: после переезда на системные классы (kaname#829, разбор CE-08)
		// факт несёт `system_class:anonymous`, и предикаты входного слова ниже его
		// не узнали бы, отнеся к «не нашим» по совпадению. Снимается она своим
		// путём, в порядке версий владельца.
		if domain.IsStoredPublication(have.User, have.Relation) {
			continue
		}
		if !proxytuple.IsProxyWritable(have.User, have.Relation) {
			continue // удалять не нам — см. residualTuples
		}
		if proxytuple.IsPublicReadGrant(have.User, have.Relation) {
			// Публикация снимается собственным путём в порядке версий владельца (см.
			// emit): голое удаление строки глагола не несёт версии владельца,
			// и проекция вообще не сворачивает такую строку.
			continue
		}
		out = append(out, have)
	}
	return out
}

// tupleInput — минимальная общая форма обоих RPC, не зависящая от транспорта.
// Её реализуют запросы proto Register/Unregister (обработчик адаптирует их).
type tupleInput interface {
	GetSubjectId() string
	GetRelation() string
	GetObject() string
}

// versionedInput — несёт поставленную владельцем монотонную source_version
// (регистрация: версия состояния; снятие: версия метки удаления). Оба запроса proto
// реализуют этот интерфейс.
type versionedInput interface {
	GetSourceVersion() *timestamppb.Timestamp
}

// registerInput — Register дополнительно потребляет поля зеркала (метки и
// родительская область) и source_version. Реализация —
// *iamv1.RegisterResourceRequest.
type registerInput interface {
	tupleInput
	versionedInput
	GetLabels() map[string]string
	GetAccessLabels() map[string]string
	GetParentProjectId() string
	GetParentAccountId() string
	// GetParentChain — цепь предков произвольной формы. Пусто у вызывающего,
	// который её не шлёт; тогда предки читаются из двух полей выше, как раньше.
	GetParentChain() []string
}

// unregisterInput — Unregister потребляет кортеж и source_version метки удаления.
// Реализация — *iamv1.UnregisterResourceRequest.
type unregisterInput interface {
	tupleInput
	versionedInput
}

func validateTuple(in tupleInput) (tupleIntent, error) {
	subject := strings.TrimSpace(in.GetSubjectId())
	relation := strings.TrimSpace(in.GetRelation())
	object := strings.TrimSpace(in.GetObject())

	if subject == "" {
		return tupleIntent{}, shared.InvalidArg("subject_id", "required")
	}
	if relation == "" {
		return tupleIntent{}, shared.InvalidArg("relation", "required")
	}
	if object == "" {
		return tupleIntent{}, shared.InvalidArg("object", "required")
	}
	// Грамматика объекта/субъекта FGA: `<type>:<id>`, без пробелов и `#`
	// (последний разделяет наборы пользователей и исказил бы кортеж).
	if err := validateRelationString("subject_id", subject); err != nil {
		return tupleIntent{}, err
	}
	if err := validateRelationString("object", object); err != nil {
		return tupleIntent{}, err
	}
	if strings.ContainsAny(relation, " \t\n#:") {
		return tupleIntent{}, shared.InvalidArg("relation", "invalid relation")
	}
	return tupleIntent{subject: subject, relation: relation, object: object}, nil
}

// validateRelationString требует форму FGA `<type>:<id>`: ровно одно ':',
// непустые тип и идентификатор, без пробелов и '#'.
func validateRelationString(field, v string) error {
	if strings.ContainsAny(v, " \t\n#") {
		return shared.InvalidArg(field, "invalid "+field)
	}
	colon := strings.IndexByte(v, ':')
	if colon <= 0 || colon == len(v)-1 {
		return shared.InvalidArg(field, "invalid "+field)
	}
	// Ровно одно ':': второе двоеточие отвергается. objectType() делит по
	// ПЕРВОМУ двоеточию, поэтому два двоеточия заставили бы ключ resource_mirror /
	// reconcile-outbox ("a:b" из "type:a:b") разойтись с дословной строкой объекта FGA
	// ("type:a:b"), и тогда строка зеркала и кортеж
	// ссылались бы на разные объекты.
	if strings.IndexByte(v[colon+1:], ':') >= 0 {
		return shared.InvalidArg(field, "invalid "+field)
	}
	return nil
}

// publish применяет намерение владельца об анонимном чтении ОДНОГО объекта — чистую
// выдачу (`user:*` или `system_class:anonymous` `#v_get`) — в своей транзакции записи через порт публикации.
//
// ЧТО ДЕЛАЕТ. Хранилище публикаций сравнивает версию намерения с последней
// применённой к объекту и применяет только строго новую; применённое
// намерение ставит строку журнала, из которой проекция складывает или удаляет
// прямой факт тем же коммитом. Устаревшая или повторная доставка ничего не меняет
// и ничего не ставит, и это успешный вызов, а не отказ: контракт прокси
// идемпотентен, поэтому потребитель, повторяющий уже перекрытое намерение,
// должен получить OK, а не ошибку для бесконечных повторов.
//
// ПОЧЕМУ ВЕРСИЯ ВЛАДЕЛЬЦА, А НЕ ЧАСЫ ЗДЕСЬ. Производитель доставляет каждую
// публикацию ДВАЖДЫ: синхронно после коммита и через надёжную очередь,
// оба раза с одной версией своей транзакции записи; снятие идёт
// только через очередь. Поэтому сервис видит намерения одного объекта в любом порядке
// и с повторами. Только версия владельца определяет новейшее; чтение часов
// здесь упорядочило бы доставки, а не намерения, и позднее синхронное открытие после
// закрытия снова открыло бы частный объект.
//
// ПРЯМОЙ ФАКТ ЗДЕСЬ НАМЕРЕННО НЕ ПИШЕТСЯ. Схема складывает его из строки журнала
// одинаково для каждого производителя; второй писатель здесь создал бы второе
// место об одном предмете.
func (uc *RegisterResourceUseCase) publish(ctx context.Context, t tupleIntent, published bool, version time.Time) error {
	action := kanamerepo.ResourceDecisionUnpublish
	if published {
		action = kanamerepo.ResourceDecisionPublish
	}
	if decision := uc.resourceDecisionFor(action, false); decision != nil {
		typ, id := t.splitObject()
		_, err := decision.run(ctx, kanamerepo.ResourceDecisionIntent{Action: action,
			Tuple:  service.RelationTuple{User: t.subject, Relation: t.relation, Object: t.object},
			Mirror: service.ResourceMirrorRow{ObjectType: typ, ObjectID: id, SourceVersion: version}})
		return err
	}
	module, err := uc.authorizeIntent(ctx, t)
	if err != nil {
		return err
	}
	tx, err := uc.txb.Begin(ctx)
	if err != nil {
		// Тот же непрозрачный контракт без утечки, что у emit: повторяемый Unavailable.
		return iamerr.Wrapf(iamerr.ErrUnavailable, "iam datastore unavailable")
	}
	defer func() { _ = tx.Rollback(ctx) }() // ничего не делает после Commit

	catalogType, err := uc.authorizeCatalogType(ctx, tx, module, t)
	if err != nil {
		return err
	}
	hs, err := uc.savedAuthorityScopes(ctx, tx, t)
	if err != nil {
		return err
	}
	if err := uc.authorizeScopes(ctx, hs); err != nil {
		return err
	}
	objType, objID := t.splitObject()
	applied, err := uc.publications.ApplyTx(ctx, tx, objType, objID, published, version)
	if err != nil {
		return fmt.Errorf("apply public-read publication: %w", err)
	}
	if applied && published {
		canonical := tupleIntent{subject: domain.PublicationSubject, relation: domain.PublicationRelation, object: t.object}
		if err := uc.saveProducerReceipt(ctx, tx, domain.PublicationReceipt, module, catalogType, canonical, hs, version); err != nil {
			return err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return iamerr.Wrapf(iamerr.ErrUnavailable, "iam datastore unavailable")
	}
	return nil
}

// emit записывает кортеж владельца в fga_outbox И выполняет UPSERT/DELETE resource_mirror
// в ОДНОЙ транзакции записи: оба изменения вместе коммитятся или откатываются (общий
// атомарный коммит, запрет №10). write=true → регистрация (UPSERT + tuple.write);
// write=false → снятие (DELETE + tuple.delete).
// Возвращает, ИЗМЕНИЛ ли оператор зеркала строку. На пути регистрации
// false означает, что защита монотонности отвергла не новую запись — повторную доставку
// уже применённой регистрации; вместе с ней ПРОПУСКАЮТСЯ постановки
// кортежа владельца и события согласования: их уже выполнила доставка, записавшая строку.
// Путь снятия ставит их всегда: потерянный отзыв оставляет лишний доступ, поэтому его
// флаг только информационный.
// `row.ObjectType` приходит сюда именем словаря МОДЕЛИ — тем, что стояло в
// кортеже, — и переводится в имя словаря КАТАЛОГА ВНУТРИ транзакции, до первого
// обращения к зеркалу. Переведённое имя возвращается вызывающему: пост-коммитный
// проход материализации адресует ТОТ ЖЕ объект, что легло в зеркало, и второй
// перевод у него разошёлся бы с первым молча.
// Новый потомок может закоммититься между первой переписью и удалением зеркала.
// Его замки выдач идут ДО всех замков зеркала/фактов (kaname#975). Всю
// транзакцию начинаем заново с расширенным планом замков; подсказки не разрешают удалять объект.
const unregisterClosureAttempts = 8

type descendantClosureExpanded struct {
	keys []domain.ResourceRef
}

func (*descendantClosureExpanded) Error() string { return "unregistration descendant closure expanded" }

func (uc *RegisterResourceUseCase) emit(ctx context.Context, t tupleIntent, row service.ResourceMirrorRow, write bool, initialAccessLabels domain.Labels, extra ...service.RelationTuple) (string, bool, bool, error) {
	if len(initialAccessLabels) != 0 && (!write || !uc.CanRegisterInitialAccessLabels()) {
		return "", false, false, iamerr.Wrapf(iamerr.ErrFailedPrecondition, "Protected accessLabels writer unavailable")
	}
	action := kanamerepo.ResourceDecisionUnregister
	if write {
		action = kanamerepo.ResourceDecisionRegister
	}
	if decision := uc.resourceDecisionFor(action, false); decision != nil {
		result, err := decision.run(ctx, kanamerepo.ResourceDecisionIntent{Action: action,
			Tuple:  service.RelationTuple{User: t.subject, Relation: t.relation, Object: t.object},
			Mirror: row, InitialAccessLabels: initialAccessLabels})
		return result.CatalogType, result.Changed, result.ProjectionUnchanged, err
	}
	hints := make(map[domain.ResourceRef]struct{})
	for attempt := 0; attempt < unregisterClosureAttempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return "", false, false, err
		}
		objectType, changed, unchanged, err := uc.emitAttempt(ctx, t, row, write, hints, extra...)
		var expanded *descendantClosureExpanded
		if !stderrors.As(err, &expanded) {
			// Включая отказы коммита: их исход может быть неоднозначным. Они
			// никогда не входят в этот внутренний протокол повторов до коммита.
			return objectType, changed, unchanged, err
		}
		for _, key := range expanded.keys {
			hints[key] = struct{}{}
		}
	}
	return "", false, false, iamerr.Wrapf(iamerr.ErrUnavailable, "iam datastore unavailable")
}

func (uc *RegisterResourceUseCase) emitAttempt(ctx context.Context, t tupleIntent, row service.ResourceMirrorRow, write bool, hints map[domain.ResourceRef]struct{}, extra ...service.RelationTuple) (objectType string, changed bool, projectionUnchanged bool, err error) {
	module, err := uc.authorizeIntent(ctx, t)
	if err != nil {
		return "", false, false, err
	}
	tx, err := uc.txb.Begin(ctx)
	if err != nil {
		// Недоступность хранилища при получении соединения → повторяемый Unavailable:
		// обработчик переводит ErrUnavailable → codes.Unavailable, затем исполнитель
		// транзакционной очереди вызывающего доставляет повторно. Текст фиксированный и непрозрачный:
		// никогда не раскрываем сырой текст драйвера pgx (host/port/user/db).
		return "", false, false, iamerr.Wrapf(iamerr.ErrUnavailable, "iam datastore unavailable")
	}
	defer func() {
		// Освобождаем брошенную попытку, даже если её запрос отменён.
		rollbackCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		rollbackErr := tx.Rollback(rollbackCtx)
		if stderrors.Is(err, kanamerepo.ErrIoriRegistrationRetired) {
			if rollbackErr == nil {
				err = iamerr.Wrapf(iamerr.ErrFailedPrecondition, "%s", kanamerepo.ErrIoriRegistrationRetired)
			} else {
				err = iamerr.Wrapf(iamerr.ErrInternal, "resource registration rollback failed")
			}
			return
		}
		var expanded *descendantClosureExpanded
		if rollbackErr != nil && stderrors.As(err, &expanded) {
			// Следующая транзакция не начинается до подтверждения отката. Не раскрываем
			// ошибку драйвера (учётные данные/адреса) и не сохраняем маркер повтора.
			err = iamerr.Wrapf(iamerr.ErrUnavailable, "iam datastore unavailable")
		}
	}()

	// Имя типа КАТАЛОГА — у живой строки, в этом же снимке (kacho#1990). На пути
	// регистрации та же строка несёт политику записи модуля, и регистрацию судят
	// политика и вывод родителя ДО первого оператора записи (kaname#982):
	// отказ откатывает транзакцию, и ничего не записано. Отказ возвращается
	// необёрнутым — его вид узнаёт переводчик.
	var hierarchy domain.ParentHierarchy
	var canonical []domain.ContainerScope
	if write {
		admission, aerr := uc.admitRegistration(ctx, tx, module, t, row)
		if aerr != nil {
			return "", false, false, aerr
		}
		if err := uc.authorizeScopes(ctx, admission.authorities); err != nil {
			modelType, _ := t.splitObject()
			return "", false, false, uc.preferProjectBindingRefusal(ctx, tx, t, modelType, row, err)
		}
		row.ObjectType = admission.catalogType
		canonical = admission.authorities
		// Полный H уже проверен admission: сохраняем его для аудита успешной
		// регистрации, не пересчитывая через legacy helper снятия/отказа.
		hierarchy = admission.hierarchies[0]
	} else {
		if row.ObjectType, err = uc.authorizeCatalogType(ctx, tx, module, t); err != nil {
			return "", false, false, err
		}
		canonical, err = uc.savedAuthorityScopes(ctx, tx, t)
		if err != nil {
			return "", false, false, err
		}
		if err := uc.authorizeScopes(ctx, canonical); err != nil {
			return "", false, false, err
		}
	}
	if !write {
		// Сохранённый авторитет определяет аккаунты, а не фактически стоящего родителя.
		// Определяем родителя для аудита один раз до удаления фактов указателя.
		hierarchy, err = uc.registrationHierarchy(ctx, tx, t, false)
		if err != nil {
			return "", false, false, err
		}
	}
	var ownedPointers []service.RelationTuple
	if !write {
		ownedPointers, err = uc.registrationPointers(ctx, tx, row.ObjectType, t.object)
		if err != nil {
			return "", false, false, err
		}
		if !legacyRegistrationRelation(t.relation) && !containsRegistrationTuple(ownedPointers, service.RelationTuple{User: t.subject, Relation: t.relation, Object: t.object}) {
			return "", false, false, proxyWriteRefusal()
		}
	}
	objectType = row.ObjectType
	auditFields := hierarchyAuditFields(hierarchy)

	// Кортеж запроса плюс всё, что, по доказательству вызывающего, должно уйти
	// вместе с ним (см. residualTuples): одна атомарная постановка, чтобы снятие не могло
	// закоммитить лишь половину собственного удаления.
	tuples := append([]service.RelationTuple{{User: t.subject, Relation: t.relation, Object: t.object}}, extra...)
	changed = true
	if write {
		// Повторно используем допуск: ни аудит, ни заполнение не разрешают проект заново.
		if row.ParentAccountID == "" && row.ParentProjectID != "" {
			row.ParentAccountID = hierarchy.AccountID
		}
		// АУДИТ НАЗЫВАЕТ ИЗМЕНЕНИЕ, А НЕ ДОСТАВКУ (kaname#1005). Стоит ли кортеж
		// запроса — спрашивается ДО записи: свёртка журнала кладёт факт в конце
		// оператора записи, и вопрос после него ответил бы «стоит» всегда.
		stood, serr := uc.audit.TupleStandsTx(ctx, tx, tuples[0])
		if serr != nil {
			return "", false, false, fmt.Errorf("audit: read standing tuple: %w", serr)
		}
		// UPSERT зеркала выполняется ПЕРВЫМ, чтобы вердикт монотонности мог отсечь две
		// постановки ниже. В остальном порядок внутри транзакции неважен: все три
		// оператора по-прежнему коммитятся или откатываются вместе (запрет №10).
		if changed, projectionUnchanged, err = uc.mirror.UpsertTx(ctx, tx, row); err != nil {
			// Тип без живой строки каталога — это ОТКАЗ ВХОДУ, а не сбой записи.
			// Он выносится сюда до обёртки: обёртка «upsert resource mirror» —
			// внутреннее имя шага, и, доехав до провода, она сказала бы
			// вызывающему про наше устройство вместо того, что чинить.
			//
			// Полоса называет ПОЛЕ (`object`) отдельным элементом отказа, а не
			// прозой: вызывающий машинно узнаёт, какой из трёх элементов кортежа
			// негоден. Чей это тип — вопрос другой полосы, и на неё отвечает
			// правило приёма отказом по правам, без причины.
			if stderrors.Is(err, iamerr.ErrUnknownResourceType) {
				return "", false, false, shared.InvalidArg("object", iamerr.StripSentinel(err))
			}
			// Отказ привязки объекта к проекту (kaname#983, Р4) — тоже отказ входу:
			// его держит база на записи зеркала и цепи, а ответ называет объект
			// запроса и не называет проект привязки.
			if stderrors.Is(err, iamerr.ErrObjectBoundToOtherProject) {
				modelType, objID := t.splitObject()
				return "", false, false, iamerr.ObjectBoundToOtherProject(t.object, modelType, objID)
			}
			return "", false, false, fmt.Errorf("upsert resource mirror: %w", err)
		}
		if !changed && row.SourceVersion.IsZero() && t.relation != "owner" {
			if err := uc.checkUnversionedPointer(ctx, tx, t, canonical); err != nil {
				return "", false, false, err
			}
		}
		if changed {
			saved, ok := uc.scopes.(savedRegistrationScopeReader)
			if !ok {
				return "", false, false, proxyWriteRefusal()
			}
			modelType, id := t.splitObject()
			if err := saved.SaveRegistrationScopesTx(ctx, tx, modelType, id, canonical); err != nil {
				return "", false, false, err
			}
		}
		// Вердикт зеркала — СЫРЫМ, до поправки на производителя без версии ниже: та
		// поправка о материализации, а не о том, изменилось ли что-то.
		projectionReplaced := changed && !projectionUnchanged
		// Производитель БЕЗ ВЕРСИИ ('-infinity') проигрывает любое монотонное сравнение, поэтому его
		// `changed = false` ничего не доказывает о повторной доставке: считаем изменение состоявшимся,
		// чтобы не подавить настоящую регистрацию (см. отсечку в Register). По той же
		// причине он ничего не доказывает об устаревании: это доказало бы продвижение только версии,
		// условие которого здесь никогда не выполняется, поэтому защита сохраняется.
		if row.SourceVersion.IsZero() {
			changed = true
			projectionUnchanged = false
		}
		if projectionReplaced {
			if err := uc.invalidateRegistrationReceipts(ctx, tx, t.object, row.SourceVersion, "projection_replaced"); err != nil {
				return "", false, false, err
			}
		}
		if changed && t.relation == "owner" {
			if err := uc.saveProducerReceipt(ctx, tx, domain.RegistrationOwnerReceipt, module, row.ObjectType, t, canonical, row.SourceVersion); err != nil {
				return "", false, false, err
			}
		}
		if changed && !legacyRegistrationRelation(t.relation) {
			owned, ok := uc.scopes.(registrationPointerStore)
			if !ok {
				return "", false, false, proxyWriteRefusal()
			}
			owner, _ := catalogModule(row.ObjectType)
			applied, err := owned.SaveRegistrationPointerTx(ctx, tx, owner, tuples[0], row.SourceVersion)
			if err != nil {
				return "", false, false, err
			}
			if !applied {
				return "", false, false, proxyWriteRefusal()
			}
		}
		if changed {
			if err = uc.emitter.EmitOrderedWriteTx(ctx, tx, tuples, row.SourceVersion); err != nil {
				return "", false, false, fmt.Errorf("emit fga outbox: %w", err)
			}
		}
		// Событие — когда регистрация изменила состояние: строка зеркала записана и
		// её проекция (область, метки, цепь) сменилась, либо записан кортеж, которого
		// не было. Повтор той же регистрации, вторая доставка той же проекции и
		// запоздалая старая версия события не пишут.
		if projectionReplaced || (changed && !stood) {
			if err = uc.audit.EmitTx(ctx, tx, auditEvent(ctx, AuditEventResourceRegistered,
				auditOutcomeRegistered, t, row, auditFields)); err != nil {
				return "", false, false, fmt.Errorf("emit registration audit: %w", err)
			}
		}
	} else {
		key := domain.ResourceRef{Type: row.ObjectType, ID: row.ObjectID}
		// ПОРЯДОК РОДОВ СНЯТИЯ (kaname#974, kaname#975, kaname#1019): выдачи и роли,
		// называющие ключ родителя ИЛИ ключ любого его потомка, — строки зеркала
		// (родителя, затем потомков) — факты и отзыв. Тот же порядок берёт проход
		// материализации: выдачи своего веера, их роли, строки зеркала объектов, по
		// которым он пишет члены, затем факты. Поэтому перечень потомков читается
		// ДО первой записи, выдачи и роли родителя и всех потомков запираются
		// одним набором в порядке id, а строки зеркала потомков снимаются раньше
		// строк снятия фактов родителя. Прежде выдачи потомка запирались уже после
		// фактов родителя, у каждого потомка по очереди: проход по потомку, взявший
		// выдачу потомка раньше выдачи, названной родителем, сходился со снятием в
		// кольцо (40P01). Сам проход строку зеркала под удалением не ждёт
		// (`SKIP LOCKED`).
		// Запираются они и тогда, когда строку удалить не выйдет (устаревшее
		// надгробие, повтор): исход удаления известен лишь после него.
		descendants, derr := uc.descendantsOf(ctx, tx, t, row)
		if derr != nil {
			return "", false, false, derr
		}
		locked := make(map[domain.ResourceRef]struct{}, len(hints)+len(descendants)+1)
		for hint := range hints {
			locked[hint] = struct{}{}
		}
		locked[key] = struct{}{}
		for _, descendant := range descendantKeys(descendants) {
			locked[descendant] = struct{}{}
		}
		keys := make([]domain.ResourceRef, 0, len(locked))
		for resource := range locked {
			keys = append(keys, resource)
		}
		sort.Slice(keys, func(i, j int) bool {
			if keys[i].Type != keys[j].Type {
				return keys[i].Type < keys[j].Type
			}
			return keys[i].ID < keys[j].ID
		})
		// Один набор замков по binding-id, затем один набор по role-id.
		if err = uc.withdrawal.LockTx(ctx, tx, keys); err != nil {
			return "", false, false, fmt.Errorf("lock grants of unregistered resource: %w", err)
		}
		activeNamed, guardErr := uc.prepareRegistrationWithdrawal(ctx, tx, row.ObjectType, t.object, row.SourceVersion)
		if guardErr != nil {
			return "", false, false, guardErr
		}
		var deleted bool
		if row.SourceVersion.IsZero() && activeNamed {
			// Явное намерение прежнего формата снимает текущий именованный объект целиком, даже если
			// mirror сохранила конечную версию предшествующей ordered доставки.
			modelType, id := t.splitObject()
			deleted, _, derr = uc.mirror.DropRegistrationTx(ctx, tx, row.ObjectType, modelType, id)
		} else {
			deleted, derr = uc.mirror.DeleteTx(ctx, tx, row.ObjectType, row.ObjectID, row.SourceVersion)
		}
		if derr != nil {
			return "", false, false, fmt.Errorf("delete resource mirror: %w", derr)
		}
		if deleted {
			if err := uc.invalidateRegistrationReceipts(ctx, tx, t.object, row.SourceVersion, "withdrawn"); err != nil {
				return "", false, false, err
			}
		}
		// ПОТОМКИ УХОДЯТ ВМЕСТЕ С РОДИТЕЛЕМ (kaname#1002) — под тем же условием,
		// что отзыв выдач: только снятие, удалившее строку регистрации родителя.
		// Устаревшее надгробие (родитель зарегистрирован заново, новее) потомков
		// нового родителя не трогает, а снятие незарегистрированного ключа не
		// сносит ничего, что под ним числится. Строки зеркала потомков — здесь,
		// вторым родом, до фактов; их факты и выдачи — ниже, с фактами родителя.
		var gone []droppedDescendant
		if deleted {
			if gone, err = uc.dropDescendantRegistrations(ctx, tx, t, row, descendants, locked); err != nil {
				return "", false, false, err
			}
		}
		// После ожидания замка зеркала перечитываем claims на свежем снимке:
		// регистрация, успевшая зафиксироваться до DELETE, тоже должна уйти.
		ownedPointers, err = uc.registrationPointers(ctx, tx, row.ObjectType, t.object)
		if err != nil {
			return "", false, false, err
		}
		// Именованные указатели снимаются по сохранённому владению, а не по
		// текущей политике. Держатели выдач проверяются под замком самого факта.
		if !legacyRegistrationRelation(t.relation) {
			tuples = extra
		}
		if err := uc.retireRegistrationPointers(ctx, tx, row.ObjectType, t.object, row.SourceVersion, ownedPointers); err != nil {
			return "", false, false, err
		}
		for _, pointer := range ownedPointers {
			if !containsRegistrationTuple(tuples, pointer) {
				tuples = append(tuples, pointer)
			}
		}
		// Все изменения claims предшествуют первому замку факта, включая потомков.
		for i := range gone {
			d := &gone[i]
			d.ownedPointers, err = uc.registrationPointers(ctx, tx, d.catalogType, d.ModelType+":"+d.ID)
			if err != nil {
				return "", false, false, err
			}
			// Fence принадлежит ребёнку: временная шкала родителя несравнима
			// с его следующей собственной регистрацией. Ноль сохраняет прежний режим.
			d.ownedDeletes, err = uc.retireDescendantPointers(ctx, tx, d.catalogType, d.ModelType+":"+d.ID, d.version, d.ownedPointers)
			if err != nil {
				return "", false, false, err
			}
		}
		// Кортежи, стоявшие до снятия, — чтобы событие аудита назвало, сколько их
		// снято на самом деле: версия снятия решает это в свёртке, по каждому факту.
		before, serr := uc.standing(ctx, tx, tuples)
		if serr != nil {
			return "", false, false, serr
		}
		if err = uc.emitWithdrawalSet(ctx, tx, tuples, row.SourceVersion, gone, len(ownedPointers) > 0, deleted); err != nil {
			return "", false, false, fmt.Errorf("emit fga outbox: %w", err)
		}
		after, serr := uc.standing(ctx, tx, before)
		if serr != nil {
			return "", false, false, serr
		}
		withdrawn := len(before) - len(after)
		// СНЯТИЕ РЕГИСТРАЦИИ СНИМАЕТ ВЫДАЧИ ОБЪЕКТА (kaname#963, Д1). Только снятие,
		// удалившее строку регистрации, есть снятие регистрации: устаревшее
		// надгробие, повтор применённого снятия и снятие незарегистрированного
		// ключа строки не удаляют и выдач не трогают. В той же транзакции —
		// отзыв не фиксируется без снятия, и снятие без отзыва.
		if deleted {
			if err = uc.withdrawal.WithdrawTx(ctx, tx, key, authzguard.PrincipalUserID(ctx)); err != nil {
				return "", false, false, fmt.Errorf("withdraw grants of unregistered resource: %w", err)
			}
			// Отношения, выдачи, публикации и события перерасчёта потомков, чьи
			// строки зеркала сняты выше (kaname#1002).
			removedDescendants, derr := uc.withdrawDescendants(ctx, tx, row, gone)
			if derr != nil {
				return "", false, false, derr
			}
			auditFields["withdrawn_tuples"] = withdrawn
			auditFields["descendants"] = removedDescendants
			if err = uc.audit.EmitTx(ctx, tx, auditEvent(ctx, AuditEventResourceUnregistered,
				auditOutcomeUnregistered, t, row, auditFields)); err != nil {
				return "", false, false, fmt.Errorf("emit unregistration audit: %w", err)
			}
		} else if withdrawn > 0 {
			// Надгробие старше хранимой регистрации: строка осталась, но кортежи
			// регистрации не новее надгробия сняты (kaname#969) — модель прав
			// изменилась, и это тоже событие.
			auditFields["withdrawn_tuples"] = withdrawn
			if err = uc.audit.EmitTx(ctx, tx, auditEvent(ctx, AuditEventResourceUnregistered,
				auditOutcomeSuperseded, t, row, auditFields)); err != nil {
				return "", false, false, fmt.Errorf("emit unregistration audit: %w", err)
			}
		}
		// ПУБЛИКАЦИЯ ОБЪЕКТА УХОДИТ ВМЕСТЕ С НИМ ПОД ТОЙ ЖЕ ВЕРСИЕЙ.
		//
		// Снятие кортежа иерархии означает «этого объекта больше нет», а
		// публикация не может его пережить: идентификатор репозитория — его ИМЯ внутри
		// registry, поэтому оставшаяся публикация дала бы анонимное чтение
		// следующему репозиторию с тем же именем. Снятие записывается
		// независимо от того, есть ли сейчас публикация: публикация, доставленная
		// ПОЗДНО и старше снятия, должна найти метку удаления, а не пустое
		// место. Та же транзакция: удаление объекта не может закоммититься без этого.
		if modelType, modelID := t.splitObject(); admitsPublication(modelType) {
			if _, err = uc.publications.ApplyTx(ctx, tx, modelType, modelID, false, row.SourceVersion); err != nil {
				return "", false, false, fmt.Errorf("withdraw public-read publication: %w", err)
			}
		}
	}
	// Ставим событие согласования в ТОЙ ЖЕ транзакции записи, что и изменение
	// зеркала (общий атомарный коммит, запрет №10). Работник заново оценивает каждого
	// участника привязки, ссылающегося на объект (принадлежность селектору / включение
	// byName / проверка PENDING→ACTIVE). Безопасно при nil, если работник
	// не подключён: периодический обход затем наверстает.
	//
	// Пропускается при регистрации без изменений (см. отсечку повторной доставки в Register): зеркало
	// побайтово осталось прежним, поэтому повторный проход работника вывел бы
	// тот же желаемый набор и ничего не изменил.
	if uc.reconcile != nil && changed {
		// ПРИМЕЧАНИЕ: синхронизировать литералы с reconcile_outbox.EventUpsert /
		// reconcile_outbox.EventDelete: их читает исполнитель очереди. Они встроены
		// здесь вместо импорта, поскольку сценарий не должен зависеть от пакета
		// репозитория (pg): правило зависимостей чистой архитектуры.
		eventType := "mirror.upsert"
		if !write {
			eventType = "mirror.delete"
		}
		if err = uc.reconcile.EmitTx(ctx, tx, eventType, row.ObjectType, row.ObjectID); err != nil {
			return "", false, false, fmt.Errorf("emit reconcile event: %w", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		// Недоступность хранилища при коммите → повторяемый Unavailable (тот же непрозрачный
		// контракт, как у Begin). Исход может быть неоднозначным; внутреннего
		// повтора нет. Идемпотентный исполнитель вызывающего может доставить повторно.
		return "", false, false, iamerr.Wrapf(iamerr.ErrUnavailable, "iam datastore unavailable")
	}
	return objectType, changed, projectionUnchanged, nil
}

// Снятие потомков: В ТРАНЗАКЦИИ СНЯТИЯ РОДИТЕЛЯ у каждого его потомка по цепи
// предков снимаются регистрация (строка зеркала и цепь), отношения, записанные
// этим посредником (владелец, указатель на родителя), выдачи на него и его
// публикация, и по каждому кладётся событие перерасчёта (kaname#1002).
//
// ПОЧЕМУ ЗДЕСЬ, А НЕ У РЕГИСТРАТОРА. Снятие называет один объект. Перечислить
// потомков регистратор модуля не может: чтения зеркала kaname у него нет, а
// потомки, заведённые вне его учёта, ему не видны. Цепь предков хранит kaname,
// поэтому и потомков называет он. Оставленный потомок — зарегистрированный объект
// без живого родителя: его отношения и выдачи продолжают отвечать «доступ есть» о
// том, чего уже нет.
//
// ТОЛЬКО ПОТОМКИ ТОГО ЖЕ МОДУЛЯ. Право снимать регистрацию у модуля — на объекты
// своих типов (проверка владения типом в обработчике). Потомок чужого модуля,
// снятый здесь, был бы снят модулем, у которого такого права нет, — снятие
// родителя стало бы путём к чужим объектам. Модуль сравнивается по имени
// КАТАЛОГА (`<модуль>.<ресурс>`), спрошенному у живой строки в этой же транзакции;
// тип, чей модуль не выводится, не снимается — по той же причине.
//
// ПОЧЕМУ ВСЁ В ОДНОЙ ТРАНЗАКЦИИ. Снятие родителя без снятия потомков и наоборот не
// фиксируется: отказ любого шага откатывает всё, и потребитель доставляет то же
// намерение снова (повтор — без изменений: строки родителя уже нет, и его
// снятие сюда не доходит).
//
// Пост-коммитного прохода по потомкам нет намеренно: ответ о доступе к ним
// перестаёт быть «да» в момент коммита — регистрация, цепь и отношения сняты,
// выдачи отозваны, — а материализованное по ним снимает асинхронный проход по
// событию перерасчёта, положенному здесь же.
//
// # ТРИ ШАГА, А НЕ ОДИН ЦИКЛ (kaname#1019)
//
// Снятие потомков разложено по родам замков kaname#975 — перечень, строки
// зеркала, факты и выдачи — и каждый род берётся у ВСЕХ потомков раньше
// следующего: `descendantsOf` читает перечень до первой записи транзакции (его
// ключи запираются вместе с ключом родителя), `dropDescendantRegistrations`
// снимает строки зеркала и цепи до строк снятия фактов, `withdrawDescendants`
// пишет факты, отзыв, публикации и события перерасчёта. Один цикл «строка зеркала,
// факты, выдачи» на потомка брал выдачи второго потомка после фактов первого.

// unregisteredDescendant — потомок снимаемого объекта того же модуля: строка
// перечня (`service.RegisteredDescendant`) и имя его типа словарём каталога.
type unregisteredDescendant struct {
	service.RegisteredDescendant
	catalogType string
}

// droppedDescendant — потомок, чью регистрацию сняла транзакция: dropped — строка
// зеркала была и удалена этим вызовом; version — версия снятой регистрации
// (нулевая — строки не было либо регистрация без версии).
type droppedDescendant struct {
	unregisteredDescendant
	dropped       bool
	version       time.Time
	ownedPointers []service.RelationTuple
	ownedDeletes  []service.VersionedRelationTuple
	factsEmitted  bool
}

// descendantsOf — потомки снимаемого объекта по цепи предков, только того же
// модуля, с именем типа каталога, в порядке ключа перечня (kaname#1002). Только
// чтения — зовётся до первой записи транзакции снятия (kaname#1019).
func (uc *RegisterResourceUseCase) descendantsOf(ctx context.Context, tx service.Tx, t tupleIntent, parent service.ResourceMirrorRow) ([]unregisteredDescendant, error) {
	parentModule, ok := catalogModule(parent.ObjectType)
	if !ok {
		return nil, nil
	}
	parentType, parentID := t.splitObject()
	found, err := uc.mirror.DescendantsTx(ctx, tx, parentType, parentID)
	if err != nil {
		return nil, fmt.Errorf("read descendants of unregistered resource: %w", err)
	}
	var out []unregisteredDescendant
	for _, d := range found {
		catalogType, err := uc.catalogObjectType(ctx, tx, d.ModelType)
		if err != nil {
			return nil, fmt.Errorf("resolve catalog type of descendant: %w", err)
		}
		if module, ok := catalogModule(catalogType); !ok || module != parentModule {
			continue
		}
		out = append(out, unregisteredDescendant{RegisteredDescendant: d, catalogType: catalogType})
	}
	return out, nil
}

// descendantKeys — ключи потомков словарём каталога: им названа цель выдачи.
func descendantKeys(ds []unregisteredDescendant) []domain.ResourceRef {
	keys := make([]domain.ResourceRef, 0, len(ds))
	for _, d := range ds {
		keys = append(keys, domain.ResourceRef{Type: d.catalogType, ID: d.ID})
	}
	return keys
}

// dropDescendantRegistrations снимает регистрацию (строку зеркала и цепь) каждого
// потомка перечня, в его порядке, — второй род замков, до строк снятия фактов.
//
// # ДОЧИТЫВАНИЕ ПЕРЕЧНЯ
//
// Перечень прочитан до замков, а потомок, чья регистрация зафиксировалась после
// этого чтения (регистрация потомка строку родителя не запирает), в нём
// отсутствует. Оставленный, он остался бы зарегистрированным объектом без живого
// родителя. Поэтому после снятия известных потомков перечень читается ещё раз: у
// снятых цепи уже нет, и второе чтение называет только поздних. Если их ключей
// не было в начальном плане замков, попытка целиком откатывается ДО нового
// замка: следующая транзакция заново читает потомков и расширяет план. Подсказки
// служат только замкам; удаляются лишь потомки, прочитанные в новой транзакции.
func (uc *RegisterResourceUseCase) dropDescendantRegistrations(ctx context.Context, tx service.Tx,
	t tupleIntent, parent service.ResourceMirrorRow, known []unregisteredDescendant, locked map[domain.ResourceRef]struct{},
) ([]droppedDescendant, error) {
	gone, err := uc.dropRegistrations(ctx, tx, known)
	if err != nil {
		return nil, err
	}
	late, err := uc.descendantsOf(ctx, tx, t, parent)
	if err != nil {
		return nil, err
	}
	if len(late) == 0 {
		return gone, nil
	}
	var added []domain.ResourceRef
	for _, key := range descendantKeys(late) {
		if _, ok := locked[key]; !ok {
			added = append(added, key)
		}
	}
	if len(added) != 0 {
		// Сохраняем весь прежний план замков, включая первую перепись:
		// следующие попытки только расширяют подсказки, даже если потомок перемещается.
		for key := range locked {
			added = append(added, key)
		}
		return nil, &descendantClosureExpanded{keys: added}
	}
	lateGone, err := uc.dropRegistrations(ctx, tx, late)
	if err != nil {
		return nil, err
	}
	return append(gone, lateGone...), nil
}

// dropRegistrations снимает строку зеркала и цепь каждого потомка `ds`.
func (uc *RegisterResourceUseCase) dropRegistrations(ctx context.Context, tx service.Tx, ds []unregisteredDescendant) ([]droppedDescendant, error) {
	out := make([]droppedDescendant, 0, len(ds))
	for _, d := range ds {
		dropped, version, err := uc.mirror.DropRegistrationTx(ctx, tx, d.catalogType, d.ModelType, d.ID)
		if err != nil {
			return nil, fmt.Errorf("drop descendant registration: %w", err)
		}
		if dropped {
			if err := uc.invalidateRegistrationReceipts(ctx, tx, d.ModelType+":"+d.ID, version, "withdrawn"); err != nil {
				return nil, err
			}
		}
		out = append(out, droppedDescendant{unregisteredDescendant: d, dropped: dropped, version: version})
	}
	return out, nil
}

// withdrawDescendants снимает отношения, записанные посредником, выдачи,
// публикацию потомков `gone` и кладёт событие перерасчёта по каждому — третий род,
// после строк зеркала.
//
// Возвращает число потомков, чью регистрацию снял ЭТОТ вызов (kaname#1020): строка
// зеркала была и удалена им (`dropped`, то же условие, что у отзыва выдач,
// kaname#963 Д1). Потомок из перечня, чью строку к моменту снятия убрал встречный
// вызов, в число не входит: событие аудита называет изменение, сделанное вызовом, а
// не попытку.
func (uc *RegisterResourceUseCase) withdrawDescendants(ctx context.Context, tx service.Tx,
	parent service.ResourceMirrorRow, gone []droppedDescendant,
) (int, error) {
	actor := authzguard.PrincipalUserID(ctx)
	removed := 0
	for _, d := range gone {
		// Надгробие кортежей потомка — не старше его последней регистрации
		// (kaname#969): регистрация снята безусловно, и её кортежи уходят все, даже
		// записанные версией новее надгробия родителя. Версия снятой строки и есть
		// версия последней регистрации — кортежи пишутся ею в той же транзакции.
		tombstone := parent.SourceVersion
		if d.version.After(tombstone) {
			tombstone = d.version
		}
		if !d.factsEmitted {
			if tuples := proxyOwned(d.Standing); len(tuples) > 0 {
				if err := uc.emitter.EmitOrderedDeleteTx(ctx, tx, tuples, tombstone); err != nil {
					return 0, fmt.Errorf("emit fga outbox for descendant: %w", err)
				}
			}
		}
		if d.dropped {
			if err := uc.withdrawal.WithdrawTx(ctx, tx, domain.ResourceRef{Type: d.catalogType, ID: d.ID}, actor); err != nil {
				return 0, fmt.Errorf("withdraw grants of descendant: %w", err)
			}
			removed++
		}
		if admitsPublication(d.ModelType) {
			if err := uc.withdrawDescendantPublication(ctx, tx, d.ModelType, d.ID, d.version); err != nil {
				return 0, err
			}
		}
		if uc.reconcile != nil {
			if err := uc.reconcile.EmitTx(ctx, tx, "mirror.delete", d.catalogType, d.ID); err != nil {
				return 0, fmt.Errorf("emit reconcile event for descendant: %w", err)
			}
		}
	}
	return removed, nil
}

// withdrawDescendantPublication снимает публикацию потомка при ЛЮБОМ порядке
// версий (SD-1017-C1).
//
// # Почему не одним применением с версией
//
// Публикация упорядочена СВОЕЙ версией владельца объекта, и снятие применяется
// только строго новее хранимого. Версия надгробия родителя с ней не сравнима
// (шапка `descendants.go`) и сюда не идёт вовсе: поднятое ею надгробие глотало бы
// публикации объекта, заново заведённого под тем же ключом. Версия последней
// регистрации потомка сравнима, но публикация, поставленная после регистрации,
// новее неё. Снятие, проглоченное как «не новее», оставило бы анонимное чтение
// объекту без регистрации — и следующему объекту под тем же ключом: id
// репозитория — его имя.
//
// # Порядок двух применений
//
// Сперва — с версией последней регистрации registered: если она новее хранимого,
// надгробие поднимается до неё, и запоздавшее открытие старше регистрации найдёт
// его, а не пустое место. Не применилось — хранимое не старше; тогда снятие без
// версии, которое применяется всегда и версию хранимого назад не отодвигает
// (`greatest`): повтор того открытия, что стояло, по-прежнему не новее и ничего
// не открывает. Нулевая registered (строки регистрации не было) сразу даёт
// снятие без версии.
func (uc *RegisterResourceUseCase) withdrawDescendantPublication(ctx context.Context, tx service.Tx,
	modelType, id string, registered time.Time,
) error {
	applied, err := uc.publications.ApplyTx(ctx, tx, modelType, id, false, registered)
	if err != nil {
		return fmt.Errorf("withdraw public-read publication of descendant: %w", err)
	}
	if applied {
		return nil
	}
	if _, err := uc.publications.ApplyTx(ctx, tx, modelType, id, false, time.Time{}); err != nil {
		return fmt.Errorf("withdraw public-read publication of descendant without a version: %w", err)
	}
	return nil
}

// catalogModule — модуль типа, названного словарём каталога (`<модуль>.<ресурс>`).
func catalogModule(catalogType string) (string, bool) {
	module, _, ok := authzmap.SplitObjectType(catalogType)
	return module, ok
}

// standing — из кортежей те, чей прямой факт стоит в снимке транзакции.
func (uc *RegisterResourceUseCase) standing(ctx context.Context, tx service.Tx, tuples []service.RelationTuple) ([]service.RelationTuple, error) {
	var out []service.RelationTuple
	for _, tu := range tuples {
		stands, err := uc.audit.TupleStandsTx(ctx, tx, tu)
		if err != nil {
			return nil, fmt.Errorf("audit: read standing tuple: %w", err)
		}
		if stands {
			out = append(out, tu)
		}
	}
	return out, nil
}
