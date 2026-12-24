// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package authzguard

// own_door.go — СОБСТВЕННАЯ дверь iam: пообъектный вопрос о доступе на его
// собственных слушателях.
//
// # Предмет
//
// До этой двери решение о доступе на публичной поверхности iam принимал КРАЙ:
// api-gateway читал каталог прав и спрашивал модель об объекте, а сам iam
// повторял этот вопрос лишь у части своих RPC (у чтений — AllowsVGet, у двух
// правок — RequireScopeRelation). Пока iam стоит за нашим краем, это защитимо.
//
// Вынесенный в чужое облако iam нашего края не имеет BY CONSTRUCTION. Тогда
// каждый публичный RPC без собственного вопроса отдаёт объект любому
// АУТЕНТИФИЦИРОВАННОМУ вызывающему: посторонний читает чужой аккаунт, удаляет
// чужой проект и чеканит токен на чужого пользователя. Это не деградация
// разграничения, а его отсутствие.
//
// # Почему это ПРОВЯЗКА общего звена, а не ещё один страж
//
// Звено решения о доступе у платформы ОДНО — `pkg/authz.Interceptor`, — и
// шесть сервисов уже поднимаются с ним через носитель `pkg/servicehost`. Ровно
// для владельца модели носитель несёт полосу `servicecontract.AuthzSelf`
// («решает У СЕБЯ, ребра к себе не бывает»), и у неё до сих пор не было НИ
// ОДНОГО производителя: iam строит свои слушатели сам, минуя носитель, поэтому
// объявленная полоса не исполнялась никогда.
//
// Здесь заводится не второе звено, а недостающий вызывающий у первого. Из этого
// следует всё остальное: сокрытие существования берётся из общей таблицы
// текстов владельцев (`pkg/authz`, hide_existence.go) и потому ПОБАЙТОВО равно
// промаху; поведение на недоступности модели, на неизвестном RPC и на пустом
// субъекте — то же, что у шести соседей; и расхождения «край спрашивает одно,
// сервис другое» не существует, потому что карта у обоих ВЫВЕДЕНА из одних и
// тех же аннотаций контракта.
//
// # Карта ВЫВОДИТСЯ, а не пишется
//
// `catalogderive.Derive` строит карту из аннотаций дескрипторов, уже влинкованных
// в бинарь iam. Выписанная руками карта была бы ВТОРЫМ объявлением того же
// предмета: она разошлась бы с каталогом молча, и действующим требованием стало
// бы их пересечение — то, против чего никто не выдаёт прав. Опечатка в имени
// поля здесь роняет СТАРТ, а не первый запрос того, кто позовёт этот RPC.
//
// Замер на дереве (`Derive("kaname.cloud.iam.v1")`, kaname#986): методов 123 ·
// пообъектных 80 · авторизуемых по данным 16 · освобождённых 27 · без двери 0;
// два предиката сошлись — `rpc` в контрактах пакета и строки каталога по пакету.
// Карта ТОТАЛЬНА над пакетом — неназванного RPC в ней не бывает по построению,
// поэтому «забыли завести дверь новому RPC» невыразимо: незамапленный отвергается.
//
// # Решатель — СВОЙ, и ребра к себе не бывает
//
// iam владеет моделью прав, поэтому спрашивает СЕБЯ: тот же порт, которым
// пользуются RelationWriteGate, SystemViewerFloor и AllowsVGet. Сетевого соседа
// здесь нет — и не должно быть: вызов iam→iam был бы ребром в себя, а на
// вынесенном стенде ещё и зависимостью от адреса, которого нет.
//
// ПОРТА ОДНОГО НЕ ХВАТАЕТ, и это надо сказать прямо: соседи спрашивают iam ПО
// СЕТИ и получают ответ `AuthorizeService.check`, который применяет плоский
// надзор администратора облака ПЕРЕД выводом модели. Голый порт этого надзора не
// несёт — он отвечает выводом формы и только им. Поэтому надзор применяет сама
// дверь, тем же вызовом, что AllowsVerb и authorize_service: разбор, цена и
// порядок вопросов — в godoc checkAdapter ниже. Без него дверь отвергала бы
// администратора облака на каждом глаголе, у которого армы надзора в модели нет
// намеренно (`iam_user.token_issuer: subject` — каноничный такой).

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"sync/atomic"
	"time"

	"google.golang.org/grpc"

	"github.com/PRO-Robotech/corelib/authz"
	"github.com/PRO-Robotech/corelib/authz/catalogderive"
	"github.com/PRO-Robotech/kaname/internal/authzsnapshot"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

// OwnDoorProtoPackages — пакеты контракта, чьи службы iam поднимает на своих
// слушателях.
//
// Перечень ЗАКРЫТ и обязан покрывать всё, что регистрируется: карта тотальна
// над названными пакетами, а RPC из НЕ названного пакета в неё не попадает
// вовсе и отвергается как незамапленный. То есть пропуск пакета здесь — не
// послабление, а отказ обслуживать его целиком; ошибка громкая, и это выбрано
// намеренно.
func OwnDoorProtoPackages() []string {
	return []string{
		"kaname.cloud.iam.v1",
		"corelib.operation",
		// Здесь стоял `kacho.cloud.quota.v1` — пакет общей формы ответа учёта.
		// Служба чтения квот личности переехала в собственный контракт службы
		// доступа (`kaname.cloud.iam.v1`, kacho#2362, решение `Д9`), и RPC в том
		// пакете не осталось ни одного. Перечень ЗАКРЫТ, поэтому запись без
		// службы не безобидна: `catalogderive` отвергает пакет, не объявляющий
		// ни одного RPC, — и делает это громко, а не молча.
	}
}

// CallerAuthorityGatedMethods — RPC, которыми у модели СПРАШИВАЮТ, а не
// действуют: «можно ли субъекту S сделать A с объектом O».
//
// # Почему у них нет ОБЪЕКТА, о котором спросить
//
// Субъект такого RPC стоит В ЗАПРОСЕ, а вызывающий — модуль: край на пути
// каждого запроса и сервисы-соседи при сужении списочной выдачи. Вопрос задаётся
// ДО того, как решение о доступе принято, и задаёт его не тот, о ком спрашивают,
// поэтому единого объекта, которым дверь могла бы их гейтить, не существует:
// у `Check` это и объявлено контрактом (`scope_filtered`).
//
// ЛИЧНОСТЬ АРЕНДАТОРА У НИХ ПРИ ЭТОМ БЫВАЕТ, и здесь стояло обратное («её нет
// by construction»). Сужатель списочной выдачи зовёт соседа под личностью
// ИНИЦИАТОРА — `pkg/listnarrow/client.go` передаёт `auth.PropagateOutgoing(ctx)`,
// — так что на пути «арендатор перечисляет свою страницу» вызывающий назван
// всегда. Разбор следствия и цена — в разделе о безусловности поправки ниже.
//
// # Кто их решает — ОДИН, и он назван
//
// `api/authorize/caller_authority.go` — единственный решатель вопроса «кто
// вправе спрашивать», и его шапка это заявляет прямо. Он строго fail-closed:
// вызывающий без личности проходит ТОЛЬКО с проверенным сертификатом модуля
// (`authorizeAnonymousPeer`), арендатор — только про себя, про объект, которым
// администрирует, либо будучи администратором кластера. Соседний рубеж того же
// слушателя (`AntiAnonymousUnary`) вычитает эти RPC по той же причине.
//
// Дверь для них добавляла ровно одно требование — «вызывающий назван», — и
// именно оно неверно: модуль называет себя сертификатом, а не заголовком
// личности. Наблюдалось: пять шардов сквозных проб, у каждого 40+ отказов
// `authz_no_principal` на `AuthorizeService/Check`, при нуле таких записей на
// стволе; посев умирал на первой же мутации, потому что ОТКАЗОМ становилось
// всякое решение о доступе на стенде.
//
// # Круг узок намеренно, и у каждой записи назван ПРОИЗВОДИТЕЛЬ
//
//   - `Check` — край, `gateway/internal/clients/iam_authorize_client.go`
//     (вопрос на пути каждого запроса);
//   - `BatchCheck` — сужатель списочной выдачи, `pkg/listnarrow/client.go`
//     (вопрос о странице у сервисов-соседей).
//
// `ListSubjects` и `ExpandRelations` тот же обработчик судит тем же гейтом, но
// производителя вне iam у них в этом дереве НЕТ (предикат:
// `git grep -l 'ExpandRelations\|ListSubjects' -- gateway pkg services ':!services/iam'`),
// поэтому записи им здесь не заводится: освобождение заводится ВМЕСТЕ с тем,
// что оно освобождает, а не вперёд него. Появится производитель — запись
// приедет вместе с ним.
//
// # Поправка живёт В ЗВЕНЕ, а не в карте — и это решение, а не вкус
//
// Карту двери судит перепись публичной поверхности
// (`internal/publicauthzcensus`), и её шапка объявляет: перепись обязана читать
// ТУ ЖЕ карту, которую звено спрашивает в проде. Перекрой мы здесь выведенную
// запись — перепись назвала бы эти два RPC освобождёнными КОНТРАКТОМ, чего
// контракт не объявлял; получилось бы второе место об одном предмете, и
// разошлись бы они молча. Карта остаётся выведенной, а поправка стоит там, где
// её видно как отдельное звено, — рядом с двумя другими рубежами того же
// слушателя.
//
// # Поправка снимает дверь там, где у неё НЕТ ОБЪЕКТА, — и таких случаев ДВА
//
// Здесь стояло «дверь снимается ТОЛЬКО когда личности арендатора нет вовсе», а
// основанием ему служил абзац выше — «личности арендатора в их исходящем
// контексте нет by construction». ОСНОВАНИЕ НЕВЕРНО, и это измерено: сужатель
// списочной выдачи зовёт соседа через `auth.PropagateOutgoing(ctx)`
// (`pkg/listnarrow/client.go`), а тот дописывает принципала в исходящие
// метаданные, когда он непуст. На пути «арендатор перечисляет свою страницу»
// принципал непуст ВСЕГДА, то есть вызывающий назван, — и снятие по первому
// случаю к нему не относилось.
//
// Для `Check` это не значило ничего: контракт объявляет его `scope_filtered`, и
// звено выходит до вопроса об объекте при любой личности. Для `BatchCheck`
// значило всё — он несёт `required_relation: viewer` и
// `scope_extractor{project, scope_id}`, поэтому названный вызывающий доходил до
// вопроса об объекте. Объекта у ЭТОГО вопроса нет: `scope_id` контракт объявляет
// НЕОБЯЗАТЕЛЬНЫМ дословно («Optional scope id for authz of the batch as a whole.
// When set, the gateway gates the entire batch on this scope's
// `iam.authorize.batchCheck` permission instead of per-item»), и не заполняет его
// ни один вызывающий в дереве — предикаты: `git grep -n 'ScopeId' -- pkg/listnarrow`
// → пусто, `git grep -n 'ScopeId:' -- . | grep -v _test` → среди попаданий нет ни
// одного `BatchAuthorizeCheckRequest`. Выведенный извлекатель читает поле как
// заданное всегда и отдаёт `project:` с пустым идентификатором; пустой отвергается
// `FormatObject` ДО вопроса к модели, то есть и до плоского надзора администратора
// облака, который живёт внутри `checkAdapter.Check`. Прежняя редакция называла эту
// полосу штатной («по объекту у `BatchCheck`»), тогда как пройти её нельзя было
// НИКОГДА.
//
// Наблюдалось на голове `d1c7a4a89b`: журнал звена называл причину прямо —
// `authz_object_format_failed err="authz: empty object id"`, — край отдавал 503 на
// `GET /vpc/v1/securityGroups`, консоль показывала «Сервер не смог ответить · list
// filter: AuthorizeService.BatchCheck PermissionDenied», а СПИСКИ ВСЕХ РЕСУРСОВ
// ПРОЕКТА были пусты у каждого арендатора. В шарде vpc этим объясняются все 123
// отказа (118 прямых + 5 каскадом), в шарде iam — ещё 4; пять сквозных проб консоли
// падали тем же корнем. Сужение страницы ломалось у КАЖДОГО соседа, который его
// делает.
//
// # Почему снятие привязано к ОТСУТСТВИЮ ОБЪЕКТА, а не сделано безусловным
//
// Починку писали две полосы одной волны, и разошлись они ровно в одном: снимать ли
// дверь и с запроса, НАЗВАВШЕГО `scope_id`. Измеренный дефект такого запроса не
// касается — у него объект ЕСТЬ, и вопрос `viewer @ project:<scope_id>` есть ровно
// тот, который контракт для этого поля и объявляет. Снять гейт заодно значило бы
// принять поле контракта и на него не смотреть, а послабление выдать ВПЕРЁД
// производителя, которого сегодня нет: запас здесь — не осторожность, а слепая
// зона, в которую уедет первый же настоящий вызывающий.
//
// Поэтому снятие привязано к тому, что измерено: извлекатель отдал ПУСТОЙ
// идентификатор — спрашивать не о чем. Три исхода извлечения разведены в
// `questionNamesNoScope`, и средний, «извлечение отказало», двери НЕ снимает:
// неполученный ответ не есть «спрашивать не о чем».
//
// # Что остаётся и что не трогается
//
// Запрос, назвавший `scope_id`, проходит дверь как прежде: объект есть, и гейт
// контракта на нём осмыслен. `Check` не затронут вовсе — он объявлен
// `scope_filtered`, извлекателя у него нет by construction, и его полосой остаётся
// полоса данных.
//
// Второго рубежа этим RPC не нужно ТАМ, ГДЕ ОБЪЕКТА НЕТ: `authorizeCaller` полон
// для ОБОИХ видов вызывающего — безымянный проходит только проверенным
// сертификатом модуля, названный арендатор — про себя, про объект, которым
// администрирует, либо будучи администратором кластера, — и он fail-closed. Дверь
// добавляла им не второе мнение, а вопрос об объекте, которого у вопроса о правах
// нет.
//
// Порог свежести подтверждения (`required_acr_min`) поправка НЕ трогает: его держит
// отдельный страж того же слушателя (`acr_floor.go`), а не это звено.
func CallerAuthorityGatedMethods() []string {
	return []string{
		"/kaname.cloud.iam.v1.AuthorizeService/Check",
		"/kaname.cloud.iam.v1.AuthorizeService/BatchCheck",
	}
}

// OwnDoorOptions — то, что композиционный корень приносит двери.
type OwnDoorOptions struct {
	// SelfCheck — решатель ВЛАДЕЛЬЦА модели: собственный порт отношений iam.
	// Обязателен. nil → конструктор отказывает, а не заводит дверь, которая
	// никого не спрашивает: дверь без решателя пропускала бы всех, оставаясь на
	// вид провязанной.
	SelfCheck RelationChecker
	// ObjectDecisions rechecks the owner and its state before both verdict paths.
	ObjectDecisions ObjectDecisions

	// Logger — журнал звена. nil → slog.Default().
	Logger *slog.Logger

	// CheckTimeout — предел одного вопроса к модели. ≤0 → умолчание звена.
	CheckTimeout time.Duration

	// DenyRateLimitPerSec — потолок темпа отказов на принципала. 0 → выключен.
	DenyRateLimitPerSec float64

	// PositiveTTL — окно вердикта: срок жизни ПОЛОЖИТЕЛЬНОГО ответа, то есть
	// время, в течение которого субъект с уже отобранным правом продолжает
	// проходить. Это параметр безопасности, а не производительности.
	//
	// Неположительной сюда НЕ ПРИХОДИТ: величину отвергает страж старта
	// (`AuthZConfig.Validate`, задача kacho#2307). Здесь стояло «0 — ЯВНОЕ „беру
	// умолчание политики“, как того требует конструктор кеша»: конструктор и
	// правда подставит умолчание, но умолчание это живёт в фундаменте, который
	// служба резолвит ПИНОМ, — то есть величина уезжала бы в чужую ревизию, а
	// оператор посадки не мог бы её ни сузить, ни прочитать.
	PositiveTTL time.Duration
}

// NewOwnDoor собирает звено решения о доступе для собственных слушателей iam.
//
// Отказ возвращается там, где дверь получилась бы НЕДЕЙСТВУЮЩЕЙ: нет решателя,
// не выводится карта. Оба случая обязаны ронять старт, а не тихо давать
// пропускающее звено, — иначе провязка выглядит исполненной, и отличить её от
// исправной нельзя ничем.
func NewOwnDoor(opts OwnDoorOptions) (*OwnDoor, error) {
	if opts.SelfCheck == nil {
		return nil, fmt.Errorf("authzguard: собственная дверь iam не собирается — " +
			"решатель модели не принесён; дверь без решателя пропускает всех")
	}
	m, err := catalogderive.Derive(OwnDoorProtoPackages()...)
	if err != nil {
		return nil, fmt.Errorf("authzguard: собственная дверь iam не собирается — "+
			"карта прав не выводится из аннотаций контракта: %w", err)
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}
	// Карта собирается ОДИН раз и со всеми обёртками сразу: и звено, и поправка
	// обязаны читать одну и ту же. Собери её здесь без якоря роли, а звену отдай
	// с якорем — и поправка судила бы о ДРУГОЙ карте; расхождение было бы молчаливым,
	// потому что обе половины остались бы синтаксически верны.
	// Проба живости `grpc.health.v1.Health/Check` в карту не доводится: её
	// регистрирует серверу фундамент и он же объявляет её публичной
	// (`grpcsrv.PublicPlatformMethods`), а звено доступа фундамента читает это
	// объявление после карты (corelib#90, kaname#609). Запись карты при этом
	// побеждает. Держит own_door_liveness_test.go.
	full := withCanonicalBindingScope(withCanonicalRoleAnchor(m))
	// Извлекатель берётся ИЗ ТОЙ ЖЕ карты, которую спрашивает звено: второй,
	// написанный рядом, разошёлся бы с первым молча — и разошёлся бы ровно там,
	// где расхождение невидимо, на пустом поле.
	bypass := make(map[string]authz.ObjectExtractor, len(CallerAuthorityGatedMethods()))
	for _, method := range CallerAuthorityGatedMethods() {
		bypass[method] = full[method].Extract
	}
	newInner := func(method string) *authz.Interceptor {
		return authz.NewInterceptor(authz.InterceptorOptions{
			ServiceName:         "kaname",
			Map:                 full,
			Client:              checkAdapter{inner: opts.SelfCheck, decisions: opts.ObjectDecisions, method: method},
			Cache:               authz.NewCache(opts.PositiveTTL),
			Logger:              logger,
			CheckTimeout:        opts.CheckTimeout,
			DenyRateLimitPerSec: opts.DenyRateLimitPerSec,
		})
	}
	projects, _ := opts.ObjectDecisions.(projectGetDecisions)
	return &OwnDoor{inner: newInner(""), newInner: newInner, bypass: bypass, full: full, liveObjects: opts.ObjectDecisions != nil, projects: projects}, nil
}

// The provider can hold the initial decision's primary snapshot through the
// synchronous handler. The handler still makes its own login and grant checks.
type projectGetDecisions interface {
	WithProjectGet(context.Context, domain.ProjectID, func(context.Context) (any, error)) (any, error)
}

// OwnDoor — собственная дверь iam вместе с поправкой на вопросы о правах.
//
// Тип существует затем, чтобы у двери был ОДИН конструктор: композиционный
// корень и пробы обязаны собирать её одинаково, иначе проба судила бы вторую
// проводку, которой в проде нет.
type OwnDoor struct {
	inner       *authz.Interceptor
	liveObjects bool
	projects    projectGetDecisions
	newInner    func(string) *authz.Interceptor
	published   atomic.Pointer[publicationDoor]
	// bypass — методы, которыми у модели СПРАШИВАЮТ, а не действуют. Значение —
	// извлекатель объекта, ВЫВЕДЕННЫЙ из аннотаций контракта: им дверь и решает,
	// назвал ли запрос область, о которой можно спросить. Карта строится один
	// раз: сравнение по срезу на каждом запросе было бы линейным поиском на
	// горячем пути.
	bypass map[string]authz.ObjectExtractor
	// full — карта двери с каноническим якорем роли. Её же читает FormUnary.
	full authz.RPCMap
}

type publicationDoor struct {
	revision          int64
	digest, catalogID string
	unary             grpc.UnaryServerInterceptor
}

// Кеш содержит решения только одной редакции. Запрос, начавшийся раньше,
// может держать старое звено, но не возвращает его в общий кеш.
func (d *OwnDoor) unaryForPublication(snapshot *authzsnapshot.Snapshot) (grpc.UnaryServerInterceptor, error) {
	var next *publicationDoor
	for {
		current := d.published.Load()
		if current != nil && snapshot.Revision <= current.revision {
			if snapshot.Revision != current.revision || snapshot.Digest != current.digest || snapshot.CatalogID != current.catalogID {
				return nil, AuthzBackendUnavailable()
			}
			return current.unary, nil
		}
		if next == nil {
			next = &publicationDoor{revision: snapshot.Revision, digest: snapshot.Digest, catalogID: snapshot.CatalogID,
				unary: d.newInner("").Unary()}
		}
		if d.published.CompareAndSwap(current, next) {
			return next.unary, nil
		}
	}
}

// callerNamed — назван ли вызывающий арендатором.
//
// Предикат ОДИН на звено и на обработчик: `PrincipalSubject` — то же чтение,
// которым `caller_authority.go` решает, идти ли вызывающему в
// `authorizeAnonymousPeer`. Второй предикат разошёлся бы с первым молча, и
// разошёлся бы ровно там, где расхождение невидимо, — на безымянном вызывающем.
func callerNamed(ctx context.Context) bool {
	_, named := PrincipalSubject(ctx)
	return named
}

// questionNamesNoScope — вопрос о правах не назвал области, о которой дверь
// могла бы спросить модель.
//
// # Почему это отдельный предикат, а не «пустая строка»
//
// Он отвечает ровно на один вопрос — есть ли у ДВЕРИ объект, — и отвечает по
// тому же извлекателю, которым звено соберёт объект секундой позже. Иначе
// завелось бы второе объявление того же предмета: имя поля контракта, выписанное
// здесь руками, пережило бы своё переименование молча.
//
// # Три исхода, и средний назван отдельно
//
//   - извлекателя нет вовсе (`scope_filtered`) — объекта у RPC нет by
//     construction, но и снимать нечего: звено единичного вопроса не задаёт.
//     Отвечаем «область названа», чтобы полоса `Check` осталась ровно той же;
//   - извлечение отказало — мы НЕ УСТАНОВИЛИ, что области нет. Дверь остаётся:
//     неполученный ответ не есть «спрашивать не о чем»;
//   - идентификатор пуст — области нет, и вопрос решает его решатель.
func questionNamesNoScope(extract authz.ObjectExtractor, req any) bool {
	if extract == nil {
		return false
	}
	_, id, err := extract(req)
	if err != nil {
		return false
	}
	return objectIDAbsent(id)
}

// objectIDAbsent — общее для двери и проверки формы определение отсутствия.
// Строка из пробелов содержит значение, форму которого судит FormUnary.
func objectIDAbsent(id string) bool {
	return id == ""
}

// questionGoesToItsOwnDecider — вопрос о правах решает `caller_authority.go`, а
// не дверь.
//
// Два случая, и оба про ОТСУТСТВИЕ объекта у двери, а не про доверие
// вызывающему: безымянный модуль называет себя сертификатом, а названный
// арендатор спрашивает о странице, области не назвав. Решатель за дверью строго
// fail-closed в обоих: субъект проходит, только спрашивая о себе, об объекте,
// которым администрирует, либо будучи администратором облака.
func (d *OwnDoor) questionGoesToItsOwnDecider(ctx context.Context, method string, req any) bool {
	extract, question := d.bypass[method]
	if !question {
		return false
	}
	return !callerNamed(ctx) || questionNamesNoScope(extract, req)
}

// Unary — звено публичного слушателя.
func (d *OwnDoor) Unary() grpc.UnaryServerInterceptor {
	return d.unary(false)
}

// FreshUnary applies the same admission policy and revision fence without
// sharing positive decisions. A stored result is a separate disclosure even
// if this subject has just read that object on the ordinary Get endpoint.
func (d *OwnDoor) FreshUnary() grpc.UnaryServerInterceptor {
	return d.unary(true)
}

func (d *OwnDoor) unary(fresh bool) grpc.UnaryServerInterceptor {
	legacy := d.inner.Unary()
	return func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		if err := d.bindingScopeForm(ctx, info.FullMethod, req); err != nil {
			return nil, err
		}
		if d.questionGoesToItsOwnDecider(ctx, info.FullMethod, req) {
			// Вопрос о правах, у которого нет объекта: решает обработчик —
			// единственный полный решатель «кто вправе спрашивать», и он судит
			// ОБОИХ вызывающих, названного и безымянного. Субъект стоит В ЗАПРОСЕ,
			// а не в области вызова; область, если запрос её всё же назвал,
			// остаётся за дверью — см. godoc CallerAuthorityGatedMethods.
			return handler(ctx, req)
		}
		door := legacy
		if snapshot, ok := authzsnapshot.FromContext(ctx); ok {
			var err error
			door, err = d.unaryForPublication(snapshot)
			if err != nil {
				return nil, err
			}
		}
		// A positive cached verdict alone cannot prove the account is still active.
		if fresh || d.liveObjects {
			door = d.newInner(info.FullMethod).Unary()
		}
		if d.projects != nil && info.FullMethod == iamv1.ProjectService_Get_FullMethodName {
			if get, ok := req.(*iamv1.GetProjectRequest); ok && get.GetProjectId() != "" && callerNamed(ctx) {
				return d.projects.WithProjectGet(ctx, domain.ProjectID(get.GetProjectId()), func(scoped context.Context) (any, error) {
					return door(scoped, req, info, handler)
				})
			}
		}
		return door(ctx, req, info, handler)
	}
}

// Stream — то же на второй полосе.
//
// Стримовых RPC у iam сегодня НОЛЬ, поэтому поправка здесь ничего не решает
// СЕЙЧАС и стоит ради того, чтобы решать, когда предмет появится: полоса без
// поправки при полосе с поправкой — различие, которого никто не принимал.
func (d *OwnDoor) Stream() grpc.StreamServerInterceptor {
	door := d.inner.Stream()
	return func(srv any, ss grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
		if d.questionGoesToItsOwnDecider(ss.Context(), info.FullMethod, nil) {
			return handler(srv, ss)
		}
		if d.liveObjects {
			return d.newInner("").Stream()(srv, ss, info, handler)
		}
		return door(srv, ss, info, handler)
	}
}

// checkAdapter доводит порт отношений iam до порта решателя общего звена и
// применяет плоский надзор администратора облака.
//
// # Почему надзор стоит ЗДЕСЬ, а не в модели
//
// Надзор администратора облака — ПЛОСКИЙ супер-гейт (один факт
// `cluster:<singleton> # system_admin @ <субъект>`), а не вывод модели, и живёт
// он отдельным звеном намеренно: один кортеж — один факт — одна строка аудита.
// Поэтому его применяет САМО каждое место решения о доступе:
//
//   - `service.AuthorizeService.check` — им отвечают краю и шести соседям
//     платформы, чей `pkg/authz.Interceptor` спрашивает iam по сети;
//   - `AllowsVerb`/`AllowsVGet` — собственные читающие стражи iam, тем же
//     вызовом перед вопросом об объекте.
//
// Здесь обёртка пересылала тройку прямо форме. То есть решение о доступе,
// пришедшее к iam ПО СЕТИ, надзор получало, а пришедшее на его собственный
// слушатель — нет: два места об одном предмете внутри одного сервиса, судящие
// одним портом и разным правилом.
//
// # Почему модель этого закрыть не может
//
// У части отношений армы надзора НЕТ НАМЕРЕННО. `iam_user` объявляет
// `token_issuer: subject`: обладать им можно единственным способом — БЫТЬ этим
// человеком, и источников уровня аккаунта у него нет по решению (персональный
// токен делает предъявителя самим человеком во ВСЕХ его аккаунтах, поэтому
// право, взятое внутри одного аккаунта, вышло бы за его границу). Значит машина
// приходит к такому глаголу ЕДИНСТВЕННЫМ путём — плоским надзором, — и дверь без
// надзора отвергает её при любой выдаче. Наблюдалось на учётке первичной
// посадки: чеканка персонального токена отвечала ей `AUTHZ_DENIED`, и посев
// матрицы сквозных проб не доходил до первой суиты.
//
// # Процедура решения — ДОСЛОВНО та, что получают по сети
//
// Три ветви, и они переписаны с `service.AuthorizeService.verdict`, а не
// придуманы: объект не ответил — исход ОШИБКА (надзор не спрашивается, второй
// вопрос неполученного ответа не заменяет); объект разрешил — разрешено; объект
// отказал — решает надзор. Мирить их незачем и нечем: это одна и та же дверь,
// и вызывающий не обязан знать, по сети он пришёл или на слушатель.
//
// Порядок «сначала объект» — обратный `AllowsVerb`, и это выбор: дверь стоит на
// КАЖДОМ публичном вызове, где разрешённый арендатор — обычный случай, и он
// платит ОДИН вопрос. Второй задаётся только там, где первый отказал. Исход от
// порядка не зависит: разрешено ⟺ объект разрешил ЛИБО субъект — администратор
// облака.
//
// РАСХОЖДЕНИЕ С `AllowsVerb` НАЗВАНО, а не заметено: он спрашивает надзор первым
// и потому разрешает администратору на НЕОТВЕТИВШЕМ вопросе об объекте («разрешению
// второе мнение не нужно»). Дверь так не делает — она повторяет `verdict`, ответ
// которого уже получают край и шесть соседей. Дверь, отвечающая по сети одно, а на
// своём слушателе другое, была бы двумя местами об одном предмете.
type checkAdapter struct {
	inner     RelationChecker
	decisions ObjectDecisions
	method    string // from grpc.UnaryServerInfo, never request metadata
}

// ObjectDecisions supplies a scoped reader for exactly one request.
type ObjectDecisions interface {
	WithObjectDecision(context.Context, string, func(RelationChecker, bool) (bool, error)) (bool, error)
}

// AllowMissingUserReset preserves the administrator's NotFound response.
// Only the two login reset actions may ask. An unknown generation of an
// existing user is not proof of absence. Never query grants on a missing ID.
func AllowMissingUserReset(ctx context.Context, reader RelationChecker, subject, id string) (bool, error) {
	if len(id) != domain.ShortIDLen || !strings.HasPrefix(id, domain.PrefixUser) {
		return false, nil
	}
	probe, ok := reader.(interface {
		UserAbsent(context.Context, string) (bool, error)
	})
	if !ok {
		return false, nil
	}
	admin, err := SubjectIsClusterAdminPlainE(ctx, reader, subject)
	if err != nil || !admin {
		return false, err
	}
	return probe.UserAbsent(ctx, id)
}

// ViewerOnSnapshot repeats the public viewer check on a reader that already
// holds the active target and its owner. The actor is always the caller.
func ViewerOnSnapshot(ctx context.Context, checker RelationChecker, subject, object string) (bool, error) {
	if checker == nil || subject == "" || object == "" {
		return false, nil
	}
	return (checkAdapter{inner: checker}).Check(ctx, subject, "viewer", object)
}

func (a checkAdapter) Check(ctx context.Context, subject, relation, object string) (bool, error) {
	if relation == "profile_reader" && strings.HasPrefix(object, "membership:") {
		return a.checkMembershipProfile(ctx, subject, relation, object)
	}
	if a.decisions != nil {
		return a.decisions.WithObjectDecision(ctx, object, func(reader RelationChecker, active bool) (bool, error) {
			if within, err := a.allowsReadLogin(ctx, reader, subject, object, active); err != nil || !within {
				return false, err
			}
			if !active {
				id, user := strings.CutPrefix(object, "iam_user:")
				if user && relation == "identity_suspender" {
					switch a.method {
					case iamv1.UserService_ResetAccessKeys_FullMethodName, iamv1.UserService_ResetSecondFactor_FullMethodName:
						return AllowMissingUserReset(ctx, reader, subject, id)
					}
				}
				return false, nil
			}
			return (checkAdapter{inner: reader}).Check(ctx, subject, relation, object)
		})
	}
	allowed, err := a.inner.Check(ctx, subject, relation, object)
	if err != nil {
		// Вопрос об объекте не ответил. Надзор здесь НЕ спрашивается — ровно
		// так же, как в `verdict`: неполученный ответ не есть ни «да», ни «нет»,
		// и второй вопрос его не заменяет.
		return false, err
	}
	if allowed {
		return true, nil
	}
	if a.isSuperGateQuestion(relation, object) {
		// Вопрос двери СОВПАЛ с вопросом надзора — переспрашивать то же самое
		// незачем: ответ «нет» уже получен выше.
		return false, nil
	}
	admin, adminErr := SubjectIsClusterAdminPlainE(ctx, a.inner, subject)
	if adminErr != nil {
		// Объект ответил «нет», а надзор не ответил вовсе. Отказом это назвать
		// нельзя: субъект мог оказаться администратором.
		return false, adminErr
	}
	return admin, nil
}

// The membership decision includes cluster administrators and checks membership
// liveness. A separate cluster grant cannot override this decision.
func (a checkAdapter) checkMembershipProfile(ctx context.Context, subject, relation, object string) (bool, error) {
	var allowed bool
	var err error
	if a.decisions == nil {
		allowed, err = a.inner.Check(ctx, subject, relation, object)
	} else {
		allowed, err = a.decisions.WithObjectDecision(ctx, object, func(reader RelationChecker, active bool) (bool, error) {
			if within, err := a.allowsReadLogin(ctx, reader, subject, object, active); err != nil || !within {
				return false, err
			}
			if !active {
				return false, nil
			}
			return reader.Check(ctx, subject, relation, object)
		})
	}
	if err == nil && !allowed {
		// corelib's owner text table lacks membership. Its explicit hidden
		// verdict uses the same neutral status as the membership handler.
		return false, authz.ErrHideExistence
	}
	return allowed, err
}

// isSuperGateQuestion — дверь спрашивает ровно то же, что спросил бы надзор.
func (a checkAdapter) isSuperGateQuestion(relation, object string) bool {
	return relation == "system_admin" && object == ClusterObject()
}
