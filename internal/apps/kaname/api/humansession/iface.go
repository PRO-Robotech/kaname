// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package humansession — полоса входа паролем, наша сессия человека, её
// носитель, выход, смена пароля, ответ краю о сессии (фаза Ф3, задача
// PRO-Robotech/kacho#1269; приёмка
// `docs/engineering/acceptance/login-lane-issues-our-session-and-logout-ends-it-server-side.md`)
// и восстановление доступа кодом по почте (фаза Ф5, задача
// PRO-Robotech/kacho#1271; приёмка `docs/engineering/acceptance/recovery-of-access.md`).
//
// # Раскладка
//
// Порты — в этом файле; варианты использования — по глаголу: `issue.go`
// (операция выдачи, зовомая ИЗНУТРИ транзакции выдающего глагола — Д10),
// `login.go`, `logout.go`, `change_password.go`, `form_token.go`, `resolve.go`,
// `recovery_request.go` (запрос кода), `recovery_complete.go` (предъявление
// кода с новым паролем), `dispatch.go` (работа вне пути ответа — Ф5 Р2),
// `own_sessions.go` (свои сессии: перечень, выход из выбранной и из всех, кроме
// текущей — kaname#634).
// Транспорт (HTTP-обработчик полосы формы и gRPC-обработчик `Resolve`) живёт в
// `internal/handler/loginlanehttp` и в `handler.go`; сюда транспорт не течёт.
//
// # Чего здесь нет — и это сказано
//
// Отсечка на предъявлении здесь НЕ применяется: её читает край (Р7, §8 инв. 8).
// `Resolve` отвечает «сессия» либо «сессии нет» и отсечки не видит. На ВЫДАЧЕ
// входа отсечку читает транзакция выдачи (`login.go`, kaname#385): вход,
// накрытый ею, сессии не выдаёт; предъявления это не меняет.
package humansession

import (
	"context"
	"time"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/outboxtypes"
)

// NoSessionReason — ПОЧЕМУ сессии нет. Наружу (краю, предъявителю) причина не
// выходит — она различима только клеткой счётчика и журналом (Ф1-11, Ф1-17,
// Ф3-27). Нулевое значение — сессия ЕСТЬ.
type NoSessionReason string

const (
	// SessionFound — записи есть, срок не вышел, личность не заблокирована.
	SessionFound NoSessionReason = ""
	// NoSessionUnknown — значения хранилище не знает.
	NoSessionUnknown NoSessionReason = "unknown"
	// NoSessionEnded — запись снята выходом либо сменой пароля из другой сессии.
	NoSessionEnded NoSessionReason = "ended"
	// NoSessionExpired — срок вышел.
	NoSessionExpired NoSessionReason = "expired"
	// NoSessionBlocked — запись жива, личность заблокирована администратором.
	NoSessionBlocked NoSessionReason = "blocked"
)

// NoSessionReasons — закрытый перечень причин: клетки счётчика заводятся по
// нему нулём до первого события (форма Ф-е).
func NoSessionReasons() []NoSessionReason {
	return []NoSessionReason{NoSessionUnknown, NoSessionEnded, NoSessionExpired, NoSessionBlocked}
}

// Resolved — сессия вместе с тем, что о её субъекте читает край.
type Resolved struct {
	Session       domain.HumanSession
	User          domain.User
	EmailVerified bool
}

// RecoveryTarget — человек, которому адресован запрос восстановления, вместе с
// подтверждённостью его адреса и наличием строки пароля. Правило выдачи кода
// (kaname#458, Р2): «Код восстановления выдаётся на подтверждённый адрес; на
// неподтверждённый — личности `ACTIVE` без способа входа (предъявление кода
// подтверждает адрес и заводит первый пароль) и записи с паролем в состоянии
// `ACTIVE` либо `PENDING` (предъявление кода подтверждает адрес и заменяет
// пароль; второй фактор, ключи доступа и личные токены записи остаются на ней,
// а запись без них переходит к владельцу ящика со снятием всего, чем в неё
// входили прежде); строке `BLOCKED` и приглашению без пароля неподтверждённый
// адрес кода не даёт».
type RecoveryTarget struct {
	User          domain.User
	EmailVerified bool
	// AddressGeneration changes only when the address itself changes. It
	// distinguishes a returned mailbox from its previous assignment.
	AddressGeneration string
	// HasPassword — у личности есть строка способа входа «пароль». Читается
	// ТЕМ ЖЕ чтением, что личность и подтверждённость (Ф5 Р9 п. 2): лишнее
	// чтение на одной полосе стало бы различием по времени (Р7).
	HasPassword bool
}

// RecoveryMailIntent — намерение отправить письмо восстановления: пишется той же
// транзакцией, что строка кода (Ф5-09). Код уходит в письмо своей формой для
// человека — единственным своим выходом к нему.
type RecoveryMailIntent struct {
	UserID    domain.UserID
	AccountID domain.AccountID
	To        string
	Code      domain.RecoveryCodeValue
	// ExpiresAt совпадает со сроком строки кода, включая задержку выпуска.
	ExpiresAt time.Time
	// ValidFor фиксирует остаток при выпуске. Отправитель использует ExpiresAt.
	ValidFor time.Duration
	// Limit — окно писем адресата (kaname#456): списывается тем же оператором,
	// что ставит письмо; окно полно — ErrLetterWindowFull, письма нет.
	Limit outboxtypes.InviteMailRateLimit
}

// FailureScope — ось счёта неверных предъявлений (Р10): по адресу и по
// источнику.
type FailureScope string

const (
	FailureByAddress FailureScope = "address"
	FailureBySource  FailureScope = "source"
)

// Store — хранилище сессии человека, памяти первой аутентификации и счёта
// неверных предъявлений. Отказы — семейство `internal/errors`.
type Store interface {
	// Resolve — запись по дайджесту носителя на момент now. Причина ненулевая
	// ⇔ сессии нет; тогда Resolved пуст.
	Resolve(ctx context.Context, digest domain.BearerDigest, now time.Time) (Resolved, NoSessionReason, error)
	// CountFailures — неверных предъявлений по оси и ключу с момента since.
	CountFailures(ctx context.Context, scope FailureScope, key string, since time.Time) (int, error)
	// OldestFailureSince — момент самого раннего неверного предъявления в окне
	// (по нему считается `Retry-After`: окно кончается, когда он состарится).
	OldestFailureSince(ctx context.Context, scope FailureScope, key string, since time.Time) (time.Time, bool, error)
	// FirstAuthentication — момент первой аутентификации личности нашей
	// посадкой (Р5). found=false — посадка эту личность ещё не аутентифицировала.
	FirstAuthentication(ctx context.Context, userID domain.UserID) (time.Time, bool, error)
	// RecoveryTarget — человек по адресу вместе с подтверждённостью адреса и
	// наличием строки пароля ОДНИМ чтением (Ф5 Р9 п. 2): обе полосы запроса восстановления (адрес есть · адреса
	// нет) стоят одинаково (Ф5 Р2, Р7). found=false — адреса нет ни у кого.
	RecoveryTarget(ctx context.Context, email domain.Email) (RecoveryTarget, bool, error)
	// SessionsOf — ЖИВЫЕ записи личности на now (без отметки снятия, срок не
	// вышел, момент аутентификации строго позже отсечки личности — kaname#681,
	// правило края) страницей курсора `(created_at, id)` по возрастанию (kaname#634,
	// Р4): size в [0..1000], 0 — умолчание; token — непрозрачный курсор кодека
	// списков службы, пустой — первая страница. Ответ — записи и курсор
	// следующей страницы; пустой ⇔ страница последняя. Негодный курсор либо
	// величина — отказ аргументом (INVALID_ARGUMENT).
	SessionsOf(ctx context.Context, userID domain.UserID, now time.Time, size int32, token string) ([]domain.HumanSession, string, error)
	// Writer открывает транзакцию записи. Вызывающий обязан Commit либо Rollback.
	Writer(ctx context.Context) (Writer, error)
	// SessionSetWriter открывает транзакцию записи, ПЕРВЫМ оператором которой
	// взята строка личности userID замком писателя нескольких сессий этого
	// человека (kaname#340). Так открывает свою транзакцию каждый вариант
	// использования, снимающий прочие записи сессии (`EndOtherSessions`): смена
	// пароля, снятие второго фактора, завершение восстановления. Ею же
	// открывается запрос кода восстановления (kaname#776): сила этого замка
	// конфликтует сама с собой и упорядочивает одновременные запросы одной
	// личности — живой код у неё один.
	//
	// Первым — потому что каждый из них до строк сессии берёт и свои строки
	// (способа входа, фактора, кода восстановления), а удаление личности берёт
	// личность и каскадом — их же. Строка личности, взятая позже них, дала бы
	// встречный порядок с удалением; взятая первой — один порядок «личность →
	// всё прочее» у всех, включая принудительный выход. Пустая личность —
	// строки нет, держать нечего; транзакция открывается той же ценой.
	SessionSetWriter(ctx context.Context, userID domain.UserID) (Writer, error)
	// PersonWriter открывает транзакцию записи, ПЕРВЫМ оператором которой
	// взята строка личности userID ключевым замком (`FOR KEY SHARE`) — той
	// силой, что взяла бы сама проверка внешнего ключа, но РАНЬШЕ любой
	// строки-ребёнка личности (kaname#382). Так открывает свою транзакцию
	// каждый вариант использования, пишущий строки сессии одной личности и не
	// снимающий прочих её записей: выход, повышение, перечеканка запасных
	// кодов. Запрос кода восстановления открывался ею до kaname#776 и ушёл к
	// `SessionSetWriter`: ключевой замок совместим сам с собой и одновременных
	// запросов одной личности не упорядочивает. Выдача входа — не этой
	// дверью (ниже); заведение и подтверждение второго фактора — дверью
	// `EnrollmentWriter`.
	//
	// Удаление личности идёт «личность → дети»: строка `users`, затем каскадом
	// записи сессии, способы входа, отсечки. Писатель, взявший ребёнка раньше
	// личности (строку сессии выходом, строку способа сверкой кода) и
	// берущий личность проверкой внешнего ключа следующей вставки, шёл
	// навстречу: без этого замка 3 взаимные блокировки из 3 прогонов у выхода,
	// подтверждения фактора и перечеканки, жертвой каждый раз удаление
	// (`session_row_writers_identity_deletion_integration_test.go`).
	//
	// Вход с запасным кодом в этот замер НЕ входит: его транзакция выдачи
	// открывается `Writer` и первым оператором берёт строку личности захватом
	// (`LockPersonForLogin`, kaname#385), и сцена входа зелёная, 0 блокировок
	// из 3 — красной она становится, только если снят и тот захват. Этого
	// замка у выдачи нет намеренно: взятый при открытии, он держал бы личность
	// РАНЬШЕ захвата, и удаление, пришедшее между открытием и захватом, ждало бы
	// выдачу, а не давало захвату исход «строки нет» (Р4, исход 3) —
	// KN-OVL-09/3 при нём краснел 6 раундов из 6.
	// Ключевой замок совместим с остальными писателями личности и конфликтует
	// ровно с её удалением. Пустая личность — строки нет, держать нечего.
	PersonWriter(ctx context.Context, userID domain.UserID) (Writer, error)
	// EnrollmentWriter открывает транзакцию записи глагола, РЕШАЮЩЕГО ПО
	// ЗАВЕДЁННОМУ у личности (заведение второго фактора, kaname#747 Р4;
	// kaname#770): ПЕРВЫМ оператором строка личности userID взята замком,
	// несовместимым с любой записью, заводящей способ, — и со вставкой строки
	// ключа (проверка её внешнего ключа `FOR KEY SHARE`), и с подтверждением
	// кода по времени (оно само идёт этой дверью). Заведённое, прочитанное ЭТОЙ
	// транзакцией после замка
	// (`LoginMethod`, `AccessKeyEnrolled`), до её фиксации не меняется. Замок
	// включает конфликты писателя нескольких сессий и удаления личности.
	// Пустая личность — строки нет, держать нечего.
	EnrollmentWriter(ctx context.Context, userID domain.UserID) (Writer, error)
}

// Writer — одна транзакция записи. Всё, что глагол делает «одним исходом»
// (Р4, Р6, Ф3-47), делает через ОДИН Writer.
type Writer interface {
	// LockPersonForLogin — захват строки личности транзакцией выдачи входа
	// (kaname#385, Р4): строка берётся замком `FOR SHARE`, и ПОСЛЕ этого
	// отдельным оператором читается стоящая отсечка личности. Замок конфликтует
	// с писателем нескольких сессий (принудительный выход, смена пароля) и с
	// удалением личности, совместим со вторым захватом и с проверкой внешнего
	// ключа. Отсечка, прочитанная после ожидания замка, видит выход,
	// зафиксированный за это ожидание; оператор, берущий замок, его не видит.
	//
	// Исходов четыре, и различаются они формой ответа: (T, true, nil) — строка
	// взята, отсечка T в разрешении хранилища; (_, false, nil) — строка взята,
	// отсечки нет; `NOT_FOUND` — строки нет; прочая ошибка — операция не
	// ответила. Пустая личность — отказ аргументом без обхода базы.
	LockPersonForLogin(ctx context.Context, userID domain.UserID) (revokeBefore time.Time, hasCutoff bool, err error)
	// HoldAccessKeyForLogin — строка ключа keyID личности userID, взятая
	// транзакцией выдачи входа ключом ПОСЛЕ захвата личности (kaname#669, Р8,
	// Р15) ключевым замком (`FOR KEY SHARE`). Вход читает строку ключа и
	// сдвигает счётчик своими транзакциями раньше выдачи; снятие ключа,
	// зафиксированное между ними, гасит записи сессии человека, но запись,
	// выданную после него, не задело бы. Поэтому существование ключа судит сама
	// выдача, и судит его база: замок конфликтует с удалением строки, а
	// оператор, читающий после захвата личности, видит снятие, зафиксированное
	// за ожидание захвата (снятие держит личность первым оператором).
	//
	// Исходов три: nil — строка взята; `NOT_FOUND` — строки нет (снята либо
	// принадлежит другому); прочая ошибка — операция не ответила. Позванная без
	// захвата этой личности в той же транзакции — отказ без обхода базы:
	// порядок «личность → ключ» общий со снятием, и обратный дал бы встречный.
	HoldAccessKeyForLogin(ctx context.Context, userID domain.UserID, keyID domain.AccessKeyID) error
	// InsertSession кладёт запись; дайджест носителя уникален (23505 →
	// ALREADY_EXISTS; при 256 битах случайности это наша ошибка, а не гонка).
	InsertSession(ctx context.Context, s domain.HumanSession, digest domain.BearerDigest) error
	// RememberFirstAuthentication — запись на личность, МЕНЬШИЙ из двух моментов
	// (Р5): при стоящей записи не поднимает никогда.
	RememberFirstAuthentication(ctx context.Context, userID domain.UserID, at time.Time) error
	// FirstAuthentication — то же чтение внутри транзакции.
	FirstAuthentication(ctx context.Context, userID domain.UserID) (time.Time, bool, error)
	// EndSession снимает запись выходом: ended=false — записи нет либо она уже
	// снята (второй выход ничего не пишет — Ф1-18).
	EndSession(ctx context.Context, id domain.HumanSessionID, at time.Time, reason string) (ended bool, err error)
	// EndOtherSessions снимает ВСЕ прочие живые записи личности, кроме keep
	// (Ф1-15, Ф1-65); отвечает числом снятых.
	EndOtherSessions(ctx context.Context, userID domain.UserID, keep domain.HumanSessionID, at time.Time, reason string) (int, error)
	// EndOwnSession снимает ОДНУ запись target, если она — живая (не снята, срок
	// на now не вышел) запись личности userID (kaname#634, Р5): владение,
	// живость и срок решает ТОТ ЖЕ оператор, что снимает (ban #10), и выданное
	// в записи отзывается той же транзакцией (kaname#313). ended=false — такой
	// живой записи у личности нет (чужая, неизвестная, снятая, истёкшая).
	EndOwnSession(ctx context.Context, userID domain.UserID, target domain.HumanSessionID, now time.Time, reason string) (ended bool, err error)
	// EndOtherLiveSessions снимает все прочие ЖИВЫЕ записи личности, кроме keep
	// (kaname#634, Р7), и отзывает выданное в них (kaname#313); истёкшие не
	// снятые записи не трогает — они не «сессии», которые человек видит в
	// перечне. Отвечает идентификаторами снятых.
	EndOtherLiveSessions(ctx context.Context, userID domain.UserID, keep domain.HumanSessionID, now time.Time, reason string) ([]domain.HumanSessionID, error)
	// SessionLive — жива ли запись id личности userID на now. Читается ПОСЛЕ
	// замка писателя нескольких сессий (`SessionSetWriter`): запись, снятая
	// встречным писателем за ожидание замка, видна снятой (Р7).
	SessionLive(ctx context.Context, userID domain.UserID, id domain.HumanSessionID, now time.Time) (bool, error)
	// RotateBearer перевыпускает носитель записи (Ф11 Р5): прежний дайджест
	// перестаёт находить запись, момент аутентификации и срок прежние, момент
	// последнего предъявления сдвигается на presentedAt.
	RotateBearer(ctx context.Context, id domain.HumanSessionID, digest domain.BearerDigest, presentedAt time.Time) error
	// PresentInSession — предъявление способа ВНУТРИ сессии (Ф11 Р5, Ф12):
	// множество предъявленного, уровень, новый дайджест носителя и момент
	// последнего предъявления — одной записью на живой строке; момент
	// аутентификации и срок не трогаются.
	//
	// candidate — уровень, который правило выводит из множества вызывающего;
	// ЗАПИСЬ уровня решает оператор, с условием на прежнее значение
	// (kaname#343): кандидат ниже записанного запись не понижает (Ф11 Р2), выше
	// — поднимает. Множество предъявленного накапливается тем же оператором:
	// способ, предъявленный конкурентом между чтением и записью, не теряется.
	// Ответ — то, что ЛЕГЛО, и копии уровня читают его, а не кандидата.
	// Кардинальность судит тот же оператор: строки нет либо она снята —
	// NOT_FOUND.
	PresentInSession(ctx context.Context, id domain.HumanSessionID, methods []string, candidate string, digest domain.BearerDigest, presentedAt PresentationTime) (PresentedRecord, error)
	// UpsertCutoff — операция записи отсечки (§4.1 п.17): момент монотонен;
	// причина и актор идут за ПРИНЯТЫМ моментом, на равных стоит последняя.
	UpsertCutoff(ctx context.Context, u domain.UserTokenRevocation, revokedBy domain.UserID) error
	// RewritePasswordVerifier заменяет только проверенное при входе значение
	// активного пароля. false означает, что оно уже не текущее (PWV-10).
	RewritePasswordVerifier(ctx context.Context, user domain.UserID, expected, next domain.LoginVerifier) (bool, error)
	// ReplaceLoginVerifier меняет пароль явно. replaced=false — строки способа нет.
	ReplaceLoginVerifier(ctx context.Context, m domain.LoginMethod) (replaced bool, err error)
	// PutLoginVerifier — «заменить материал либо завести строку» одним
	// оператором (Ф5 Р5 ветвь «строки нет», Ф5-34; Р9 п. 4): created=true —
	// строки пароля не было, и её завёл этот оператор.
	PutLoginVerifier(ctx context.Context, m domain.LoginMethod) (created bool, err error)
	// MarkEmailVerified — отметка на подтверждённое значение адреса: сверка
	// адреса и запись — один оператор. marked=false — адрес строки уже не тот.
	// Вызывающих два: глагол подтверждения (Ф6) и завершение восстановления,
	// заводящее первый пароль (Ф5 Р9 п. 3).
	MarkEmailVerified(ctx context.Context, userID domain.UserID, email domain.Email, at time.Time) (marked bool, err error)
	// CloseRecoveryPath снимает отметку открытого пути восстановления — тем же
	// исходом, что заводит первый пароль (пара `active-identity-has-a-way-in.md`
	// AWI-10, Ф5-30). Единственный снимающий оператор.
	CloseRecoveryPath(ctx context.Context, userID domain.UserID) error
	// EnrollLoginMethod — ЗАВЕДЕНИЕ строки способа входа существующим
	// оператором вставки (приёмка A7 Р3, Р4; kaname#213): enrolled=false —
	// строка этого вида у человека уже есть. Решает ключ строки хранилища
	// («человек, вид»), а не проверка перед вставкой: из двух одновременных
	// заведений проходит одно.
	EnrollLoginMethod(ctx context.Context, m domain.LoginMethod) (enrolled bool, err error)
	// LoginMethod — строка способа входа человека данного вида, прочитанная
	// ЭТОЙ транзакцией: то же чтение, что `loginmethod.Store.Get` (NOT_FOUND —
	// строки нет), но соединением открытой транзакции, а не вторым из пула —
	// вложенного захвата соединения у него нет (шапка `completed_login.go`).
	LoginMethod(ctx context.Context, userID domain.UserID, kind domain.LoginMethodKind) (domain.LoginMethod, error)
	// AccessKeyEnrolled — есть ли у человека хоть одна строка ключа доступа,
	// прочитанная ЭТОЙ транзакцией (то же чтение, что
	// `loginmethod.Store.AccessKeyEnrolled`, без второго соединения).
	AccessKeyEnrolled(ctx context.Context, userID domain.UserID) (bool, error)
	// RecordFailure — одно неверное предъявление по оси и ключу.
	RecordFailure(ctx context.Context, scope FailureScope, key string, at time.Time) error
	// ResetFailures снимает счёт по оси и ключу (успешный вход обнуляет счёт по
	// адресу — Р10).
	ResetFailures(ctx context.Context, scope FailureScope, key string) error
	// EmitAudit — событие аудита в очередь той же транзакцией (форма Ф-м).
	EmitAudit(ctx context.Context, ev outboxtypes.AuditEvent) error

	// --- восстановление доступа (Ф5) ---

	// InsertRecoveryCode кладёт строку кода (свёртку, не значение — Р1).
	InsertRecoveryCode(ctx context.Context, c domain.RecoveryCode) error
	// SupersedeRecoveryCodes снимает неприменённые коды личности: живой код у
	// личности один, и новый запрос вытесняет прежний. Отвечает числом снятых.
	SupersedeRecoveryCodes(ctx context.Context, userID domain.UserID) (int, error)
	// ConsumeRecoveryCode — ОДИН оператор применения (Р1, Ф5-05): строка
	// личности с этой свёрткой, ещё не применённая и не истёкшая на now,
	// получает отметку применения. found=false — такого кода нет, он применён
	// либо истёк; различать это вызывающему незачем — отказ один (Ф5-04, Ф5-07).
	ConsumeRecoveryCode(ctx context.Context, userID domain.UserID, digest domain.CodeDigest, now time.Time) (domain.RecoveryCode, bool, error)
	// EmitRecoveryMail — намерение отправить письмо восстановления той же
	// транзакцией, что строка кода (Ф5-09, Р3), ПОСЛЕ списания окна писем
	// адресата тем же оператором (kaname#456); окно полно —
	// ErrLetterWindowFull. Адрес письма судится ЭТОЙ транзакцией, до списания
	// окна: адрес, который личности на момент записи уже не принадлежит, —
	// ErrRecoveryAddressMoved, письма и кода нет (kaname#776, Р4).
	EmitRecoveryMail(ctx context.Context, in RecoveryMailIntent) error
	// InsertRecoveryCompletion — журнал завершений по ключу потока (Р4, форма
	// Ф-а): inserted=false — ключ уже стоит, побочных записей делать нельзя.
	InsertRecoveryCompletion(ctx context.Context, rc domain.RecoveryCompletion) (inserted bool, err error)

	// --- второй фактор (Ф12, kacho#1281) — операторы над таблицей способов
	// входа; каждый живёт в адаптере таблицы секрета, писатель сессии их
	// делегирует. Инварианты держит база (ban #10): ключ «человек, вид»,
	// условные операторы, замок строки набора.

	// UpsertPendingTOTP — ОДИН оператор заведения под ключом «человек, вид»
	// (Ф12-05, F4d-14 в части исхода): строки нет — вставка `pending`; строка
	// `pending` — замена секрета и момента заведения; строка `active` —
	// accepted=false, ничего не записано. Проверки перед вставкой нет.
	UpsertPendingTOTP(ctx context.Context, m domain.LoginMethod) (accepted bool, err error)
	// ActivateTOTP — CAS подтверждения (Ф12-07): строка `pending` с ЭТИМ моментом
	// заведения (pendingSince — версия строки) становится `active` с принятым
	// шагом и моментом подтверждения; activated=false — строки `pending` того
	// заведения нет (уже `active`, заменена, снята).
	ActivateTOTP(ctx context.Context, userID domain.UserID, pendingSince time.Time, step int64, at time.Time) (activated bool, err error)
	// ReplaceLookupSet — набор запасных кодов целиком: вставка либо замена
	// строки `lookup_secret` (Ф12 Р6: перечеканка заменяет набор целиком).
	ReplaceLookupSet(ctx context.Context, m domain.LoginMethod) error
	// LockLookupSet — строка набора ПОД ЗАМКОМ до конца транзакции
	// (сериализация чтения-изменения-записи набора, Ф12-24): сравнение и
	// потребление идут под ним. found=false — набора нет.
	LockLookupSet(ctx context.Context, userID domain.UserID) (domain.LoginMethod, bool, error)
	// ConsumeLookupElement — снятие ОДНОГО элемента набора по его значению
	// (Ф12-23) и момент траты at тем же оператором (kaname#827, SUA Р6):
	// consumed=false — такого элемента в наборе нет, и момент не тронут.
	ConsumeLookupElement(ctx context.Context, userID domain.UserID, element string, at time.Time) (consumed bool, err error)
	// RecordAcceptedStep — условная запись принятого шага (Ф12 Р5, Ф12-22) и
	// момента предъявления at тем же условным оператором (kaname#827, SUA Р6):
	// проходит, когда строка `active` и шаг старше последнего принятого;
	// recorded=false — повтор либо младший шаг либо строка не `active`.
	RecordAcceptedStep(ctx context.Context, userID domain.UserID, step int64, at time.Time) (recorded bool, err error)
	// RemoveSecondFactor — строки `totp` (`active`) и `lookup_secret` сняты
	// одним оператором (Ф12-28, Ф12-30); removed=false — заведённого фактора
	// нет, и строка `pending` при этом НЕ тронута (матрица Р4).
	RemoveSecondFactor(ctx context.Context, userID domain.UserID) (removed bool, err error)

	// AdvanceSignCount — сдвиг счётчика подписи и момента предъявления ключа
	// доступа ЭТОЙ транзакцией (kaname#827, замысел §2.3): тот же оператор, что
	// у хранилища ключей (Ф7 Р6), — с условием на прежнее значение, а при
	// «0 → 0» двигается только момент. advanced=false — сдвиг проигран
	// другому утверждению того же ключа либо строки ключа больше нет; откат
	// транзакции снимает и сдвиг, и предъявление.
	AdvanceSignCount(ctx context.Context, id domain.AccessKeyID, expected, reported uint32, usedAt time.Time) (advanced bool, err error)

	Commit(ctx context.Context) error
	Rollback(ctx context.Context) error
}

// RecoveryCompletionStore — хранилище транзакции исхода завершения
// восстановления (kaname#458, Р3, Р4).
type RecoveryCompletionStore interface {
	// RecoveryCompletionWriter открывает транзакцию исхода, ПЕРВЫМ оператором
	// которой взята строка личности userID замком писателя нескольких сессий —
	// той же дверью, что `Store.SessionSetWriter`, и той же ценой у пустой
	// личности: до точки решения полосы «адрес есть» и «адреса нет» делают одну
	// работу хранилища.
	RecoveryCompletionWriter(ctx context.Context, userID domain.UserID) (RecoveryCompletionWriter, error)
}

// RecoveryCompletionWriter — транзакция исхода завершения восстановления:
// операторы обычного восстановления (`Writer`) и операторы перехода записи к
// владельцу ящика (kaname#458, Р3) над ОДНОЙ транзакцией. Отказ любого из них
// откатывает исход целиком, и код остаётся годным (Ф5-33).
type RecoveryCompletionWriter interface {
	Writer
	// AddressVerified — стоит ли у личности отметка подтверждения адреса,
	// прочитанная ЭТОЙ транзакцией ПОСЛЕ захвата строки личности (Р4): ветвь
	// исхода решает она, а не чтение адреса до транзакции (запрет #10).
	// Пустая личность — отказ аргументом без обхода базы.
	AddressVerified(ctx context.Context, userID domain.UserID) (bool, error)
	// UserTokenHeld — есть ли у личности хоть одна строка личного токена
	// (удостоверение человека любого вида: ключ утверждения клиента либо
	// базовый секрет, независимо от срока), прочитанная ЭТОЙ транзакцией после
	// захвата строки личности (Р3 п. 2, Р4). Вместе с заведёнными вторым
	// фактором и ключом доступа (`LoginMethod`, `AccessKeyEnrolled` того же
	// писателя) она решает ветвь исхода неподтверждённой записи.
	UserTokenHeld(ctx context.Context, userID domain.UserID) (bool, error)
	// RetireStartedEnrolmentsOf снимает начатые и не завершённые заведения
	// записи без удостоверений (Р3 п. 2, ветвь перехода): строку генератора в
	// состоянии «начато» и неиспользованные испытания регистрации ключа
	// доступа. Заведённых удостоверений оператор не касается по построению:
	// каждое снятие — один оператор, суженный личностью и состоянием «начато».
	RetireStartedEnrolmentsOf(ctx context.Context, userID domain.UserID) (RetiredEnrolments, error)
	// ActivateInviteOnVerification — активация приглашения той же функцией, что
	// в исходе подтверждения (`#456` Р11 п. 2), и только живого: срок и снятие
	// судятся в условии оператора активации. ErrInviteNotValid — приглашение
	// истекло, снято либо строка уже не `PENDING`.
	ActivateInviteOnVerification(ctx context.Context, pending domain.User) (InviteActivation, error)
}

// RetiredEnrolments — сколько начатых заведений снял переход записи, по видам.
// Наружу не выходит: число идёт в журнал службы.
type RetiredEnrolments struct {
	SecondFactorRows       int64
	AccessKeyChallengeRows int64
}

// AccessKeyLoginStore — хранилище ПОЛОСЫ ВХОДА ключом (Ф13 Р2, Р3, Р13).
//
// ГРАНИЦА НАЗВАНА. Полоса входа человека не знает: она обнаруживает его по
// предъявленному удостоверению. Поэтому испытание здесь привязано к КОНТЕКСТУ
// ФОРМЫ, а не к человеку, и живёт в своей таблице — инвариант испытаний
// церемоний Ф7 («строка принадлежит вызывающему») этим не ослабляется.
// Моменты выдачи, срока и предъявления испытания ставит хранилище своими
// часами: испытание выдаёт одна реплика, предъявляют другой.
type AccessKeyLoginStore interface {
	// IssueChallenge кладёт выданное испытание сроком ttl, ЗАМЕЩАЯ живое
	// испытание того же контекста одним оператором (Ф13-03): отказа под
	// одновременной выдачей на том же контексте нет — живым остаётся позднее.
	IssueChallenge(ctx context.Context, c domain.AccessKeyLoginChallenge, ttl time.Duration) error
	// ConsumeChallenge — ОДИН оператор однократности (Ф13-08): строка этого
	// контекста, не потреблённая и не истёкшая, получает отметку.
	// consumed=false — её нет, она потреблена, истекла либо выдана другому
	// контексту; различать это вызывающему незачем — отказ один (Р7).
	ConsumeChallenge(ctx context.Context, challenge []byte, formContext string) (consumed bool, err error)
	// KeyByCredentialID — строка ключа по идентификатору удостоверения;
	// found=false — строки нет. Снятый ключ и «удостоверения не было» суть
	// одно состояние (Р15).
	KeyByCredentialID(ctx context.Context, credentialID []byte) (domain.AccessKey, bool, error)
	// AdvanceSignCount — атомарный сдвиг счётчика и момента предъявления с
	// условием на прежнее значение (Ф7 Р6): advanced=false — проигравший.
	AdvanceSignCount(ctx context.Context, id domain.AccessKeyID, expected, reported uint32, usedAt time.Time) (advanced bool, err error)
	// UserOf — человек, которому принадлежит найденная строка ключа: ему и
	// выдаётся сессия (Р3). Нет человека — NOT_FOUND.
	UserOf(ctx context.Context, id domain.UserID) (domain.User, error)
}

// StepUpChallengeStore — хранилище ветви ключа ЦЕРЕМОНИИ ПОВЫШЕНИЯ
// (kaname#827, приёмка SUA Р2, Р3; замысел §2.1): свои испытания, привязанные к
// записи сессии, плюс чтения строк ключа ТЕМИ ЖЕ операторами, что у хранилища
// ключей — второй реализации чтения строки ключа в дереве не заводится.
// Моменты приходят параметром — часами службы, как у испытаний Ф7.
type StepUpChallengeStore interface {
	// IssueStepUpChallenge кладёт выданное испытание, ЗАМЕЩАЯ живое испытание
	// той же записи сессии одним оператором: живым остаётся позднее, прежнее
	// значение в хранилище не остаётся ни в каком виде.
	IssueStepUpChallenge(ctx context.Context, c domain.StepUpChallenge) error
	// ConsumeStepUpChallenge — ОДИН условный оператор однократности по паре
	// (сессия, испытание): строка, не предъявленная и не истёкшая на now,
	// получает отметку. consumed=false — ничего не отмечено.
	ConsumeStepUpChallenge(ctx context.Context, session domain.HumanSessionID, challenge []byte, now time.Time) (consumed bool, err error)
	// StepUpChallengeState — классифицирующее чтение той же пары после
	// несгоревшего испытания: оно лишь называет причину, решение о годности
	// принял оператор однократности.
	StepUpChallengeState(ctx context.Context, session domain.HumanSessionID, challenge []byte, now time.Time) (domain.StepUpChallengeState, error)
	// KeyByCredentialID — строка ключа по идентификатору удостоверения;
	// found=false — строки нет (снятый ключ и «удостоверения не было» — одно).
	KeyByCredentialID(ctx context.Context, credentialID []byte) (domain.AccessKey, bool, error)
	// CredentialIDsOf — удостоверения человека для `allowCredentials`, в
	// порядке `(created_at, id)`.
	CredentialIDsOf(ctx context.Context, userID domain.UserID) ([][]byte, error)
}

// EnrollmentSweeper — порт уборки неподтверждённых заведений второго фактора
// (Ф12-44): строки `pending`, чей срок (окно Р8 от момента заведения) истёк,
// — `confirm` их уже не примет ни при каком коде.
type EnrollmentSweeper interface {
	SweepExpiredEnrollments(ctx context.Context, window time.Duration, batch int) (int64, bool, error)
}

// FailureSweeper / SessionSweeper — порты уборки (форма Ф-ж): записи, которые
// `Resolve` уже не обслужит ни при каком носителе, и следы неверных
// предъявлений старше самого длинного окна.
type SessionSweeper interface {
	SweepUnservableSessions(ctx context.Context, grace time.Duration, batch int) (int64, bool, error)
}

type FailureSweeper interface {
	SweepAgedFailures(ctx context.Context, grace time.Duration, batch int) (int64, bool, error)
}

// RecoveryCodeSweeper — порт уборки кодов восстановления: применённые и
// истёкшие строки, которые оператор применения уже не обслужит.
type RecoveryCodeSweeper interface {
	SweepUnservableRecoveryCodes(ctx context.Context, grace time.Duration, batch int) (int64, bool, error)
}

// PresentedRecord — то, что легло в запись сессии предъявлением внутри неё
// (`Writer.PresentInSession`): накопленное множество предъявленного и уровень
// после условия на прежнее значение.
type PresentedRecord struct {
	Methods []string
	Level   string
}
