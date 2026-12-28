// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

// human_session_repo.go — адаптер хранилища сессии человека, памяти первой
// аутентификации и следов неверных предъявлений (фаза Ф3, задача
// PRO-Robotech/kacho#1269). Порт — `internal/apps/kaname/api/humansession`.
//
// # Что этот файл НЕ называет — и почему
//
// Таблицу способа входа (`user_login_methods`) называет только её адаптер
// (`login_method_repo.go`, гейт `TestLoginVerifierStaysInside`). Замещение
// материала внутри транзакции этого адаптера поэтому ДЕЛЕГИРУЕТСЯ функции
// того файла (`replaceLoginVerifierTx`), и чтение строки способа той же
// транзакцией — тоже (`getLoginMethod`): здесь ни имени таблицы, ни выхода
// материала нет.
//
// Операцию записи отсечки этот файл тоже не переписывает: она одна на дерево
// (`subjectCutoffRowSQL`, §4.1 п.17), и зовут её все писатели ОДНОЙ дверью
// `upsertSubjectCutoff` — она кладёт ОБЕ записи отсечки (kaname#313). Чтение
// отсечки — тоже не своё: захват строки личности входа читает её оператором
// читателя отсечки (`revokedBeforeQ`, kaname#385).

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/humansession"
	internaliam "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/internal_iam"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/localadmission"
	"github.com/PRO-Robotech/kaname/internal/outboxtypes"
)

// HumanSessionRepo — хранилище сессии на пуле.
type HumanSessionRepo struct {
	pool            *pgxpool.Pool
	recoveryWriters localadmission.Writers
	recoverySlots   chan struct{}
}

// NewHumanSessionRepo — адаптер поверх пула.
func NewHumanSessionRepo(pool *pgxpool.Pool) *HumanSessionRepo {
	repo := &HumanSessionRepo{pool: pool}
	if pool != nil {
		width := int(pool.Config().MaxConns)
		repo.recoverySlots = make(chan struct{}, min(width, max(2, width/2)))
	}
	return repo
}

// resolveSQL — запись по свёртке носителя вместе с тем, что о субъекте читает
// край. Срок и снятие судятся ЗДЕСЬ по переданному моменту, а не `now()` базы:
// часы — у вызывающего (форма Ф-д).
const resolveSQL = `
	SELECT s.id, s.user_id, s.authenticated_at, s.last_presented_at, s.expires_at,
	       s.assurance_level, s.presented_methods,
	       s.ended_at, s.created_at,
	       u.account_id, u.external_id, u.email, u.display_name, u.invite_status,
	       u.invited_by, u.created_at, u.labels, u.email_verified_at
	  FROM human_sessions s
	  JOIN users u ON u.id = s.user_id
	 WHERE s.bearer_digest = $1`

// Resolve — см. порт. Порядок причин несущий: снятая строка отвечает
// «снята» и тогда, когда срок вышел; истёкшая — «истекла» и у заблокированной
// личности; блокировка судится последней. Порядок закреплён пробой Ф3-10.
func (r *HumanSessionRepo) Resolve(ctx context.Context, digest domain.BearerDigest, now time.Time) (humansession.Resolved, humansession.NoSessionReason, error) {
	if digest == "" {
		return humansession.Resolved{}, humansession.NoSessionUnknown, nil
	}
	var (
		out         humansession.Resolved
		endedAt     *time.Time
		invitedBy   *string
		labels      []byte
		emailVerAt  *time.Time
		methods     []string
		inviteState string
		home        *string
	)
	err := r.pool.QueryRow(ctx, resolveSQL, string(digest)).Scan(
		&out.Session.ID, &out.Session.UserID, &out.Session.AuthenticatedAt, &out.Session.LastPresentedAt,
		&out.Session.ExpiresAt, &out.Session.AssuranceLevel, &methods,
		&endedAt, &out.Session.CreatedAt,
		&home, &out.User.ExternalID, &out.User.Email, &out.User.DisplayName, &inviteState,
		&invitedBy, &out.User.CreatedAt, &labels, &emailVerAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return humansession.Resolved{}, humansession.NoSessionUnknown, nil
	}
	if err != nil {
		return humansession.Resolved{}, "", mapErr(err, "HumanSession.Resolve", "")
	}
	switch {
	case endedAt != nil:
		return humansession.Resolved{}, humansession.NoSessionEnded, nil
	case out.Session.Expired(now):
		return humansession.Resolved{}, humansession.NoSessionExpired, nil
	case !domain.InviteStatus(inviteState).MaySignInToOwnLane():
		// Заблокированная — и всякая иная, кроме активной и приглашённой:
		// живая сессия бывает у активной личности (F4d-30, Ф3-10 N4) и у
		// приглашённого, зарегистрировавшегося адресом приглашения, — в
		// положении подтверждения (kaname#456, Р11 п. 1).
		return humansession.Resolved{}, humansession.NoSessionBlocked, nil
	}
	out.Session.PresentedMethods = methods
	out.User.ID = out.Session.UserID
	out.User.AccountID = homeAccount(home)
	out.User.InviteStatus = domain.InviteStatus(inviteState)
	if invitedBy != nil {
		out.User.InvitedBy = domain.UserID(*invitedBy)
	}
	if len(labels) > 0 {
		lbl, lerr := unmarshalLabels(labels)
		if lerr == nil {
			out.User.Labels = lbl
		}
	}
	out.EmailVerified = emailVerAt != nil
	return out, humansession.SessionFound, nil
}

// CountFailures — см. порт.
func (r *HumanSessionRepo) CountFailures(ctx context.Context, scope humansession.FailureScope, key string, since time.Time) (int, error) {
	var n int
	err := r.pool.QueryRow(ctx,
		`SELECT count(*) FROM login_failures WHERE scope = $1 AND key = $2 AND failed_at > $3`,
		string(scope), key, since).Scan(&n)
	if err != nil {
		return 0, mapErr(err, "LoginFailures.Count", "")
	}
	return n, nil
}

// OldestFailureSince — см. порт. `min` над пустым набором — NULL: «нет ни
// одного», а не ошибка.
func (r *HumanSessionRepo) OldestFailureSince(ctx context.Context, scope humansession.FailureScope, key string, since time.Time) (time.Time, bool, error) {
	var at *time.Time
	err := r.pool.QueryRow(ctx,
		`SELECT min(failed_at) FROM login_failures WHERE scope = $1 AND key = $2 AND failed_at > $3`,
		string(scope), key, since).Scan(&at)
	if err != nil {
		return time.Time{}, false, mapErr(err, "LoginFailures.Oldest", "")
	}
	if at == nil {
		return time.Time{}, false, nil
	}
	return *at, true, nil
}

// sessionsOfSQL — живые записи личности на момент $2 (без отметки снятия, срок
// позже $2, не отсечены отсечкой личности) после курсора ($3, $4) в порядке
// выдачи (kaname#634, Р4). Срок судится переданным моментом, а не `now()` базы:
// часы — у вызывающего (форма Ф-д), как у `Resolve`. Порядок `(created_at, id)`
// — порядок курсора службы; строки одной личности ищет индекс
// `human_sessions_user_id_idx`.
//
// # Отсечка — в операторе, до предела страницы (kaname#681)
//
// Сбросы распорядителем (ключей, второго фактора), принудительный выход и
// смена пароля записей сессии не снимают — отсекают: край отвергает носителя
// записи, аутентифицированной НЕ позже отсечки личности. Перечень, не судящий
// отсечку, показывал бы такую запись живой. Предикат — ТОТ ЖЕ текст, что у
// выдачи церемонии (`sessionCutOffBySubjectSQL`, алиас `s`, сравнение
// включающее, как у края): второго написания сравнения нет. Он стоит в
// условии выборки, а не фильтром после чтения: иначе страница была бы короче
// предела при непустом курсоре, и курсор указывал бы на скрытую строку.
const sessionsOfSQL = `
	SELECT s.id, s.user_id, s.authenticated_at, s.last_presented_at, s.expires_at,
	       s.assurance_level, s.presented_methods, s.user_agent, s.created_at
	  FROM human_sessions s
	 WHERE s.user_id = $1 AND s.ended_at IS NULL AND s.expires_at > $2
	   AND NOT ` + sessionCutOffBySubjectSQL + `
	   AND (s.created_at, s.id) > ($3::timestamptz, $4::text)
	 ORDER BY s.created_at, s.id
	 LIMIT $5`

// SessionsOf — см. порт. Курсор и величина страницы судятся здесь ещё раз
// (авторитетный повтор проверки на границе приложения): мусор — отказ
// аргументом, а не молчаливая обрезка.
func (r *HumanSessionRepo) SessionsOf(ctx context.Context, userID domain.UserID, now time.Time, size int32, token string) ([]domain.HumanSession, string, error) {
	limit, err := effectivePageSize(size)
	if err != nil {
		return nil, "", err
	}
	var (
		afterTS time.Time
		afterID string
	)
	if token != "" {
		afterTS, afterID, err = decodePageToken(token)
		if err != nil {
			return nil, "", iamerr.Wrapf(iamerr.ErrInvalidArg, "Illegal argument pageToken: malformed")
		}
	}
	rows, err := r.pool.Query(ctx, sessionsOfSQL, string(userID), now, afterTS, afterID, limit+1)
	if err != nil {
		return nil, "", mapErr(err, "HumanSession.SessionsOf", string(userID))
	}
	defer rows.Close()
	var out []domain.HumanSession
	for rows.Next() {
		var (
			s       domain.HumanSession
			methods []string
			client  *string
		)
		if err := rows.Scan(&s.ID, &s.UserID, &s.AuthenticatedAt, &s.LastPresentedAt, &s.ExpiresAt,
			&s.AssuranceLevel, &methods, &client, &s.CreatedAt); err != nil {
			return nil, "", mapErr(err, "HumanSession.SessionsOf", string(userID))
		}
		s.PresentedMethods = methods
		if client != nil {
			s.Client = domain.NewClientDescription(*client)
		}
		out = append(out, s)
	}
	if err := rows.Err(); err != nil {
		return nil, "", mapErr(err, "HumanSession.SessionsOf", string(userID))
	}
	next := ""
	if int64(len(out)) > limit {
		last := out[limit-1]
		next = encodePageToken(last.CreatedAt, string(last.ID))
		out = out[:limit]
	}
	return out, next, nil
}

// FirstAuthentication — см. порт.
func (r *HumanSessionRepo) FirstAuthentication(ctx context.Context, userID domain.UserID) (time.Time, bool, error) {
	return firstAuthenticationQ(ctx, r.pool, userID)
}

type rowQuerier interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

func firstAuthenticationQ(ctx context.Context, q rowQuerier, userID domain.UserID) (time.Time, bool, error) {
	var at time.Time
	err := q.QueryRow(ctx, `SELECT first_authenticated_at FROM human_first_authentications WHERE user_id = $1`,
		string(userID)).Scan(&at)
	if errors.Is(err, pgx.ErrNoRows) {
		return time.Time{}, false, nil
	}
	if err != nil {
		return time.Time{}, false, mapErr(err, "HumanFirstAuthentication.Get", string(userID))
	}
	return at, true, nil
}

// beginHumanSessionWriter — ЕДИНСТВЕННОЕ открытие транзакции писателя сессии,
// и открывает оно её на НАЗВАННОМ уровне писателей церемонии
// (`ceremonyWriterTx()`), а не на умолчании сессии (kaname#316).
//
// Снятие записи отзывает выданное в ней (`revokeFamiliesOfSessionsTx`) в этой
// же транзакции, и исход снятия против одновременной выдачи решает её уровень:
// на названном отзыв идёт своим новым снимком и видит семейство, заведённое
// выдачей, на которой снятие стояло; на унаследованном `repeatable read` или
// `serializable` снимок один на транзакцию, и то же семейство оставалось бы
// неотозванным при снятой записи (раздел «Выдача против снятия сессии» у
// `ceremonyWriterTx`).
//
// Двери, отдающие эту транзакцию, — `Writer`, `SessionSetWriter`,
// `ForceLogoutWriter` и регистрация (`RegistrationStore.Writer`); построить
// писателя сессии мимо этого открытия перепись пакета не даёт
// (`ceremony_writer_openers_test.go`).
func beginHumanSessionWriter(ctx context.Context, pool *pgxpool.Pool) (*humanSessionWriter, error) {
	tx, err := pool.BeginTx(ctx, ceremonyWriterTx())
	if err != nil {
		return nil, err
	}
	return &humanSessionWriter{tx: tx}, nil
}

// Writer — см. порт.
func (r *HumanSessionRepo) Writer(ctx context.Context) (humansession.Writer, error) {
	w, err := beginHumanSessionWriter(ctx, r.pool)
	if err != nil {
		return nil, mapErr(err, "HumanSession.Writer", "")
	}
	return w, nil
}

// SessionSetWriter — см. порт: транзакция, ПЕРВЫМ оператором которой взята
// строка личности замком писателя нескольких сессий (`lockPersonForSessionSetSQL`).
func (r *HumanSessionRepo) SessionSetWriter(ctx context.Context, userID domain.UserID) (humansession.Writer, error) {
	w, err := r.openSessionSetWriter(ctx, userID, "HumanSession.SessionSetWriter")
	if err != nil {
		return nil, err
	}
	return w, nil
}

// openSessionSetWriter — открытие транзакции под замком писателя нескольких
// сессий, общее у `SessionSetWriter` и сброса второго фактора
// (`SecondFactorResetWriter`): одна дверь, один порядок «личность → дети».
func (r *HumanSessionRepo) openSessionSetWriter(ctx context.Context, userID domain.UserID, site string) (*humanSessionWriter, error) {
	w, err := beginHumanSessionWriter(ctx, r.pool)
	if err != nil {
		return nil, mapErr(err, site, "")
	}
	if err := w.holdPersonForSessionSet(ctx, userID); err != nil {
		_ = w.tx.Rollback(ctx)
		return nil, err
	}
	return w, nil
}

// SecondFactorResetTx — транзакция СБРОСА второго фактора человека
// администратором облака (kaname#680; приёмка
// `second-factor-totp-and-recovery-codes.md`, Р10): дверь писателя нескольких
// сессий — строка личности под замком `FOR NO KEY UPDATE` ПЕРВЫМ оператором, —
// и момент отсечки, прочитанный соединением этой транзакции после захвата.
// Исполняет порт `user.SecondFactorResetWriter` (соответствие закрепляет корень
// композиции): снятие строк фактора, отсечка и событие — операторы писателя
// сессии.
//
// Замок конфликтует с захватом выдачи входа (`lockPersonForLoginSQL`, `FOR
// SHARE`): выдача, взявшая личность раньше, фиксируется до момента сброса и
// отсечкой покрыта; выдача, пришедшая позже, ждёт фиксации сброса и читает его
// отсечку.
type SecondFactorResetTx struct{ *humanSessionWriter }

func (w *humanSessionWriter) operationEffectTx() pgx.Tx { return w.tx }

// SecondFactorResetWriter — см. [SecondFactorResetTx].
func (r *HumanSessionRepo) SecondFactorResetWriter(ctx context.Context, userID domain.UserID) (*SecondFactorResetTx, error) {
	if userID == "" {
		return nil, iamerr.Wrapf(iamerr.ErrInvalidArg, "Illegal argument user_id: required")
	}
	w, err := r.openSessionSetWriter(ctx, userID, "HumanSession.SecondFactorResetWriter")
	if err != nil {
		return nil, err
	}
	return &SecondFactorResetTx{humanSessionWriter: w}, nil
}

// Now — момент отсечки сброса: часы первичной базы соединением ЭТОЙ
// транзакции после захвата строки личности (`momentInTx`).
func (w *SecondFactorResetTx) Now(ctx context.Context) (time.Time, error) {
	return momentInTx(ctx, w.tx)
}

// momentInTx — момент отсечки, читаемый писателем сброса (ключей, второго
// фактора): часы первичной базы (источник kaname#589, `SharedClock`),
// прочитанные соединением ОТКРЫТОЙ транзакции после захвата строки личности.
// `clock_timestamp()`, а не `now()`: `now()` в транзакции — момент её начала,
// то есть до ожидания замка, и выдача, зафиксированная за это ожидание, его
// опередила бы. Своё соединение, а не пул: чтение из пула изнутри открытой
// транзакции брало бы второе соединение на запрос (довод `SharedClock`).
// Ошибка — как есть: класс для журнала выделяет вызывающий.
func momentInTx(ctx context.Context, q rowQuerier) (time.Time, error) {
	var at time.Time
	if err := q.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&at); err != nil {
		return time.Time{}, err
	}
	return at.UTC(), nil
}

// PersonWriter — см. порт: транзакция, ПЕРВЫМ оператором которой взята строка
// личности ключевым замком (`holdPersonForKey`, kaname#382).
func (r *HumanSessionRepo) PersonWriter(ctx context.Context, userID domain.UserID) (humansession.Writer, error) {
	w, err := beginHumanSessionWriter(ctx, r.pool)
	if err != nil {
		return nil, mapErr(err, "HumanSession.PersonWriter", "")
	}
	if err := w.holdPersonForKey(ctx, userID); err != nil {
		_ = w.tx.Rollback(ctx)
		return nil, err
	}
	return w, nil
}

// EnrollmentWriter — см. порт: транзакция, ПЕРВЫМ оператором которой взята
// строка личности замком глагола, решающего по заведённому
// (`holdPersonAgainstEnrollment`, kaname#770).
func (r *HumanSessionRepo) EnrollmentWriter(ctx context.Context, userID domain.UserID) (humansession.Writer, error) {
	w, err := beginHumanSessionWriter(ctx, r.pool)
	if err != nil {
		return nil, mapErr(err, "HumanSession.EnrollmentWriter", "")
	}
	if err := w.holdPersonAgainstEnrollment(ctx, userID); err != nil {
		_ = w.tx.Rollback(ctx)
		return nil, err
	}
	return w, nil
}

// sweepUnservableSessionsSQL — оператор уборки записей сессии, которые
// `Resolve` уже не обслужит: истёкшие и снятые старше порога ($1), партией не
// больше $2.
//
// # УБОРКА НЕ ЖДЁТ ЗАНЯТЫХ СТРОК СЕССИИ (kaname#340)
//
// Уборка — писатель нескольких строк сессии, и её кандидаты пересекаются с
// кандидатами снятия: снятие (`endSessionsOfSQL`) помечает и истёкшие не
// снятые строки человека. Строку личности уборка не берёт — она проходит
// строки многих людей, а одна транзакция не держит строк двух личностей
// (`holdPersonForSessionSet`), — и в сериализацию писателей нескольких сессий
// одного человека (`lockPersonForSessionSetSQL`) не входит. Порядок, в котором
// она проходит строки, задаёт план: на таблице формы службы — хеш-агрегат по
// `ctid` и выборка по нему, то есть порядок хеша, встречный порядку снятия.
// Уборка, ждавшая занятую строку, давала со снятием взаимную блокировку в 3
// прогонах из 3 (держатель, расширяющий окно,
// `human_session_sweep_teardown_integration_test.go`).
//
// Поэтому кандидаты берутся `FOR UPDATE SKIP LOCKED` в порядке `id`: строку,
// которую держит снятие, смена пароля, выдача кода или перепредъявление,
// уборка ПРОПУСКАЕТ, а не ждёт, и ребра ожидания на строке сессии у неё нет.
// Пропущенная строка остаётся кандидатом, и её берёт следующий проход.
// Порядок `id` делает состав партии независимым от физического размещения
// строк. Ожиданий на дочерних строках каскада (семейства токенов убираемой
// сессии) это не снимает: строк сессии каскад не берёт.
//
// Вход уборки в общий порядок — строка личности раньше строк сессии —
// отвергнут построением: уборке пришлось бы либо держать строки многих
// личностей одной транзакцией, а порядка между личностями не задаёт никто (и
// дверь такой транзакции отказывает), либо дробиться на транзакцию на
// человека и вставать в очередь за каждым пользовательским писателем, которого
// она сама бы задерживала.
const sweepUnservableSessionsSQL = `
		DELETE FROM human_sessions
		 WHERE ctid IN (
		       SELECT ctid FROM human_sessions
		        WHERE (expires_at <= now() - $1::interval)
		           OR (ended_at IS NOT NULL AND ended_at <= now() - $1::interval)
		        ORDER BY id
		        LIMIT $2
		        FOR UPDATE SKIP LOCKED)`

// SweepUnservableSessions — уборка (форма Ф-ж): строки, которые `Resolve` уже
// не обслужит ни при каком носителе — истёкшие и снятые, — старше порога.
// Партия ограничена `ctid`-подзапросом; full=true — партия заполнена, звать ещё.
// Занятые строки в партию не входят (`sweepUnservableSessionsSQL`): партия,
// где их пропустили, не полна, и их берёт следующий проход.
func (r *HumanSessionRepo) SweepUnservableSessions(ctx context.Context, grace time.Duration, batch int) (int64, bool, error) {
	if batch <= 0 {
		return 0, false, iamerr.Wrapf(iamerr.ErrInvalidArg, "Illegal argument batch: must be positive")
	}
	tag, err := r.pool.Exec(ctx, sweepUnservableSessionsSQL, grace, batch)
	if err != nil {
		return 0, false, mapErr(err, "HumanSession.Sweep", "")
	}
	return tag.RowsAffected(), tag.RowsAffected() >= int64(batch), nil
}

// SweepAgedFailures — следы неверных предъявлений старше порога (самого
// длинного окна).
func (r *HumanSessionRepo) SweepAgedFailures(ctx context.Context, grace time.Duration, batch int) (int64, bool, error) {
	if batch <= 0 {
		return 0, false, iamerr.Wrapf(iamerr.ErrInvalidArg, "Illegal argument batch: must be positive")
	}
	tag, err := r.pool.Exec(ctx, `
		DELETE FROM login_failures
		 WHERE ctid IN (
		       SELECT ctid FROM login_failures
		        WHERE failed_at <= now() - $1::interval
		        ORDER BY failed_at, ctid
		        LIMIT $2
		        FOR UPDATE SKIP LOCKED)`,
		grace, batch)
	if err != nil {
		return 0, false, mapErr(err, "LoginFailures.Sweep", "")
	}
	return tag.RowsAffected(), tag.RowsAffected() >= int64(batch), nil
}

// humanSessionWriter — одна транзакция записи.
type humanSessionWriter struct {
	tx       pgx.Tx
	personal *personalBootstrapAttempt
	// person — личность, строку которой транзакция держит; пусто — никакую.
	// Одна транзакция держит строку не более чем одной личности: порядка между
	// личностями не задаёт никто.
	person domain.UserID
	// sessionSet — строка личности взята замком писателя нескольких сессий
	// (`FOR NO KEY UPDATE`) либо сильнее (`FOR UPDATE`,
	// `holdPersonAgainstEnrollment`), а не только ключевым (`FOR KEY SHARE`).
	sessionSet bool
}

// lockPersonForSessionSetSQL — строка личности замком ПИСАТЕЛЯ НЕСКОЛЬКИХ
// СЕССИЙ этого человека (kaname#340).
//
// # ПЕРЕПИСЬ ПИСАТЕЛЕЙ НЕСКОЛЬКИХ СТРОК СЕССИИ
//
// Писатель нескольких строк сессии — оператор, пишущий строки `human_sessions`
// не по одному идентификатору, либо каскад, их удаляющий. Предикат переписи:
// `git grep -nE '(UPDATE|DELETE FROM) +(kaname\.)?human_sessions' -- '*.go'
// ':!*_test.go'` (из найденных — операторы с условием не по `id`), вызывающие
// двери — `git grep -n 'EndOtherSessions(' -- '*.go' ':!*_test.go'` (из
// найденных — вызовы; объявления портов, сама дверь и эта строка — не они),
// каскады — `REFERENCES kaname.users` у таблицы `human_sessions` в миграциях.
// Формы по этой переписи:
//
//   - дверь снятия `EndOtherSessions` (`endSessionsOfSQL`); её зовут
//     принудительный выход, смена пароля, снятие второго фактора и завершение
//     восстановления — они и сериализуются этим замком;
//   - каскад удаления личности (`human_sessions_user_fk`, `ON DELETE
//     CASCADE`): строку личности удаление держит само, замком сильнее этого, и
//     с дверью сериализуется им же;
//   - уборка (`sweepUnservableSessionsSQL`): многоличностная, строку личности
//     не берёт и в эту сериализацию не входит; от цикла с остальными её
//     отводит другое — занятых строк сессии она не ждёт, а пропускает.
//
// # ЗАЧЕМ ЗАМОК НА ЛИЧНОСТИ, А НЕ ПОРЯДОК СТРОК СЕССИИ
//
// Смена пароля и снятие фактора снимают прочие записи и затем пишут в свою —
// то есть берут строки сессии «прочие → своя», а принудительный выход берёт
// все одним оператором в порядке просмотра. Порядки встречные: выход брал свою
// запись смены и ждал прочие, смена ждала свою — взаимная блокировка в 3
// прогонах из 3, жертвой каждый раз выход
// (`force_logout_concurrent_teardown_integration_test.go`,
// `session_set_writers_person_first_integration_test.go`). Замок на строке
// личности, взятый ДО первой строки сессии, сериализует вызывающих двери на
// одной строке, и порядок строк сессии между ними перестаёт что-либо значить;
// с ним — 0 взаимных блокировок из 3 в каждой из двух сцен.
//
// # ПОЧЕМУ ЭТА СИЛА
//
// `FOR NO KEY UPDATE` конфликтует сам с собой — это и есть сериализация — и с
// удалением личности (`FOR UPDATE`); с проверкой внешнего ключа (`FOR KEY
// SHARE`) он СОВМЕСТИМ, поэтому вставка записи сессии, выдача кода и запись
// отсечки им не останавливаются. Выдача ВХОДА в этой сериализации участник:
// первой своей операцией она берёт строку личности `FOR SHARE`
// (`lockPersonForLoginSQL`, kaname#385), а с ним этот замок конфликтует. Вход и
// писатель нескольких сессий того же человека поэтому ждут друг друга, и
// дождавшийся видит записанное первым; два входа на этой строке друг друга
// не ждут. Обычные правки строки личности
// (`UPDATE users` неключевых колонок) с ним сериализуются: ни одна из них в
// дереве не берёт до этого строк сессии, способа входа или кода
// восстановления, так что цикла с ними нет.
//
// Строки может не быть: тогда держать нечего, и об отсутствии личности судит
// внешний ключ следующей записи.
const lockPersonForSessionSetSQL = `
SELECT 1 FROM kaname.users WHERE id = $1 FOR NO KEY UPDATE`

// holdPersonForKey — строка личности ключевым замком (`lockUserForKeySQL`,
// `FOR KEY SHARE`) — первым оператором транзакции, до любой строки-ребёнка
// личности (kaname#382). Сила — та, что взяла бы проверка внешнего ключа
// следующей вставки: замок конфликтует ровно с удалением строки и совместим с
// остальными писателями личности, поэтому ставит писателя в один порядок с
// удалением («личность → дети») и никого больше не останавливает.
//
// Транзакция, уже держащая строку ДРУГОЙ личности, отказывает — по той же
// причине, что у замка писателя нескольких сессий. Строки может не быть: тогда
// держать нечего, и об отсутствии личности судит внешний ключ следующей записи.
func (w *humanSessionWriter) holdPersonForKey(ctx context.Context, userID domain.UserID) error {
	if w.person != "" && w.person != userID {
		return iamerr.Wrapf(iamerr.ErrInternal,
			"human session writer: the transaction already holds another person and cannot hold a second one")
	}
	if _, err := w.tx.Exec(ctx, lockUserForKeySQL, string(userID)); err != nil {
		return mapErr(err, "User", string(userID))
	}
	if userID != "" {
		w.person = userID
	}
	return nil
}

// holdPersonForSessionSet — строка личности замком писателя нескольких сессий,
// если транзакция ещё не держит её так. Транзакция, уже держащая строку ДРУГОЙ
// личности, отказывает: две такие транзакции во встречном порядке личностей
// блокировали бы друг друга.
//
// Пустая личность — строки нет: оператор исполняется (цена полосы «адреса нет
// ни у кого» та же, что у полосы «адрес есть»), но держать нечего, и отметка не
// ставится.
func (w *humanSessionWriter) holdPersonForSessionSet(ctx context.Context, userID domain.UserID) error {
	if w.person != "" && w.person != userID {
		return iamerr.Wrapf(iamerr.ErrInternal,
			"human session writer: the transaction already holds another person and cannot serialize on a second one")
	}
	if w.sessionSet && w.person == userID {
		return nil
	}
	if _, err := w.tx.Exec(ctx, lockPersonForSessionSetSQL, string(userID)); err != nil {
		return mapErr(err, "User", string(userID))
	}
	if userID != "" {
		w.person, w.sessionSet = userID, true
	}
	return nil
}

// lockPersonAgainstEnrollmentSQL — строка личности замком ГЛАГОЛА, РЕШАЮЩЕГО
// ПО ЗАВЕДЁННОМУ (kaname#770, находка ревью безопасности; ban #10).
//
// # ПРЕДМЕТ
//
// Смена адреса и заведение второго фактора решают по тому, что у личности
// заведено (уровень сессии против способов «2»). Решение верно, только если
// заведённое не меняется между чтением и фиксацией глагола. Способ, дающий
// «2», появляется у личности двумя путями записи: вставкой строки ключа
// доступа (её проверка внешнего ключа берёт строку личности `FOR KEY SHARE`) и
// подтверждением кода по времени. Подтверждение кода открывалось ключевым
// замком (`PersonWriter`, `FOR KEY SHARE`), а смена адреса — замком писателя
// нескольких сессий (`FOR NO KEY UPDATE`), с `FOR KEY SHARE` СОВМЕСТИМЫМ: и
// заведение, идущее одновременно с глаголом, глаголом не замечалось. Теперь
// подтверждение кода — сам такой глагол и открывается этим же замком
// (`EnrollmentWriter`): оно конфликтует со сменой адреса и с собой.
//
// # ПОЧЕМУ ЭТА СИЛА
//
// `FOR UPDATE` — единственная сила, конфликтующая с `FOR KEY SHARE`. Заведение,
// взявшее личность раньше, фиксируется до того, как глагол получит строку, и
// чтение заведённого ПОСЛЕ замка его видит (чтение уровня изоляции READ
// COMMITTED берёт снимок на операторе); заведение, пришедшее позже, ждёт
// фиксации глагола. Сила включает конфликты замка писателя нескольких сессий,
// поэтому сериализация, которую тот давал глаголу, сохраняется целиком.
//
// Цена — остановка проверок внешнего ключа на этой строке на время глагола:
// вставки строк-детей личности (запись сессии, выдача кода) ждут его
// фиксации. Глаголов два, и оба — редкие правки своих данных одним человеком.
//
// # ВСТРЕЧНОЕ ОЖИДАНИЕ И КТО ЕГО НЕ ДАЁТ
//
// Замок берётся ПЕРВЫМ оператором, и сам этот глагол встречного порядка не
// вносит. Встречный порядок даёт ДРУГОЙ писатель, если он берёт строку-ребёнка
// личности, которую глагол пишет после замка, и лишь потом — личность
// (проверкой внешнего ключа своей вставки): он держит ребёнка и ждёт
// личность, глагол держит личность и ждёт ребёнка. С ключевым замком
// писателя нескольких сессий (`FOR NO KEY UPDATE`) проверка внешнего ключа
// совместима, и до kaname#770 этой встречи не было; с `FOR UPDATE` она
// есть. Поэтому каждый писатель строк, которые пишут глаголы этой двери,
// берёт строку личности РАНЬШЕ них. Перепись (kaname#770) — по строкам,
// которые пишут глаголы двери:
//
//	git grep -nE '(INSERT INTO|UPDATE|DELETE FROM) +(kaname\.)?(email_change_codes|recovery_codes|human_sessions)\b' -- '*.go' ':!*_test.go'
//	git grep -nE '\.(UpsertPendingTOTP|ActivateTOTP|ReplaceLookupSet|ConsumeLookupElement|RemoveSecondFactor)\(ctx' -- '*.go' ':!*_test.go'
//
//	строки смены адреса        — только глаголы смены (эта дверь)
//	коды восстановления        — запрос кода: `SessionSetWriter` (kaname#770
//	                             поставил личность первой — брал коды раньше
//	                             неё, 3 блокировки из 3 с исходом смены и с
//	                             удалением личности,
//	                             `recovery_request_lock_order_integration_test.go`;
//	                             kaname#776 поднял силу: ключевой замок не
//	                             упорядочивал запросы одной личности);
//	                             завершение: `RecoveryCompletionWriter`
//	записи сессии              — выдача входа: `LockPersonForLogin` первым;
//	                             выход, повышение, перечеканка: `PersonWriter`;
//	                             писатели нескольких сессий: `SessionSetWriter`
//	                             и двери снятия и сброса ключей
//	строки второго фактора     — вход и повышение с запасным кодом,
//	                             перечеканка, снятие, сброс администратором:
//	                             каждый — строкой личности первым
//
// Уборки (кодов, записей сессии, строк смены) строку личности не берут и
// личности не ждут: удаление строк-детей проверки внешнего ключа не делает.
const lockPersonAgainstEnrollmentSQL = `
SELECT 1 FROM kaname.users WHERE id = $1 FOR UPDATE`

// holdPersonAgainstEnrollment — строка личности замком
// `lockPersonAgainstEnrollmentSQL` ПЕРВЫМ оператором транзакции. Транзакция,
// уже держащая строку какой-либо личности, отказывает: подъём силы замка
// посреди транзакции встречался бы с держателями `FOR KEY SHARE`, ждущими
// этой же транзакции. Пустая личность — строки нет: оператор исполняется, но
// держать нечего, и отметка не ставится.
func (w *humanSessionWriter) holdPersonAgainstEnrollment(ctx context.Context, userID domain.UserID) error {
	if w.person != "" {
		return iamerr.Wrapf(iamerr.ErrInternal,
			"human session writer: the person row is taken against enrollment only as the first statement")
	}
	if _, err := w.tx.Exec(ctx, lockPersonAgainstEnrollmentSQL, string(userID)); err != nil {
		return mapErr(err, "User", string(userID))
	}
	if userID != "" {
		w.person, w.sessionSet = userID, true
	}
	return nil
}

// lockPersonForLoginSQL — строка личности замком ВЫДАЧИ ВХОДА (kaname#385, Р4).
//
// # ПОЧЕМУ ЭТА СИЛА
//
// `FOR SHARE` конфликтует с замком писателя нескольких сессий
// (`lockPersonForSessionSetSQL`, `FOR NO KEY UPDATE`) и с удалением личности
// (`FOR UPDATE`): принудительный выход, пришедший внутрь открытой выдачи,
// ждёт её фиксации и снимает выданное не позже своей отсечки. Выдача,
// пришедшая к стоящему выходу, ждёт его фиксации и читает его отсечку. С ключевым замком (`FOR KEY SHARE`:
// открытие транзакции выхода, проверки внешних ключей, выдача кода) он
// совместим, и сам с собой тоже — захват одного входа не ждёт захвата
// другого входа того же человека. Сила та же и по той же причине, что у выдачи
// кода против снятия сессии (`lockSessionOfCeremonySQL`).
//
// # ПОЧЕМУ ОПЕРАТОР ТОЛЬКО БЕРЁТ СТРОКУ
//
// Отсечку этот оператор не читает — ни соединением, ни подзапросом. Оператор,
// ждавший замка, отвечает снимком, взятым ДО ожидания, и выхода,
// зафиксированного за ожидание, не видит. Отсечку читает следующий оператор
// (`revokedBeforeQ`): на уровне писателя сессии (`ceremonyWriterTx()`, `read
// committed`) его снимок взят после ответа захвата.
//
// # ПОЧЕМУ ПЕРВЫМ В ТРАНЗАКЦИИ ВЫДАЧИ
//
// Выдача с кодом второго фактора пишет строку фактора — дочернюю строку
// личности. Удаление личности берёт строку личности и каскадом — строки
// фактора. Захват, взятый ДО записи фактора, даёт у обоих один порядок
// «личность → строки фактора»; взятый позже — встречный. Место держит вариант
// использования входа (`humansession.LoginUseCase`), здесь — только оператор.
//
// Строки может не быть: личность удалена между чтением адреса и захватом. Это
// отдельный исход захвата — `NOT_FOUND` по счёту строк оператора.
const lockPersonForLoginSQL = `
SELECT 1 FROM kaname.users WHERE id = $1 FOR SHARE`

// LockPersonForLogin — см. порт: захват строки личности транзакцией выдачи
// входа и чтение её отсечки ПОСЛЕ него.
//
// Строку одной личности транзакция держит не более одной (`person`): захват
// второй личности отказывает, как и у писателя нескольких сессий. Отметка
// `sessionSet` не ставится — замок слабее писательского, и дверь снятия,
// позванная в этой же транзакции, подняла бы его своим оператором.
func (w *humanSessionWriter) LockPersonForLogin(ctx context.Context, userID domain.UserID) (time.Time, bool, error) {
	if userID == "" {
		return time.Time{}, false, iamerr.Wrapf(iamerr.ErrInvalidArg, "Illegal argument user_id: required")
	}
	if w.person != "" && w.person != userID {
		return time.Time{}, false, iamerr.Wrapf(iamerr.ErrInternal,
			"human session writer: the transaction already holds another person and cannot serialize on a second one")
	}
	tag, err := w.tx.Exec(ctx, lockPersonForLoginSQL, string(userID))
	if err != nil {
		return time.Time{}, false, mapErr(err, "User", string(userID))
	}
	if tag.RowsAffected() == 0 {
		return time.Time{}, false, iamerr.Wrapf(iamerr.ErrNotFound, "User %s not found", userID)
	}
	w.person = userID
	return revokedBeforeQ(ctx, w.tx, string(userID))
}

// holdAccessKeyForLoginSQL — строка ключа личности ключевым замком. Сила —
// ровно та, что конфликтует с удалением строки (`DELETE` берёт `FOR UPDATE`) и
// с замком строк снятия (`LockKeysOf`, `FOR UPDATE`), и совместима со сдвигом
// счётчика (`UPDATE` неключевых колонок берёт `FOR NO KEY UPDATE`): вход не ждёт
// чужого входа тем же ключом. Сужение владельцем — в самом операторе: ключ
// другой личности даёт ноль строк так же, как снятый.
const holdAccessKeyForLoginSQL = `
SELECT 1 FROM kaname.user_access_keys WHERE id = $1 AND user_id = $2 FOR KEY SHARE`

// HoldAccessKeyForLogin — см. порт: строка ключа под замком транзакцией выдачи
// входа, ПОСЛЕ захвата личности.
//
// Порядок «личность → ключ» здесь не совет, а условие оператора: строка
// личности этой транзакции уже взята (`person`), иначе отказ без обхода базы.
// Тот же порядок у снятия ключа (`AccessKeyRepo.RevokeWriter`: личность
// `FOR NO KEY UPDATE` первым оператором, затем ключи) и у удаления личности
// (личность, затем каскадом ключи) — встречного нет. Уровень `read committed`
// писателя сессии: оператор, исполненный после ожидания захвата личности,
// видит удаление строки ключа, зафиксированное за это ожидание.
func (w *humanSessionWriter) HoldAccessKeyForLogin(ctx context.Context, userID domain.UserID, keyID domain.AccessKeyID) error {
	switch {
	case userID == "":
		return iamerr.Wrapf(iamerr.ErrInvalidArg, "Illegal argument user_id: required")
	case keyID == "":
		return iamerr.Wrapf(iamerr.ErrInvalidArg, "Illegal argument access_key_id: required")
	case w.person != userID:
		return iamerr.Wrapf(iamerr.ErrInternal,
			"human session writer: the access key is held only after the person row of the same transaction")
	}
	tag, err := w.tx.Exec(ctx, holdAccessKeyForLoginSQL, string(keyID), string(userID))
	if err != nil {
		return mapErr(err, "AccessKey.HoldForLogin", string(keyID))
	}
	if tag.RowsAffected() == 0 {
		return iamerr.Wrapf(iamerr.ErrNotFound, "AccessKey %s not found", keyID)
	}
	return nil
}

func (w *humanSessionWriter) InsertSession(ctx context.Context, s domain.HumanSession, digest domain.BearerDigest) error {
	if err := s.Validate(); err != nil {
		return iamerr.Wrapf(iamerr.ErrInvalidArg, "%s", err.Error())
	}
	if digest == "" {
		return iamerr.Wrapf(iamerr.ErrInvalidArg, "Illegal argument human_session.bearer_digest: required")
	}
	// Описание клиента (kaname#634, Р3): отсутствие — NULL, а не пустая строка;
	// значение приведено типом домена и пишется только здесь — операцией выдачи.
	var client *string
	if !s.Client.IsZero() {
		v := s.Client.Value()
		client = &v
	}
	var scope, account *string
	if s.OperationScope != (domain.OperationScope{}) {
		if !s.OperationScope.Valid() {
			return iamerr.Wrapf(iamerr.ErrInvalidArg, "invalid operation session scope")
		}
		mode := "global"
		if !s.OperationScope.Global {
			mode = "account"
			id := string(s.OperationScope.AccountID)
			account = &id
		}
		scope = &mode
	}
	_, err := w.tx.Exec(ctx, `
  INSERT INTO human_sessions
		    (id, user_id, bearer_digest, authenticated_at, last_presented_at, expires_at,
		     assurance_level, presented_methods, user_agent, operation_scope, operation_account_id)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)`,
		string(s.ID), string(s.UserID), string(digest), s.AuthenticatedAt, s.LastPresentedAt, s.ExpiresAt,
		s.AssuranceLevel, s.PresentedMethods, client, scope, account)
	if err != nil {
		return mapErr(err, "HumanSession.Insert", string(s.ID))
	}
	return nil
}

// RememberFirstAuthentication — LEAST под конфликтом: коммутативно, не
// поднимает никогда (Р5).
func (w *humanSessionWriter) RememberFirstAuthentication(ctx context.Context, userID domain.UserID, at time.Time) error {
	if userID == "" || at.IsZero() {
		return iamerr.Wrapf(iamerr.ErrInvalidArg, "Illegal argument first_authentication: user_id and moment required")
	}
	_, err := w.tx.Exec(ctx, `
		INSERT INTO human_first_authentications (user_id, first_authenticated_at)
		VALUES ($1, $2)
		ON CONFLICT (user_id) DO UPDATE
		    SET first_authenticated_at = LEAST(human_first_authentications.first_authenticated_at, EXCLUDED.first_authenticated_at)`,
		string(userID), at)
	if err != nil {
		return mapErr(err, "HumanFirstAuthentication.Remember", string(userID))
	}
	return nil
}

func (w *humanSessionWriter) FirstAuthentication(ctx context.Context, userID domain.UserID) (time.Time, bool, error) {
	return firstAuthenticationQ(ctx, w.tx, userID)
}

// EndSession — отметка снятия на живой (не снятой) записи; повтор ничего не
// пишет (Ф1-18). Вместе с записью снимается и ВЫДАННОЕ В НЕЙ, той же
// транзакцией (kaname#313).
//
// # ПОЧЕМУ ОТЗЫВ ЗДЕСЬ ОБЯЗАТЕЛЕН
//
// Живой вызывающий у этого метода — СОБСТВЕННЫЙ ВЫХОД ЧЕЛОВЕКА. Ротацию
// обновляющего токена останавливает ровно отзыв семейства: оператор ротации не
// читает ни отметку окончания сессии, ни одну из отсечек. Значит без отзыва
// человек выходил сам, запись помечалась окончённой, а выданное в ней
// продолжало ротироваться в свежие токены — то же, что чинилось для
// распорядителя.
//
// # ПОЧЕМУ ОТЗЫВ СТОИТ ПОД УСЛОВИЕМ СНЯТИЯ
//
// Отзывается семейство ровно тогда, когда запись СНЯТА ЭТИМ вызовом. Повторный
// выход и гонка с параллельным ничего не снимают — и отзывать им нечего:
// семейство уже отозвал тот, кто снял запись. Безусловный отзыв здесь означал
// бы, что проигравший гонку переписывает причину отзыва победителя.
func (w *humanSessionWriter) EndSession(ctx context.Context, id domain.HumanSessionID, at time.Time, reason string) (bool, error) {
	tag, err := w.tx.Exec(ctx, `
		UPDATE human_sessions SET ended_at = $2, ended_reason = $3
		 WHERE id = $1 AND ended_at IS NULL`, string(id), at, reason)
	if err != nil {
		return false, mapErr(err, "HumanSession.End", string(id))
	}
	ended := tag.RowsAffected() == 1
	if !ended {
		return false, nil
	}
	if rerr := revokeFamiliesOfSessionsTx(ctx, w.tx, []string{string(id)},
		domain.FamilyRevokedBySessionEnd); rerr != nil {
		return false, rerr
	}
	return true, nil
}

// endSessionsOfSQL — ОДНА операция снятия живых записей личности на всё дерево.
//
// Полоса входа использует её при смене пароля, снятии второго фактора и
// восстановлении. Принудительный выход открывает свою форму набора с границей
// по моменту входа и той же обработкой снятых записей и их семейств.
//
// `keep` пустой снимает ВСЕ живые записи: пустая строка не равна ни одному
// идентификатору, поэтому исключать ей нечего. Это не подставное значение, а
// то же поведение, каким им уже пользуется завершение восстановления.
const endSessionsOfSQL = `
		UPDATE human_sessions SET ended_at = $3, ended_reason = $4
		 WHERE user_id = $1 AND id <> $2 AND ended_at IS NULL
		 RETURNING id`

// endSessionsThroughCutoffSQL compares authentication time to the same
// inclusive cutoff used by login and token verification. A login can finish
// while ForceLogout waits for the person's lock.
const endSessionsThroughCutoffSQL = `
		UPDATE human_sessions SET ended_at = $3, ended_reason = $4
		 WHERE user_id = $1 AND id <> $2 AND ended_at IS NULL AND authenticated_at <= $3
		 RETURNING id`

// endLiveSessionsOfSQL — та же операция над ЖИВЫМИ записями: срок позже момента
// снятия $3 (kaname#634, Р7). Истёкшая не снятая запись не «сессия» человека —
// перечень её не показывает, и снятие «всех, кроме текущей» её не считает.
const endLiveSessionsOfSQL = `
		UPDATE human_sessions SET ended_at = $3, ended_reason = $4
		 WHERE user_id = $1 AND id <> $2 AND ended_at IS NULL AND expires_at > $3
		 RETURNING id`

// endOwnLiveSessionSQL — ровно одна запись $2, если она — живая запись личности
// $1 на момент $3 (kaname#634, Р5): субъект, живость и срок — условие ЭТОГО
// оператора, а не чтение перед ним.
const endOwnLiveSessionSQL = `
		UPDATE human_sessions SET ended_at = $3, ended_reason = $4
		 WHERE user_id = $1 AND id = $2 AND ended_at IS NULL AND expires_at > $3
		 RETURNING id`

// sessionEndKind — форма набора, который снимает дверь. Перечень закрыт;
// нулевое значение — «не названо», и дверь его отвергает.
type sessionEndKind int

const (
	// endUnendedExcept — все не снятые записи личности, кроме keep (истёкшие —
	// тоже): смена пароля, снятие фактора, восстановление, подтверждение адреса.
	endUnendedExcept sessionEndKind = iota + 1
	// endThroughCutoff — не снятые записи с моментом входа не позже at.
	endThroughCutoff
	// endLiveExcept — все ЖИВЫЕ на at записи личности, кроме keep: «все, кроме
	// текущей» (kaname#634).
	endLiveExcept
	// endLiveTarget — ровно target, если она — живая на at запись личности:
	// выход из выбранной (kaname#634).
	endLiveTarget
)

// sessionEndSet — что снимает дверь: форма, личность, исключаемая либо
// названная запись, момент снятия (он же момент суждения о сроке).
type sessionEndSet struct {
	kind   sessionEndKind
	userID domain.UserID
	keep   domain.HumanSessionID
	target domain.HumanSessionID
	at     time.Time
}

// EndOtherSessions — все прочие живые записи личности, кроме keep. Истёкшие
// строки тоже помечаются: «сессии нет» у них уже есть, а уборка снимет обе
// формы одинаково.
//
// Строку личности дверь берёт САМА, раньше первой строки сессии
// (`holdPersonForSessionSet`): порядок захвата строк сессии между писателями
// нескольких сессий иначе зависел бы от того, помнит ли о нём каждый
// вызывающий. Транзакция, открытая `SessionSetWriter` или уже снимавшая записи
// той же личности, её уже держит, и повторного оператора нет.
func (w *humanSessionWriter) EndOtherSessions(ctx context.Context, userID domain.UserID, keep domain.HumanSessionID, at time.Time, reason string) (int, error) {
	return w.endOtherSessions(ctx, sessionEndSet{kind: endUnendedExcept, userID: userID, keep: keep, at: at}, reason)
}

func (w *humanSessionWriter) endOtherSessions(ctx context.Context, set sessionEndSet, reason string) (int, error) {
	if err := w.holdPersonForSessionSet(ctx, set.userID); err != nil {
		return 0, err
	}
	ended, err := endSessionsAndRevokeWhatTheyHold(ctx, w.tx, set, reason)
	return len(ended), err
}

// EndOtherLiveSessions — см. порт: прочие ЖИВЫЕ записи личности на now, кроме
// keep (kaname#634, Р7), той же дверью снятия. Строку личности дверь берёт сама,
// как у EndOtherSessions.
func (w *humanSessionWriter) EndOtherLiveSessions(ctx context.Context, userID domain.UserID, keep domain.HumanSessionID, now time.Time, reason string) ([]domain.HumanSessionID, error) {
	if err := w.holdPersonForSessionSet(ctx, userID); err != nil {
		return nil, err
	}
	ended, err := endSessionsAndRevokeWhatTheyHold(ctx, w.tx,
		sessionEndSet{kind: endLiveExcept, userID: userID, keep: keep, at: now}, reason)
	if err != nil {
		return nil, err
	}
	out := make([]domain.HumanSessionID, 0, len(ended))
	for _, id := range ended {
		out = append(out, domain.HumanSessionID(id))
	}
	return out, nil
}

// EndOwnSession — см. порт: ровно target, если она — живая запись личности на
// now (kaname#634, Р5). Владение, живость и срок — в операторе той же двери
// снятия (ban #10); ноль строк — «такой живой записи у личности нет».
func (w *humanSessionWriter) EndOwnSession(ctx context.Context, userID domain.UserID, target domain.HumanSessionID, now time.Time, reason string) (bool, error) {
	if target == "" {
		return false, iamerr.Wrapf(iamerr.ErrInvalidArg, "Illegal argument human_session.id: required")
	}
	if err := w.holdPersonForSessionSet(ctx, userID); err != nil {
		return false, err
	}
	ended, err := endSessionsAndRevokeWhatTheyHold(ctx, w.tx,
		sessionEndSet{kind: endLiveTarget, userID: userID, target: target, at: now}, reason)
	if err != nil {
		return false, err
	}
	return len(ended) == 1, nil
}

// sessionLiveSQL — жива ли запись личности на момент $3.
const sessionLiveSQL = `
	SELECT EXISTS (SELECT 1 FROM human_sessions
	                WHERE id = $1 AND user_id = $2 AND ended_at IS NULL AND expires_at > $3)`

// SessionLive — см. порт. Оператор транзакции писателя на уровне `read
// committed` (`ceremonyWriterTx`): его снимок взят ПОСЛЕ замка личности, и
// снятие, зафиксированное за ожидание замка, он видит.
func (w *humanSessionWriter) SessionLive(ctx context.Context, userID domain.UserID, id domain.HumanSessionID, now time.Time) (bool, error) {
	var live bool
	if err := w.tx.QueryRow(ctx, sessionLiveSQL, string(id), string(userID), now).Scan(&live); err != nil {
		return false, mapErr(err, "HumanSession.Live", string(id))
	}
	return live, nil
}

// endSessionsAndRevokeWhatTheyHold — ЕДИНСТВЕННЫЙ способ снять сессии: снимает
// записи И отзывает выданное в них (задача kaname#313).
//
// # ПОЧЕМУ ЭТО ОДИН ОПЕРАТОР, А НЕ ДВА РЯДОМ
//
// Ротацию обновляющего токена останавливает РОВНО отзыв семейства: запрос
// ротации не читает ни отметку окончания сессии, ни одну из отсечек — он судит
// по `active`, сроку токена и отметке отзыва семейства, и больше ни по чему.
// Значит сессия, снятая БЕЗ отзыва семейства, снята только в записи: её
// обновляющий токен продолжает ротироваться в свежие.
//
// Пока снятие и отзыв были двумя действиями, «снять и не отозвать» было
// ПРЕДСТАВИМО — и представилось дважды. Сперва из двух методов, снимающих
// НЕСКОЛЬКО записей, отзывал один. Затем обнаружился третий — снятие ОДНОЙ
// записи по идентификатору (`EndSession`), чей живой вызывающий есть
// собственный выход человека; он не отзывал ничего, а шапка здесь утверждала,
// что снимающий метод ровно один.
//
// УТВЕРЖДЕНИЕ ЭТО БЫЛО ЛОЖНЫМ, и ложным оно было о ЗАЩИТЕ — тот самый класс,
// который эта полоса чинит везде. Радиус брался по диффу, а надо было по
// механизму: по операторам, ставящим отметку окончания записи.
//
// Теперь отзыв делает КАЖДЫЙ снимающий метод. Их было три: снятие одной
// записи, снятие прочих записей личности и снятие всех её записей на пуле.
// Третий снят (kaname#340): административный выход снимает записи транзакцией
// писателя, вместе с отсечкой и записью события. Его набор ограничен
// временем входа. Держит это гейт
// дерева `TestSessionEndingWritersRevokeWhatTheSessionHolds` — до него у пары
// «снятие сессии / отзыв семейства» не было ни одного прибора, в отличие от
// пары записей отсечки.
//
// Остатки этой полосы объявлены каждый у своего места и собраны строкой
// «предмет · причина · предикат» в
// `tmp/kn-313-own-executor-runs/remnants-as-issue-lines.txt`. Номеров у задач
// пока нет — заводит их не эта полоса.
//
// # ПОЧЕМУ ИДЕНТИФИКАТОРЫ, А НЕ ЧИСЛО
//
// Отзыв адресуется снятым записям поимённо. Второй запрос «а какие это были»
// вернул бы уже снятые строки вперемешку с теми, что сняли до нас, — и отозвал
// бы выданное в чужих сессиях.
//
// # ФОРМЫ НАБОРА (kaname#634)
//
// Свои сессии снимают «все живые, кроме текущей» и «ровно выбранную, если она
// живая и своя». Это другие ПРЕДИКАТЫ набора, а не другое действие, и операторы
// каждой формы исполняет ЭТА функция: заведи их отдельным помощником — он снимал
// бы записи и не отзывал выданного, то есть был бы ровно той половиной действия,
// которую дверь делает непредставимой. Форма выбирается закрытым перечнем
// (`sessionEndKind`), не строкой оператора от вызывающего.
func endSessionsAndRevokeWhatTheyHold(ctx context.Context, tx pgx.Tx, set sessionEndSet, reason string) ([]string, error) {
	// Оператор снятия исполняется ЗДЕСЬ, а не в отдельном помощнике, и это
	// решение: помощник, снимающий записи и не отзывающий выданного, был бы
	// функцией, делающей ПОЛОВИНУ действия, — то есть ровно тем состоянием,
	// которое эта дверь и делает непредставимым. Гейт дерева считает такую
	// функцию находкой, и он прав: сегодня её звала бы только дверь, а завтра
	// кто угодно.
	// КУРСОР ЗАКРЫВАЕТСЯ РУКАМИ, А НЕ `defer`, И ЭТО НЕ НЕБРЕЖНОСТЬ: следом на
	// ТОЙ ЖЕ транзакции исполняются ещё операторы, а pgx не допускает работы с
	// соединением, пока курсор открыт. Отложенное закрытие сработало бы ПОСЛЕ
	// них — то есть слишком поздно.
	userID := string(set.userID)
	var (
		rows pgx.Rows
		err  error
	)
	switch set.kind {
	case endUnendedExcept:
		rows, err = tx.Query(ctx, endSessionsOfSQL, userID, string(set.keep), set.at, reason)
	case endThroughCutoff:
		rows, err = tx.Query(ctx, endSessionsThroughCutoffSQL, userID, string(set.keep), set.at, reason)
	case endLiveExcept:
		rows, err = tx.Query(ctx, endLiveSessionsOfSQL, userID, string(set.keep), set.at, reason)
	case endLiveTarget:
		rows, err = tx.Query(ctx, endOwnLiveSessionSQL, userID, string(set.target), set.at, reason)
	default:
		return nil, iamerr.Wrapf(iamerr.ErrInternal, "session end: set kind %d is not declared", set.kind)
	}
	if err != nil {
		return nil, mapErr(err, "HumanSession.End", userID)
	}
	var ended []string
	for rows.Next() {
		var id string
		if serr := rows.Scan(&id); serr != nil {
			rows.Close()
			return nil, mapErr(serr, "HumanSession.End", userID)
		}
		ended = append(ended, id)
	}
	rows.Close()
	if rerr := rows.Err(); rerr != nil {
		return nil, mapErr(rerr, "HumanSession.End", userID)
	}
	if rerr := revokeFamiliesOfSessionsTx(ctx, tx, ended,
		domain.FamilyRevokedBySessionEnd); rerr != nil {
		return nil, rerr
	}
	return ended, nil
}

type forceLogoutSessionWriter struct{ *humanSessionWriter }

func (w *forceLogoutSessionWriter) EndOtherSessions(ctx context.Context, userID domain.UserID, keep domain.HumanSessionID, at time.Time, reason string) (int, error) {
	return w.endOtherSessions(ctx, sessionEndSet{kind: endThroughCutoff, userID: userID, keep: keep, at: at}, reason)
}

// ForceLogoutWriter — транзакция записи для административного принудительного
// выхода на посадке `own` (kaname#340). Та же транзакция отмечает сессии,
// созданные не позже отсечки, отзывает их семейства, обновляет отсечки
// и пишет событие с фактическим числом снятых записей.
//
// # СТРОКА ЛИЧНОСТИ БЕРЁТСЯ ПЕРВОЙ, ДО ЛЮБОЙ СТРОКИ СЕССИИ
//
// Удаление личности идёт по каскаду сверху вниз: строка `users` (`FOR UPDATE`
// самим удалением), затем её записи сессии. Без этого замка выход брал строку
// личности ПОСЛЕ строк сессии — проверкой внешнего ключа отсечки, — то есть
// навстречу удалению. Измерено сценой «выход × удаление личности»
// (`force_logout_identity_deletion_race_integration_test.go`): на форме без
// замка 6 взаимных блокировок из 6 прогонов, жертвой каждый раз удаление
// (`pg_stat_database.deadlocks` = 6); с замком — 0 из 6, обе транзакции
// зафиксированы. Правило то же, что у выдачи кода авторизации: родители
// внешних ключей берутся НЕ ПОЗЖЕ строки сессии (`lockUserForKeySQL`, раздел
// «Порядок замков заведения»).
//
// Сила замка при открытии — `FOR KEY SHARE`, та, что взяла бы сама проверка
// внешнего ключа: он конфликтует ровно с удалением строки и совместим с
// остальными писателями личности. Строки может не быть вовсе — тогда держать
// нечего, и об отсутствии личности судит внешний ключ отсечки, как и прежде.
//
// Снятие (`EndOtherSessions`) поднимает замок той же строки до замка писателя
// нескольких сессий (`lockPersonForSessionSetSQL`) — до первой строки сессии.
// Подъём внутри транзакции, уже держащей строку, у ждущих не встаёт в очередь
// (Postgres не берёт повторно замок кортежа, строку которого транзакция уже
// держит): сцены «выход × удаление личности» (6 прогонов) и «четыре выхода
// сразу» (3 прогона) с ним — 0 взаимных блокировок. Открытие не берёт
// сильного замка сразу намеренно:
// транзакция частичного исхода — отсечка и запись события, без снятия, —
// открывается тем же писателем и не обязана ждать смену пароля, держащую
// личность: строк сессии она не трогает.
//
// # ОЖИДАНИЕ КАЖДОГО ЗАМКА ОГРАНИЧЕНО `lockWait`
//
// Предел ставится самой транзакции (`lock_timeout`, локально), а не берётся из
// срока вызова. `lock_timeout` ограничивает КАЖДОЕ ожидание замка отдельно, а
// не их сумму: оператор, ждущий по очереди нескольких держателей, ждёт каждого
// до `lockWait`, и вся транзакция может ждать кратно дольше. Срока у вызова
// может не быть вовсе, и тогда ожидание замка ограничивал бы только потолок
// одного оператора пула (`statement_timeout`, 30 с); а когда он есть, ожидание
// кончалось бы вместе с ним. Свой предел даёт отказ `55P03` на живом
// соединении, и хранилище переводит его в недоступность.
//
// Пул сам `lock_timeout` не ставит намеренно (`corelib/db.NewPool`): на всех
// путях всех служб он завёл бы класс `55P03`, который их переводы отказов не
// знают. Здесь предел локален одной транзакции, и перевод его знает.
//
// Ноль у `lock_timeout` означает «без предела», а предел короче миллисекунды
// записался бы нулём. Такой предел отвергается до открытия транзакции, а не
// подставляется: величину даёт служба, а не вызывающий, и её негодность —
// дефект службы, который обязан звучать, а не молча снимать ограничение.
func (r *HumanSessionRepo) ForceLogoutWriter(ctx context.Context, subject domain.UserID,
	lockWait time.Duration,
) (internaliam.OwnSessionsWriter, error) {
	if lockWait < time.Millisecond {
		return nil, iamerr.Wrapf(iamerr.ErrInternal,
			"force-logout writer: lock wait %s is not representable in lock_timeout", lockWait)
	}
	w, err := beginHumanSessionWriter(ctx, r.pool)
	if err != nil {
		return nil, mapErr(err, "HumanSession.ForceLogoutWriter", "")
	}
	if _, err := w.tx.Exec(ctx, `SELECT set_config('lock_timeout', $1, true)`,
		fmt.Sprintf("%dms", lockWait.Milliseconds())); err != nil {
		return nil, rollbackForceLogoutOpen(ctx, w.tx, mapErr(err, "HumanSession.ForceLogoutWriter", ""))
	}
	if err := w.holdPersonForKey(ctx, subject); err != nil {
		return nil, rollbackForceLogoutOpen(ctx, w.tx, err)
	}
	return &forceLogoutSessionWriter{humanSessionWriter: w}, nil
}

func rollbackForceLogoutOpen(ctx context.Context, tx pgx.Tx, cause error) error {
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if err := tx.Rollback(cleanup); err != nil {
		return &internaliam.ForceLogoutOpenRollbackError{Cause: cause, Rollback: err}
	}
	return cause
}

// RotateBearer — новый дайджест, сдвиг момента последнего предъявления; момент
// аутентификации и срок не трогаются by construction (их нет в SET).
func (w *humanSessionWriter) RotateBearer(ctx context.Context, id domain.HumanSessionID, digest domain.BearerDigest, presentedAt time.Time) error {
	if digest == "" {
		return iamerr.Wrapf(iamerr.ErrInvalidArg, "Illegal argument human_session.bearer_digest: required")
	}
	tag, err := w.tx.Exec(ctx, `
		UPDATE human_sessions SET bearer_digest = $2, last_presented_at = $3
		 WHERE id = $1 AND ended_at IS NULL`, string(id), string(digest), presentedAt)
	if err != nil {
		return mapErr(err, "HumanSession.Rotate", string(id))
	}
	if tag.RowsAffected() != 1 {
		return iamerr.Wrapf(iamerr.ErrNotFound, "HumanSession %s not found", id)
	}
	return nil
}

// PresentInSession — предъявление способа внутри сессии (Ф11 Р5, Ф12): одной
// записью множество предъявленного, уровень, новый дайджест и момент; момент
// аутентификации и срок не трогаются by construction (их нет в SET). Словарь
// способов и ось уровня судит CHECK строки, а не эта функция.
//
// УСЛОВИЕ НА ПРЕЖНЕЕ ЗНАЧЕНИЕ — В ОПЕРАТОРЕ (kaname#343). Кандидат уровня
// приносит вызывающий, ЗАПИСЬ решает оператор: кандидат ниже записанного
// запись не понижает (Ф11 Р2 — понижение в пределах сессии невыразимо), выше —
// поднимает. Порядок ступеней назван явно — позицией в перечне оси, а не
// сравнением текста; кандидат вне оси пишется как есть и отвергается CHECK
// строки — условие не глотает негодное значение. Множество накапливается тем же оператором: способ,
// предъявленный конкурентом между чтением сессии и этой записью, не теряется,
// и уровень, поднятый конкурентом, не откатывается. Ответ — то, что ЛЕГЛО
// (`RETURNING`), кардинальность — тот же оператор: строки нет либо она снята —
// NOT_FOUND.
func (w *humanSessionWriter) PresentInSession(ctx context.Context, id domain.HumanSessionID, methods []string, candidate string, digest domain.BearerDigest, presentedAt humansession.PresentationTime) (humansession.PresentedRecord, error) {
	if digest == "" {
		return humansession.PresentedRecord{}, iamerr.Wrapf(iamerr.ErrInvalidArg, "Illegal argument human_session.bearer_digest: required")
	}
	if len(methods) == 0 {
		return humansession.PresentedRecord{}, iamerr.Wrapf(iamerr.ErrInvalidArg, "Illegal argument human_session.presented_methods: required")
	}
	var rec humansession.PresentedRecord
	err := w.tx.QueryRow(ctx, `
		UPDATE human_sessions
		   SET presented_methods = presented_methods
		                           || ARRAY(SELECT m FROM unnest($2::text[]) WITH ORDINALITY AS p(m, n)
		                                     WHERE m <> ALL (presented_methods) ORDER BY n),
		       assurance_level   = CASE
		                             WHEN array_position(ARRAY['1','2','3'], $3::text) IS NULL
		                               OR array_position(ARRAY['1','2','3'], $3::text)
		                                > array_position(ARRAY['1','2','3'], assurance_level)
		                             THEN $3::text
		                             ELSE assurance_level
		                           END,
		       bearer_digest     = $4,
		       last_presented_at = $5,
		       second_factor_verified_at = CASE
		           WHEN $6 THEN clock_timestamp()
		           WHEN $7 THEN NULL
		           ELSE second_factor_verified_at
		       END
		 WHERE id = $1 AND ended_at IS NULL
		RETURNING presented_methods, assurance_level`,
		string(id), methods, candidate, string(digest), presentedAt.At,
		presentedAt.TOTP == humansession.ConfirmTOTPStepUp, presentedAt.TOTP == humansession.ForgetTOTPTime).Scan(&rec.Methods, &rec.Level)
	if errors.Is(err, pgx.ErrNoRows) {
		return humansession.PresentedRecord{}, iamerr.Wrapf(iamerr.ErrNotFound, "HumanSession %s not found", id)
	}
	if err != nil {
		return humansession.PresentedRecord{}, mapErr(err, "HumanSession.Present", string(id))
	}
	return rec, nil
}

// UpsertCutoff — ТА ЖЕ дверь, что у прочих писателей отсечки: кладёт ОБЕ
// записи одной транзакцией (`upsertSubjectCutoff`, kaname#313).
//
// Здесь стоял прямой вызов оператора ПЕРВОЙ записи, и вторую этот путь не писал
// вовсе. Читателей у второй — авторитет отзыва на пути запроса, поэтому выход,
// смена пароля, восстановление и сброс второго фактора снимали доступ на
// выдаче и НЕ снимали на предъявлении: прежний носитель продолжал
// аутентифицировать вызовы.
func (w *humanSessionWriter) UpsertCutoff(ctx context.Context, u domain.UserTokenRevocation, revokedBy domain.UserID) error {
	if err := u.Validate(); err != nil {
		return iamerr.Wrapf(iamerr.ErrInvalidArg, "%s", err.Error())
	}
	return upsertSubjectCutoff(ctx, w.tx, u, revokedBy)
}

func (w *humanSessionWriter) RewritePasswordVerifier(ctx context.Context, user domain.UserID, expected, next domain.LoginVerifier) (bool, error) {
	return rewritePasswordVerifierTx(ctx, w.tx, user, expected, next)
}

// ReplaceLoginVerifier — делегируется адаптеру таблицы секрета (см. шапку).
func (w *humanSessionWriter) ReplaceLoginVerifier(ctx context.Context, m domain.LoginMethod) (bool, error) {
	return replaceLoginVerifierTx(ctx, w.tx, m)
}

// PutLoginVerifier — делегируется адаптеру таблицы секрета (см. шапку):
// завершение восстановления кладёт пароль и тогда, когда строки ещё нет
// (Ф5-34, Р9 п. 4).
func (w *humanSessionWriter) PutLoginVerifier(ctx context.Context, m domain.LoginMethod) (bool, error) {
	return putLoginVerifierTx(ctx, w.tx, m)
}

// LoginMethod — чтение строки способа входа тем же соединением транзакции;
// оператор — адаптера таблицы секрета (`getLoginMethod`), как и у `Get` пулом.
func (w *humanSessionWriter) LoginMethod(ctx context.Context, userID domain.UserID, kind domain.LoginMethodKind) (domain.LoginMethod, error) {
	return getLoginMethod(ctx, w.tx, userID, kind)
}

// AccessKeyEnrolled — тем же соединением транзакции (ось «заведено»).
func (w *humanSessionWriter) AccessKeyEnrolled(ctx context.Context, userID domain.UserID) (bool, error) {
	return accessKeyEnrolled(ctx, w.tx, userID)
}

// Операторы второго фактора (Ф12) — те же делегации: таблицу секрета называет
// только её адаптер.
func (w *humanSessionWriter) UpsertPendingTOTP(ctx context.Context, m domain.LoginMethod) (bool, error) {
	return upsertPendingTOTPTx(ctx, w.tx, m)
}

func (w *humanSessionWriter) ActivateTOTP(ctx context.Context, userID domain.UserID, pendingSince time.Time, step int64, at time.Time) (bool, error) {
	return activateTOTPTx(ctx, w.tx, userID, pendingSince, step, at)
}

func (w *humanSessionWriter) ReplaceLookupSet(ctx context.Context, m domain.LoginMethod) error {
	return replaceLookupSetTx(ctx, w.tx, m)
}

func (w *humanSessionWriter) LockLookupSet(ctx context.Context, userID domain.UserID) (domain.LoginMethod, bool, error) {
	return lockLookupSetTx(ctx, w.tx, userID)
}

func (w *humanSessionWriter) ConsumeLookupElement(ctx context.Context, userID domain.UserID, element string, at time.Time) (bool, error) {
	return consumeLookupElementTx(ctx, w.tx, userID, element, at)
}

func (w *humanSessionWriter) RecordAcceptedStep(ctx context.Context, userID domain.UserID, step int64, at time.Time) (bool, error) {
	return recordAcceptedStepTx(ctx, w.tx, userID, step, at)
}

// AdvanceSignCount — сдвиг счётчика ключа ЭТОЙ транзакцией (kaname#827,
// замысел §2.3): оператор — общий с хранилищем ключей, таблицу ключей
// называет только его файл.
func (w *humanSessionWriter) AdvanceSignCount(ctx context.Context, id domain.AccessKeyID, expected, reported uint32, usedAt time.Time) (bool, error) {
	return advanceSignCountTx(ctx, w.tx, id, expected, reported, usedAt)
}

func (w *humanSessionWriter) RemoveSecondFactor(ctx context.Context, userID domain.UserID) (bool, error) {
	return removeSecondFactorTx(ctx, w.tx, userID)
}

func (w *humanSessionWriter) RecordFailure(ctx context.Context, scope humansession.FailureScope, key string, at time.Time) error {
	if key == "" {
		return iamerr.Wrapf(iamerr.ErrInvalidArg, "Illegal argument login_failure.key: required")
	}
	if _, err := w.tx.Exec(ctx, `INSERT INTO login_failures (scope, key, failed_at) VALUES ($1, $2, $3)`,
		string(scope), key, at); err != nil {
		return mapErr(err, "LoginFailures.Record", "")
	}
	return nil
}

func (w *humanSessionWriter) ResetFailures(ctx context.Context, scope humansession.FailureScope, key string) error {
	if _, err := w.tx.Exec(ctx, `DELETE FROM login_failures WHERE scope = $1 AND key = $2`, string(scope), key); err != nil {
		return mapErr(err, "LoginFailures.Reset", "")
	}
	return nil
}

func (w *humanSessionWriter) EmitAudit(ctx context.Context, ev outboxtypes.AuditEvent) error {
	return insertAuditEventTx(ctx, w.tx, ev)
}

func (w *humanSessionWriter) Commit(ctx context.Context) error {
	if err := w.tx.Commit(ctx); err != nil {
		return mapErr(err, "", "")
	}
	return nil
}

func (w *humanSessionWriter) Rollback(ctx context.Context) error {
	err := w.tx.Rollback(ctx)
	if err != nil && !errors.Is(err, pgx.ErrTxClosed) {
		return err
	}
	return nil
}

var (
	_ internaliam.OwnSessions       = (*HumanSessionRepo)(nil)
	_ internaliam.OwnSessionsWriter = (*humanSessionWriter)(nil)
	_ humansession.Store            = (*HumanSessionRepo)(nil)
	_ humansession.Writer           = (*humanSessionWriter)(nil)
	_ humansession.SessionSweeper   = (*HumanSessionRepo)(nil)
	_ humansession.FailureSweeper   = (*HumanSessionRepo)(nil)
)
