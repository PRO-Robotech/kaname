// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

// oauth_ceremony_access_token.go — запись ВЫПУСКА токена доступа собственной
// церемонии: идентификатор выпуска → семейство (задача PRO-Robotech/kaname#319,
// решение К10 вариант А; миграция
// `20260923231545_access_token_belongs_to_its_family.sql`).
//
// # ЗАЧЕМ ЭТА ЗАПИСЬ
//
// Токен доступа сверяют по подписи, и поверхность, принимающая его, строки
// гранта не читает. Отзыв семейства доезжает до неё только так: поверхность
// спрашивает о выпуске по его идентификатору, а запись выпуска отвечает,
// жива ли его семья.
//
// # ЧТО ДЕРЖИТ БАЗА, А НЕ ЭТОТ ФАЙЛ
//
//   - единственность идентификатора — первичный ключ;
//   - выпуск только в ЖИВОЕ семейство и доезд отзыва до записи — ключ
//     `(family_id, family_live) → token_families (id, live)` с каскадом правки;
//   - «семейство снято» не превращается в «выпуск ничей» — действие ключа на
//     удаление `SET NULL (family_live)`.
//
// Поэтому ни писатель, ни читатель здесь не проверяют семейство ПЕРЕД
// записью: условие и запись исполняет сам движок под замком ключа (ban #10).

import (
	"context"
	stderrors "errors"
	"fmt"
	"log/slog"
	"strings"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/PRO-Robotech/corelib/db/pgfault"
	"github.com/PRO-Robotech/corelib/tokenpolicy"

	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/personmarks"
)

// issuanceFamilyFK — ограничение, которым база отвергает выпуск в
// неизвестное либо отозванное семейство.
const issuanceFamilyFK = "access_tokens_family_live_fk"

// recordIssuanceSQL — заведение записи выпуска. Живости семейства оператор
// НЕ пишет: её берёт умолчание, и ключ сверяет его с живым семейством.
const recordIssuanceSQL = `
INSERT INTO kaname.access_tokens (jti, family_id, issued_at, expires_at)
SELECT $1, $2, $3, $4
 WHERE NOT EXISTS (
    SELECT FROM kaname.token_families f
    JOIN kaname.human_sessions s ON s.id=f.session_id
    WHERE f.id=$2 AND s.operation_scope='account' AND NOT (` + ceremonyScopeSQL + `)
 )`

// familyRevokedOfIssuanceSQL — ЕДИНСТВЕННЫЙ оператор, читающий решение «отозвано
// ли семейство выпуска». Второго написания в дереве нет и быть не должно: его
// держит гейт `internal/check`
// `TestFamilyVerdictHasOneReaderAndEverySurfaceAsksTheRule`.
//
// `IS NOT TRUE`, а не `= false` и не `NOT family_live`: пустая живость — снятое
// семейство — обязана давать «отозван». И сравнение на ложь, и отрицание дают
// на ней пустое значение (трёхзначная логика), а не ответ: драйвер пустое в
// признак не читает, и каждая поверхность закрылась бы ошибкой хранилища на
// законном вопросе о снятом семействе. Допуском снятие стало бы на форме
// `coalesce(…, false)` — её здесь нет по той же причине.
//
// Вторая колонка — семейство выпуска: его читает снятие ключа доступа, чтобы
// найти сессию вызывающего (kaname#669, Ф13 Р8), — тем же оператором, а не
// вторым чтением записи выпуска.
// Срок и индивидуальный отзыв относятся к конкретному выпуску. Отдельная
// колонка сохраняет независимый ответ на вопрос о семействе. Точный срок
// нужен командам, которые держат выпуск и сравнивают его с моментом записи.
const familyRevokedOfIssuanceSQL = `SELECT family_live IS NOT TRUE, family_id,
    expires_at > statement_timestamp() - make_interval(secs => $2) AND NOT EXISTS (
        SELECT FROM ONLY kaname.session_revocations r
        WHERE r.token_jti=$1 AND r.ttl_expires_at>statement_timestamp()), expires_at
 FROM kaname.access_tokens WHERE jti = $1`

// sweepExpiredIssuancesSQL — уборка записей, чей токен уже не примет ни одна
// поверхность. Партией и по часам БАЗЫ, как у соседних уборщиков.
const sweepExpiredIssuancesSQL = `
DELETE FROM kaname.access_tokens
 WHERE ctid IN (
     SELECT ctid FROM kaname.access_tokens
      WHERE expires_at < now() - make_interval(secs => $1)
      ORDER BY expires_at, jti
      LIMIT $2
      FOR UPDATE SKIP LOCKED
 )`

const sweepExpiredPersonalIssuancesSQL = `
DELETE FROM kaname.personal_token_issuances
 WHERE jti IN (
     SELECT jti FROM kaname.personal_token_issuances
      WHERE expires_at < now() - make_interval(secs => $1)
      ORDER BY expires_at, jti
      LIMIT $2
      FOR UPDATE SKIP LOCKED
 )`

// A one-row budget has no half for a second queue. Alternate its first turn.
var accessTokenSweepTurn atomic.Uint64

// issuanceTable — таблица записей выпуска так, как её называет сервер в
// отказе.
const issuanceTable = "access_tokens"

// issuanceBackstopMessage — запись журнала о сработавшем рубеже писателя
// выпуска.
const issuanceBackstopMessage = "access token issuance record refused a value the service produced"

// RecordAccessToken записывает выпуск токена доступа в его семейство.
//
// # КТО ЗОВЁТ
//
// Выпуск токена доступа церемонии — адаптер порта выпуска фундамента
// (`ceremonyport.AccessTokens.IssueAccessToken`, порт
// `oauthceremony.AccessTokenIssuer` пакета `corelib/oauthceremony`) через свой
// порт `ceremonyport.IssuanceRecorder`. Сама церемония в композиционном корне
// службы ещё не собрана (kaname#407): до сборки записей на пути запроса не
// пишет никто.
//
// Обязанность выпуска, а не пожелание:
//
//   - писать ПОСЛЕ подписи и ДО того, как токен уедет клиенту, с `expiresAt`,
//     равным подписанному `exp` (не более ранней границей: уборка сняла бы
//     строку, пока токен ещё принимается);
//   - отказ записи ОБЯЗАН ронять выдачу. Отсутствие записи правило отзыва
//     читает как «семейству не принадлежит», и токен без записи отзыв
//     семейства не снимает.
//
// Держит обязанность гейт `internal/check`
// `TestFamilyVerdictHasOneReaderAndEverySurfaceAsksTheRule`: реализация порта
// выпуска при нуле вызывающих писателя в дереве — находка.
//
// # УРОВЕНЬ ИЗОЛЯЦИИ — НАЗВАННЫЙ
//
// Оператор исполняется на уровне писателей церемонии (`ceremonyWriterTx()`
// через `execWriter`, kaname#316), а не на умолчании сессии. Заведение,
// стоявшее на строке семейства, которую отзыв меняет в ключе (`live`), после
// фиксации отзыва перепроверяет ключ по новой версии строки и получает отказ
// ключа — «семейство не живо». Под унаследованным `repeatable read` либо
// `serializable` тот же порядок дал бы отказ сериализации, то есть «повторите»
// вместо исхода заведения. Держит сцена `RecordAccessToken` пробы
// `oauth_ceremony_isolation_integration_test.go`.
//
// # Исходы записи
//
// Приостановка области сессии прекращает выпуск без отзыва семейства.
// Для проверки используются только сохранённые в БД данные сессии.
//
// Семейства нет либо оно отозвано — `domain.ErrAccessTokenFamilyNotLive`: это
// решает ключ базы, а не проверка перед вставкой, и это исход ЗАВЕДЕНИЯ — выдача
// не состоится, но служба исправна.
//
// Любой другой отказ — ДЕФЕКТ СЛУЖБЫ: каждое значение записи производит она
// сама (подписант чеканит `jti`, `iat`, `exp`, церемония называет семейство), и
// вызывающий точки выдачи ни одного из них не присылает. Отказ ввода обвинял бы
// клиента в том, чего он не делал и не может исправить. Поэтому —
// фиксированный `iamerr.ErrInternal` и запись в журнале с координатами; ни
// идентификатор выпуска, ни строка отказа (`Detail`) в журнал не идут.
func (r *OAuthCeremonyRepo) RecordAccessToken(ctx context.Context, jti, familyID string, issuedAt, expiresAt time.Time) error {
	switch {
	case jti == "":
		return issuanceDefect(ctx, familyID, "jti", "required")
	case familyID == "":
		return issuanceDefect(ctx, familyID, "family_id", "required")
	case issuedAt.IsZero():
		return issuanceDefect(ctx, familyID, "issued_at", "required")
	case expiresAt.IsZero():
		return issuanceDefect(ctx, familyID, "expires_at", "required")
	case !expiresAt.After(issuedAt):
		return issuanceDefect(ctx, familyID, "expires_at", "must be after issued_at")
	}
	// Share the code exchange or refresh transaction when one is open.
	// An issuer called before the unit begins still checks the bound scope
	// in its own write. The family FK continues to decide revocation.
	exec := r.execWriter
	if u, ok := unitFrom(ctx); ok {
		exec = u.tx.Exec
	} else if tx, ok := requestTx(ctx); ok {
		exec = tx.Exec
	}
	tag, err := exec(ctx, recordIssuanceSQL, jti, familyID, issuedAt, expiresAt)
	if err != nil {
		return issuanceRefusal(ctx, err, jti, familyID)
	}
	if tag.RowsAffected() == 0 {
		return domain.ErrCeremonyScopeInactive
	}
	return nil
}

// issuanceDefect — отказ проверки писателя до базы: полоса дефекта службы.
func issuanceDefect(ctx context.Context, familyID, field, rule string) error {
	slog.ErrorContext(ctx, issuanceBackstopMessage,
		slog.String("kind", "AccessToken"), slog.String("family", familyID),
		slog.String("field", field), slog.String("rule", rule))
	return iamerr.ErrInternal
}

// issuanceRefusal разбирает отказ базы на заведении записи выпуска.
//
// Исходов три, и решение о каждом живёт в одном месте:
//
//   - ключ семейства — доменный исход заведения (`ErrAccessTokenFamilyNotLive`):
//     это решение писателя, оно не о том, чьё значение, а о том, состоялась ли
//     выдача;
//   - любой другой отказ целостности (SQLSTATE класса 23) нашей таблицы —
//     дефект службы, пока перепись `checkValueLanes` объявляет таблицу
//     написанной службой целиком (`issuanceTable: nil`). Это объявление —
//     ЕДИНСТВЕННЫЙ дом решения «каждое значение записи производит служба»
//     (довод — «Исходы записи» у `RecordAccessToken`); писатель его спрашивает и
//     выводит из него следствие на весь класс — проверки, первичный ключ, пустое
//     значение, — поэтому ограничение, заведённое позже, решено без правки
//     здесь. Своего суждения о полосе у писателя нет: держит
//     `TestCheckValueCensus_IssuanceTableLaneHasOneHome`;
//   - остальное — общему переводчику: отказ без строки состояния («не
//     дозвонились» — не дефект значения), прочие классы и отказ таблицы, о
//     которой перепись целиком не говорит.
//
// Исход писателя по каждому живому ограничению подтверждён настоящим отказом
// сервера в integration-пробе полосы; её перепись
// (`TestIntegration_AccessTokenRecordConstraintsAreAllAdjudicated`) — перечень
// того, чем проба достигает каждого ограничения, а не второе решение о полосе.
func issuanceRefusal(ctx context.Context, err error, jti, familyID string) error {
	f := pgfault.Classify(err)
	if f.Class == pgfault.ForeignKey && f.Constraint == issuanceFamilyFK {
		return fmt.Errorf("%w: family %s", domain.ErrAccessTokenFamilyNotLive, familyID)
	}
	if f.FromDatabase() && f.Table == issuanceTable && strings.HasPrefix(f.SQLState, "23") &&
		writtenWhollyByService(issuanceTable) {
		slog.ErrorContext(ctx, issuanceBackstopMessage,
			append([]any{slog.String("kind", "AccessToken"), slog.String("family", familyID)}, f.LogAttrs()...)...)
		return iamerr.ErrInternal
	}
	return wrapPgErr(err, "AccessToken", jti)
}

// SweepExpiredAccessTokens снимает записи выпуска, чей срок вышел раньше, чем
// `now() − grace` часами базы. Возвращает число снятых и признак «партия ушла
// полной».
//
// Порог — функция предиката читателя: каждая поверхность отвергает истёкший
// токен по его сроку с допуском `ClockSkew`, и после порога строка ни одного
// исхода не меняет. Величину слагаемых задаёт реестр уборки
// (`apps/kaname/retention`), не этот файл.
//
// Уровень — названный (`beginWriter`), как у каждого писателя порта: строку,
// которую держит другой (каскад отзыва семейства), уборка пропускает и снимет
// следующим проходом, а правку строки, зафиксированную после её снимка, при
// названном уровне перечитывает, а не отказывает сериализацией.
func (r *OAuthCeremonyRepo) SweepExpiredAccessTokens(ctx context.Context, grace time.Duration, batch int) (int64, bool, error) {
	if batch <= 0 {
		return 0, false, fmt.Errorf("Illegal argument access_token sweep batch: must be positive")
	}
	tx, err := r.beginWriter(ctx)
	if err != nil {
		return 0, false, wrapPgErr(err, "AccessToken", "")
	}
	defer func() { _ = tx.Rollback(ctx) }()
	remove := func(sql string, limit int64) (int64, error) {
		if limit == 0 {
			return 0, nil
		}
		tag, err := tx.Exec(ctx, sql, grace.Seconds(), limit)
		return tag.RowsAffected(), wrapPgErr(err, "AccessToken.Sweep", "")
	}

	first, second := sweepExpiredIssuancesSQL, sweepExpiredPersonalIssuancesSQL
	if batch == 1 && accessTokenSweepTurn.Add(1)%2 == 0 {
		first, second = second, first
	}
	// Give both queues a share and let either use the other's unused quota.
	// The expiry threshold uses the same transaction time for all deletions.
	budget := int64(batch)
	firstQuota := budget - budget/2
	firstRemoved, err := remove(first, firstQuota)
	if err != nil {
		return 0, false, err
	}
	secondRemoved, err := remove(second, budget-firstRemoved)
	if err != nil {
		return 0, false, err
	}
	n := firstRemoved + secondRemoved
	if firstRemoved == firstQuota && n < budget {
		extra, err := remove(first, budget-n)
		if err != nil {
			return 0, false, err
		}
		n += extra
	}
	if err := tx.Commit(ctx); err != nil {
		return 0, false, wrapPgErr(err, "AccessToken", "")
	}
	return n, n == budget, nil
}

// familyRevokedOf — ответ записи выпуска: отозвано ли семейство выпуска с этим
// идентификатором.
//
// Записи нет — выпуск семейству не принадлежит, и это ЗАКОННЫЙ ответ «нет», а не
// ошибка: токены вне церемонии (выдача по утверждению клиента и прочие) записи
// выпуска не имеют и судятся отсечками по ключам. Ошибка хранилища — третий
// исход, вызывающий закрывается сам.
func familyRevokedOf(ctx context.Context, q rowQuerier, jti string) (bool, error) {
	iss, _, err := issuanceOf(ctx, q, jti)
	return iss.familyRevoked, err
}

// issuance — ответ записи выпуска: отозвано ли семейство и какое оно.
type issuance struct {
	familyRevoked bool
	familyID      string
	current       bool
	expiresAt     time.Time
}

// issuanceOf — запись выпуска единственным оператором чтения
// (`familyRevokedOfIssuanceSQL`); found=false — записи нет.
func issuanceOf(ctx context.Context, q rowQuerier, jti string) (issuance, bool, error) {
	var iss issuance
	err := q.QueryRow(ctx, familyRevokedOfIssuanceSQL, jti, tokenpolicy.ClockSkew.Seconds()).
		Scan(&iss.familyRevoked, &iss.familyID, &iss.current, &iss.expiresAt)
	if stderrors.Is(err, pgx.ErrNoRows) {
		return issuance{}, false, nil
	}
	if err != nil {
		return issuance{}, false, wrapPgErr(err, "AccessToken", "")
	}
	return iss, true, nil
}

// PersonMarks — второй вопрос правила предъявления (kaname#456, Р5а): тем же
// пулом и единственным оператором чтения отметки (`personmarks.Read`).
func (r *MintedTokenRevocationRepo) PersonMarks(ctx context.Context, ids []string) (map[string]bool, error) {
	return personmarks.Read(ctx, r.pool, ids)
}

// FamilyRevoked — ответ о семействе выпуска для авторитета отзыва и читателя
// предъявленного (порт `tokenrevocation.Reader`). Оператор — ТОТ ЖЕ, что у
// `IsRevoked` службы отзыва: решение одно.
func (r *MintedTokenRevocationRepo) FamilyRevoked(ctx context.Context, jti string) (bool, error) {
	return familyRevokedOf(ctx, r.pool, jti)
}

// FamilyRevoked — ответ о семействе выпуска для `IsRevoked` службы отзыва.
// Оператор — ТОТ ЖЕ, что у поверхностей предъявления.
func (s *SessionRevocationsAdapter) FamilyRevoked(ctx context.Context, jti string) (bool, error) {
	return familyRevokedOf(ctx, s.pool, jti)
}
