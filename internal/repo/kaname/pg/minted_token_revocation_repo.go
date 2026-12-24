// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
)

// MintedTokenRevocationRepo — хранилище отзывов токенов, отчеканенных
// платформой (задача kacho#897).
//
// Одна строка на субъекта: «всё, выпущенное раньше этого момента,
// недействительно». Отзыв действует вперёд — выпущенное после снова
// действительно, поэтому отзыв снимает выданное, а не блокирует принципала
// навсегда.
type MintedTokenRevocationRepo struct {
	pool *pgxpool.Pool
}

// NewMintedTokenRevocationRepo — построитель.
func NewMintedTokenRevocationRepo(pool *pgxpool.Pool) *MintedTokenRevocationRepo {
	return &MintedTokenRevocationRepo{pool: pool}
}

// ServiceAccountEnabled читает состояние владельца в момент проверки токена.
// Отсутствие строки даёт обычный отказ без раскрытия причины предъявителю.
func (r *MintedTokenRevocationRepo) ServiceAccountEnabled(ctx context.Context, id string) (bool, error) {
	enabled, err := NewSubjectStateReader(r.pool).ServiceAccountEnabled(ctx, id)
	if errors.Is(err, iamerr.ErrInvalidArg) {
		return false, nil
	}
	return enabled, err
}

// RevokedBefore возвращает момент, раньше которого токены субъекта
// недействительны.
//
// Отсутствие записи — ЗАКОННЫЙ ответ «отзыва нет», а не ошибка: пустое обязано
// означать пусто, и вызывающий, получивший ошибку там, где отзыва просто нет,
// закрылся бы на каждом запросе.
func (r *MintedTokenRevocationRepo) RevokedBefore(ctx context.Context, subject string) (time.Time, bool, error) {
	return mintedCutoffQ(ctx, r.pool, subject)
}

func mintedCutoffQ(ctx context.Context, reader rowQuerier, subject string) (time.Time, bool, error) {
	const q = `SELECT revoke_before FROM kaname.minted_token_revocations WHERE subject = $1`
	var at time.Time
	err := reader.QueryRow(ctx, q, subject).Scan(&at)
	if errors.Is(err, pgx.ErrNoRows) {
		return time.Time{}, false, nil
	}
	if err != nil {
		return time.Time{}, false, wrapPgErr(err, "TokenRevocation", subject)
	}
	return at, true, nil
}

// Revoke объявляет недействительными все токены субъекта, выпущенные раньше
// названного момента.
//
// Идемпотентна и МОНОТОННА: повторный отзыв не может отодвинуть границу назад,
// иначе повтор запроса вернул бы к жизни уже отозванное. Это выражено самим
// оператором, а не проверкой-перед-записью: под конкуренцией «прочитать,
// сравнить, записать» дало бы откат границы.
func (r *MintedTokenRevocationRepo) Revoke(ctx context.Context, subject string, before time.Time, reason, decidedBy string) error {
	return upsertMintedCutoff(ctx, r.pool, subject, before, reason, decidedBy)
}

// upsertMintedCutoffSQL — ОДНА операция записи этой отсечки на всё дерево.
//
// Выписана константой, потому что исполнителей у неё двое: пул (глагол выше) и
// ТРАНЗАКЦИЯ вызывающего, которому эта отсечка нужна неделимо с соседней
// (`SessionRevocationsAdapter.RevokeAllUserTokensTx`). Две копии одного
// оператора разошлись бы молча — и разошлась бы та, которую правили последней, —
// а расхождение здесь означает «по одной записи отозван, по другой нет».
//
// # МОМЕНТ МОНОТОНЕН, А ПРИЧИНА И АКТОР ПРИНАДЛЕЖАТ СТОЯЩЕМУ МОМЕНТУ
//
// Монотонный `GREATEST` одинаков у всех писателей этой строки. Но одного его
// мало, и прежняя редакция этим и ограничивалась: причина и актор
// переписывались БЕЗУСЛОВНО. Следствие наступило ровно тогда, когда обе записи
// стали класться одной дверью: полоса входа несёт СВОЙ момент (он бывает раньше
// стоящего), администратор — текущий. На проигравшей записи соседняя строка
// сохраняет причину и актора администратора, а эта — принимала чужие. Итог:
// строка, по которой судит авторитет отзыва НА ПУТИ ЗАПРОСА, называла неверного
// принявшего решение.
//
// Теперь замок тот же, что у соседней строки: причина и актор переписываются
// ТОЛЬКО вместе с принятым моментом, на равных стоит последняя запись.
// Отброшенный момент не переносит сюда ничего.
//
// Тот же замок стоит у схемных писателей этой строки (`kaname.minted_cutoff_on_*`,
// четыре триггера): их определения с `CASE WHEN` по моменту ставит миграция
// `20261003202945_subject_cutoff_writes_both_records_under_one_lock.sql`
// (kaname#335). Правишь замок здесь — правь его и там новой миграцией: держат
// совпадение пробы `TestSubjectCutoff_KN_SCL_*` поведением, а не текстом.
const upsertMintedCutoffSQL = `INSERT INTO kaname.minted_token_revocations (subject, revoke_before, reason, revoked_by)
		VALUES ($1,$2,$3,$4)
		ON CONFLICT (subject) DO UPDATE
		   SET revoke_before = GREATEST(kaname.minted_token_revocations.revoke_before, EXCLUDED.revoke_before),
		       reason        = CASE WHEN EXCLUDED.revoke_before >= kaname.minted_token_revocations.revoke_before
		                            THEN EXCLUDED.reason ELSE kaname.minted_token_revocations.reason END,
		       revoked_by    = CASE WHEN EXCLUDED.revoke_before >= kaname.minted_token_revocations.revoke_before
		                            THEN EXCLUDED.revoked_by ELSE kaname.minted_token_revocations.revoked_by END,
		       updated_at    = CASE WHEN EXCLUDED.revoke_before >= kaname.minted_token_revocations.revoke_before
		                            THEN now() ELSE kaname.minted_token_revocations.updated_at END`

// cutoffExecutor — пул либо транзакция. Операторы отсечки одни, исполнителей двое.
type cutoffExecutor interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
}

// upsertMintedCutoff — запись отсечки ЛЮБЫМ исполнителем.
//
// Проверки входа стоят ЗДЕСЬ, а не у каждого вызывающего: субъект без имени и
// решение без принявшего — строки, которые невозможно ни прочесть, ни оспорить,
// и пропустить их один раз достаточно, чтобы отсечка стала неадресуемой.
func upsertMintedCutoff(ctx context.Context, ex cutoffExecutor,
	subject string, before time.Time, reason, decidedBy string,
) error {
	if err := validateMintedCutoffInput(subject, decidedBy); err != nil {
		return err
	}
	if _, err := ex.Exec(ctx, upsertMintedCutoffSQL, subject, before, reason, decidedBy); err != nil {
		return wrapPgErr(err, "TokenRevocation", subject)
	}
	return nil
}

// validateMintedCutoffInput — проверки входа ОТДЕЛЬНО от исполнения.
//
// Отдельно затем, чтобы их мог позвать писатель ПАРЫ записей — ДО первого
// оператора. Проверка, стоящая после исполнения соседней записи, отвергает вход
// тогда, когда половина уже записана: вызывающий получает отказ, а состояние
// изменено.
func validateMintedCutoffInput(subject, decidedBy string) error {
	if strings.TrimSpace(subject) == "" {
		return fmt.Errorf("%w: revocation must name its subject", iamerr.ErrInvalidArg)
	}
	if strings.TrimSpace(decidedBy) == "" {
		return fmt.Errorf("%w: revocation must name who decided it", iamerr.ErrInvalidArg)
	}
	return nil
}

// ЗДЕСЬ СТОЯЛ ПРИЗНАК «УМЕЕТ ОТКРЫТЬ ТРАНЗАКЦИЮ», И ОН НЕ РАЗЛИЧАЛ
// ИСПОЛНИТЕЛЕЙ (kaname#313).
//
// Признак опирался на наличие метода начала транзакции — и метод этот есть И У
// ТРАНЗАКЦИИ: `pgx.Tx` объявляет ВЛОЖЕННОЕ начало (точка сохранения).
// Доказывается это не рассуждением, а сборкой: утверждение
// `var _ cutoffTxBeginner = (pgx.Tx)(nil)` компилировалось.
//
// Следствие было не в целости пары — она держалась, — а в трёх других вещах:
// ветвь «пула» бралась на ВСЕХ вызывающих, включая транзакционных; шапка
// утверждала, что вложенной транзакции быть не может, ровно там, где она
// открывалась; и поведение при отказе менялось молча — откат к точке сохранения
// вместо отравления внешней транзакции.
//
// Исполнители теперь различаются ПО ТИПУ, а не по форме интерфейса, и перечень
// их ЗАКРЫТ: пул либо транзакция, третьего дверь не принимает. Неизвестный
// исполнитель не получает молча неатомарной полосы — он получает отказ.

// SweepStaleCutoffs убирает отсечки, ставшие БЕССМЫСЛЕННЫМИ, — партией и по
// часам БАЗЫ.
//
// # Предикат бессмысленности — доказательство, а не оценка
//
// Строка отвергает токен, отчеканенный НЕ ПОЗЖЕ `revoke_before` (граница
// включающая, kaname#171). Токен живёт не дольше `MaxTokenTTL` и принимается с
// допуском `ClockSkew`. Значит после
// `revoke_before + MaxTokenTTL + ClockSkew` строка не может изменить ни одного
// исхода: всякий токен, который она отвергла бы, к этому моменту уже отвергнут
// собственным сроком.
//
// Момент бессмысленности и порог снятия — РАЗНЫЕ величины: порог больше на
// слагаемое запаса (`RemovalSlack`), потому что читатель отсечки судит в Go
// (`handler/tokenintrospecthttp`, сравнение отметки выпуска токена), а уборка —
// часами базы, и без запаса снятие приходилось бы ровно на границу, где
// источники могут разойтись. Слагаемое приходит входом и вычисляется реестром
// `apps/kaname/retention` из `pkg/tokenpolicy`.
//
// # Горизонт в БУДУЩЕМ предикату не мешает — by construction
//
// Строка с `revoke_before` в будущем условию `revoke_before < now() − порог` не
// удовлетворяет ни при каком значении слагаемых: правая часть меньше `now()`,
// левая больше. Никакого допущения о том, кто и что пишет, для этого не нужно —
// и довод потому переживает появление писателя, называющего будущее.
//
// # Почему уборка, а не объявление «рост приемлем»
//
// Хотелось принять обратное: отсечка появляется при отзыве, отзыв — действие
// оператора, строк не больше числа принципалов. Замер посылку опроверг. Строку
// пишут ТРИГГЕРЫ применённой миграции `898002`, и один из них ключует её
// идентификатором СНЯТОЙ строки клиента: каждый отозванный ключ даёт НОВЫЙ
// субъект, потому что идентификатор клиента неизменяем (ban #15). Слияние по
// первичному ключу здесь есть и не помогает — его нет МЕЖДУ РАЗНЫМИ ключами.
// Темп ротации выбирает арендатор.
//
// Свидетельство «этому субъекту отзывали» уборка не уносит: путь отзыва пишет
// `iam.session.revoked` в `audit_outbox` той же транзакцией. Оперативная таблица
// отсечек — не журнал, и её укорачивание истории не теряет.
//
// Обход идёт по индексу `minted_token_revocations_revoke_before_idx` (миграция
// `20260827112530`): без него уборка шла бы полным перебором.
func (r *MintedTokenRevocationRepo) SweepStaleCutoffs(ctx context.Context, grace time.Duration, batch int) (int64, bool, error) {
	const q = `
DELETE FROM kaname.minted_token_revocations
 WHERE ctid IN (
     SELECT ctid FROM kaname.minted_token_revocations
      WHERE revoke_before < now() - make_interval(secs => $1)
      ORDER BY revoke_before
      LIMIT $2
      FOR UPDATE SKIP LOCKED
 )`
	tag, err := r.pool.Exec(ctx, q, grace.Seconds(), batch)
	if err != nil {
		return 0, false, wrapPgErr(err, "TokenRevocation", "")
	}
	n := tag.RowsAffected()
	return n, n == int64(batch), nil
}
