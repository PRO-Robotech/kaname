// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

// recovery_code_repo.go — адаптер хранилища кода восстановления и того, что
// завершение восстановления пишет сверх сессии (фаза Ф5, задача
// PRO-Robotech/kacho#1271; порт — `internal/apps/kaname/api/humansession`,
// операции на транзакции `humanSessionWriter`).
//
// # Однократность — ОДИН оператор (Р1, Ф5-05)
//
// Применение кода — `UPDATE … SET consumed_at WHERE user_id AND code_digest AND
// consumed_at IS NULL AND expires_at > $now RETURNING …`: под конкуренцией
// строку блокирует первый, второй видит её уже применённой и получает ноль
// строк. Истёкший, чужой, неверный и применённый код различаются ТОЛЬКО тем,
// что ни один из них оператор не находит, — и вызывающему различать их незачем.
//
// Часы — вызывающего (форма Ф-д): момент приходит параметром, `now()` базы
// здесь не судит ничего, кроме уборки.
//
// # Что этот файл НЕ называет
//
// Таблицу способа входа — её называет только её адаптер; запись материала
// делегируется `putLoginVerifierTx` (см. `human_session_repo.go`), чтение цели
// запроса вместе с наличием строки пароля — `recoveryTargetRow`. Журнал
// завершений пишется функцией `insertRecoveryCompletionTx`
// (`recovery_completions_repo.go`); источник события у журнала один — наша
// полоса восстановления (kaname#564).

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/humansession"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/invite_mail_outbox"
)

// RecoveryTarget — см. порт. Чтение одно на обеих полосах запроса (Р2, Р7):
// человек по адресу, подтверждённость адреса и наличие строки пароля — одним
// оператором. Оператор называет таблицу секрета и потому живёт в её адаптере
// (`recoveryTargetRow`, `login_method_repo.go`); сюда возвращаются только
// личность и два признака.
func (r *HumanSessionRepo) RecoveryTarget(ctx context.Context, email domain.Email) (humansession.RecoveryTarget, bool, error) {
	u, verified, hasPassword, err := recoveryTargetRow(ctx, r.pool, email)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return humansession.RecoveryTarget{}, false, nil
		}
		return humansession.RecoveryTarget{}, false, mapErr(err, "RecoveryTarget", "")
	}
	return humansession.RecoveryTarget{User: u, EmailVerified: verified, HasPassword: hasPassword}, true, nil
}

// CloseRecoveryPath — см. порт: ЕДИНСТВЕННЫЙ оператор, снимающий отметку
// открытого пути восстановления (пара `active-identity-has-a-way-in.md`
// AWI-10; держит гейт `TestTheRecoveryPathMarkHasTwoNamedWriters`). Ставит
// отметку только миграция переноса. Снятие без первого пароля той же
// транзакцией отвергает база на фиксации (`users_active_has_a_way_in_fk`).
func (w *humanSessionWriter) CloseRecoveryPath(ctx context.Context, userID domain.UserID) error {
	if userID == "" {
		return iamerr.Wrapf(iamerr.ErrInvalidArg, "Illegal argument user_id: required")
	}
	if _, err := w.tx.Exec(ctx, `UPDATE users SET recovery_path_opened_at = NULL WHERE id = $1 AND recovery_path_opened_at IS NOT NULL`, string(userID)); err != nil {
		return mapErr(err, "User.CloseRecoveryPath", string(userID))
	}
	return nil
}

// SweepUnservableRecoveryCodes — уборка (форма Ф-ж): строки, которые оператор
// применения уже не обслужит — применённые и истёкшие — старше порога.
func (r *HumanSessionRepo) SweepUnservableRecoveryCodes(ctx context.Context, grace time.Duration, batch int) (int64, bool, error) {
	if batch <= 0 {
		return 0, false, iamerr.Wrapf(iamerr.ErrInvalidArg, "Illegal argument batch: must be positive")
	}
	// Строки берутся клеймом `FOR UPDATE SKIP LOCKED` (kaname#774): строку,
	// которую держит транзакция запроса восстановления либо подтверждения смены
	// адреса (`SupersedeRecoveryCodes`), уборка пропускает, а не ждёт. Уборка,
	// не ждущая ни одной строки, в цикл ожиданий не входит при любом порядке
	// строк; пропущенную строку снимет её транзакция либо следующий проход.
	tag, err := r.pool.Exec(ctx, `
		WITH doomed AS (
		     SELECT id FROM recovery_codes
		      WHERE (expires_at <= now() - $1::interval)
		         OR (consumed_at IS NOT NULL AND consumed_at <= now() - $1::interval)
		      ORDER BY id
		      LIMIT $2
		        FOR UPDATE SKIP LOCKED)
		DELETE FROM recovery_codes r
		 USING doomed
		 WHERE r.id = doomed.id`, grace, batch)
	if err != nil {
		return 0, false, mapErr(err, "RecoveryCodes.Sweep", "")
	}
	return tag.RowsAffected(), tag.RowsAffected() >= int64(batch), nil
}

var _ humansession.RecoveryCodeSweeper = (*HumanSessionRepo)(nil)

// recoveryIssuer writes only the code and its mail. It cannot end sessions,
// change credentials or commit the owner's transaction.
type recoveryIssuer struct{ tx pgx.Tx }

// InsertRecoveryCode — см. порт.
func (w *humanSessionWriter) InsertRecoveryCode(ctx context.Context, c domain.RecoveryCode) error {
	return recoveryIssuer{tx: w.tx}.InsertRecoveryCode(ctx, c)
}

func (w recoveryIssuer) InsertRecoveryCode(ctx context.Context, c domain.RecoveryCode) error {
	if err := c.Validate(); err != nil {
		return iamerr.Wrapf(iamerr.ErrInvalidArg, "%s", err.Error())
	}
	_, err := w.tx.Exec(ctx, `
		INSERT INTO recovery_codes (id, user_id, code_digest, issued_at, expires_at)
		VALUES ($1, $2, $3, $4, $5)`,
		string(c.ID), string(c.UserID), string(c.Digest), c.IssuedAt, c.ExpiresAt)
	if err != nil {
		return mapErr(err, "RecoveryCode.Insert", string(c.ID))
	}
	return nil
}

// SupersedeRecoveryCodes — см. порт: неприменённые коды личности снимаются;
// новый запрос вытесняет прежний.
func (w *humanSessionWriter) SupersedeRecoveryCodes(ctx context.Context, userID domain.UserID) (int, error) {
	return recoveryIssuer{tx: w.tx}.SupersedeRecoveryCodes(ctx, userID)
}

func (w recoveryIssuer) SupersedeRecoveryCodes(ctx context.Context, userID domain.UserID) (int, error) {
	tag, err := w.tx.Exec(ctx, `DELETE FROM recovery_codes WHERE user_id = $1 AND consumed_at IS NULL`, string(userID))
	if err != nil {
		return 0, mapErr(err, "RecoveryCode.Supersede", string(userID))
	}
	return int(tag.RowsAffected()), nil
}

// ConsumeRecoveryCode — ОДИН оператор применения (см. шапку).
func (w *humanSessionWriter) ConsumeRecoveryCode(ctx context.Context, userID domain.UserID, digest domain.CodeDigest, now time.Time) (domain.RecoveryCode, bool, error) {
	if digest == "" {
		return domain.RecoveryCode{}, false, nil
	}
	var (
		out        domain.RecoveryCode
		consumedAt time.Time
	)
	err := w.tx.QueryRow(ctx, `
		UPDATE recovery_codes SET consumed_at = $3
		 WHERE user_id = $1 AND code_digest = $2 AND consumed_at IS NULL AND expires_at > $3
		RETURNING id, user_id, code_digest, issued_at, expires_at, consumed_at`,
		string(userID), string(digest), now).Scan(&out.ID, &out.UserID, &out.Digest, &out.IssuedAt, &out.ExpiresAt, &consumedAt)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return domain.RecoveryCode{}, false, nil
		}
		return domain.RecoveryCode{}, false, mapErr(err, "RecoveryCode.Consume", string(userID))
	}
	out.ConsumedAt = &consumedAt
	if w.personal != nil && w.personal.branch == "recovery" && w.personal.user == userID {
		w.personal.credential = digest
	}
	return out, true, nil
}

// EmitRecoveryMail — намерение письма той же транзакцией (Ф5-09), после
// списания окна писем адресата тем же оператором, что у приглашения
// (`chargeInviteMailWindowTx`, окно вида `recovery`; kaname#456). Окно полно —
// `humansession.ErrLetterWindowFull`: письма нет, строка кода откатывается
// вместе с транзакцией.
func (w *humanSessionWriter) EmitRecoveryMail(ctx context.Context, in humansession.RecoveryMailIntent) error {
	return recoveryIssuer{tx: w.tx}.EmitRecoveryMail(ctx, in)
}

func (w recoveryIssuer) EmitRecoveryMail(ctx context.Context, in humansession.RecoveryMailIntent) error {
	if in.Code.IsZero() {
		return iamerr.Wrapf(iamerr.ErrInvalidArg, "Illegal argument recovery_mail.code: required")
	}
	// Адрес судится соединением ЭТОЙ транзакции, после замка строки личности
	// (kaname#776, Р4): оператор READ COMMITTED берёт свой снимок и видит смену
	// адреса, зафиксированную до замка.
	var owned bool
	if err := w.tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM users WHERE id = $1 AND email = $2)`,
		string(in.UserID), in.To).Scan(&owned); err != nil {
		return mapErr(err, "RecoveryMail.Address", string(in.UserID))
	}
	if !owned {
		return humansession.ErrRecoveryAddressMoved
	}
	admitted, err := chargeInviteMailWindowTx(ctx, w.tx, mailWindowRecovery, in.To, in.Limit)
	if err != nil {
		return err
	}
	if !admitted {
		return humansession.ErrLetterWindowFull
	}
	if err := invite_mail_outbox.EmitRecoveryTx(ctx, w.tx, string(in.UserID), string(in.AccountID), in.To, in.Code.Letter(), in.ValidFor); err != nil {
		return mapErr(err, "RecoveryMail.Emit", string(in.UserID))
	}
	return nil
}

// InsertRecoveryCompletion — журнал завершений по ключу потока
// (`insertRecoveryCompletionTx`). Внешний субъект у нашего потока не задан —
// столбец NULL.
func (w *humanSessionWriter) InsertRecoveryCompletion(ctx context.Context, rc domain.RecoveryCompletion) (bool, error) {
	if err := rc.Validate(); err != nil {
		return false, iamerr.Wrapf(iamerr.ErrInvalidArg, "%s", err.Error())
	}
	_, inserted, err := insertRecoveryCompletionTx(ctx, w.tx, rc)
	if err != nil {
		return false, mapErr(err, "RecoveryCompletion.Insert", rc.RecoveryJTI)
	}
	return inserted, nil
}
