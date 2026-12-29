// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

// registration_store.go — адаптер хранилища регистрации (фаза Ф4, задача
// PRO-Robotech/kacho#1270). Порт — `internal/apps/kaname/api/registration`;
// адаптер его НЕ импортирует (пробы пакета зеркала зовут этот адаптер, а
// пакет порта зовёт пакет зеркала — импорт замкнул бы круг в пробах) и
// исполняет структурно: соответствие порту закрепляет композиционный корень
// и харнесс проб присваиванием.
//
// # Одна транзакция базы — три следствия
//
// Writer собирается над ОДНОЙ `pgx.Tx`: писатель зеркала (`writeTx` — тот же,
// что у корневого репозитория; порт отдаёт его вызывающему через
// `MirrorWriter`, и композицию зеркала исполняет use-case), писатель сессии
// (`humanSessionWriter`) и вставка строки способа входа. Отказ любой из
// записей откатывает все три (Ф4-02…Ф4-04); фиксация одна, и отложенные
// проверки схемы — в том числе триггер потолка темпа заведения (Р5) —
// срабатывают на ней и переводятся тем же мостом SQLSTATE→sentinel, что у
// корневого писателя.
//
// Таблицу способа входа этот файл НЕ называет: вставка делегируется функции
// файла адаптера способа входа (`insertLoginMethodTx`, гейт
// `TestLoginVerifierStaysInside`).

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/humansession"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
)

// RegistrationStore — хранилище регистрации на пуле.
type RegistrationStore struct {
	pool                  *pgxpool.Pool
	participantConfigured bool
	participant           *HumanAdmissionParticipant
}

// NewRegistrationStore — адаптер поверх пула.
func NewRegistrationStore(pool *pgxpool.Pool) *RegistrationStore {
	return &RegistrationStore{pool: pool}
}

// Writer — одна транзакция трёх следствий.
//
// Транзакция входит до бизнес-замков. Legacy использует compatibility fence.
// Настроенный participant получает отдельный допуск для новой личности.
// Приглашение и уже занятый адрес проходят через GLOBAL Identity.
// Писатель сессии встроен сюда целиком, снятие записи с
// отзывом выданного в ней этой транзакции представимо, и уровень её назван
// там же, где у остальных дверей писателя сессии (kaname#316).
func (s *RegistrationStore) Writer(ctx context.Context) (*RegistrationWriter, error) {
	w, err := s.beginPersonalAdmissionSession(ctx, "fresh", "", noPersonalAdmissionQueueLock)
	if err != nil {
		if s != nil && s.participantConfigured {
			return nil, err
		}
		return nil, mapErr(err, "Registration.Writer", "")
	}
	return &RegistrationWriter{
		humanSessionWriter: w,
		mirror:             &writeTx{readTx: readTx{tx: w.tx}},
		tx:                 w.tx,
	}, nil
}

// VerificationWriter — транзакция исхода подтверждения адреса (kaname#456,
// Р10): тот же состав, что у регистрации (писатель сессии и писатель зеркала
// над ОДНОЙ `pgx.Tx`, — активация приглашения идёт тем же исходом), но ПЕРВЫМ
// бизнес-оператором взята строка человека замком писателя нескольких сессий:
// подтверждение снимает прочие сессии человека, а запрос письма судит предел
// писем, и одновременные обращения одного человека сериализованы этим замком.
func (s *RegistrationStore) VerificationWriter(ctx context.Context, userID domain.UserID) (*RegistrationWriter, error) {
	return s.verificationWriter(ctx, userID, humansession.VerificationActivateInvite)
}

func (s *RegistrationStore) verificationWriter(ctx context.Context, userID domain.UserID, purpose humansession.VerificationWritePurpose) (*RegistrationWriter, error) {
	var queueLock personalAdmissionQueueLock
	switch purpose {
	case humansession.VerificationRequestLetter:
		queueLock = personalAdmissionMailLock
	case humansession.VerificationConfirmAddress:
		queueLock = personalAdmissionAuditLock
	case humansession.VerificationActivateInvite:
		queueLock = personalAdmissionBothLocks
	default:
		return nil, kaname.ErrInvalidAuthorityFencePlan
	}
	w, err := s.beginPersonalAdmissionSession(ctx, "verification", userID, queueLock)
	if err != nil {
		if s != nil && s.participantConfigured {
			return nil, err
		}
		return nil, mapErr(err, "Verification.Writer", "")
	}
	held, err := holdPersonOf(ctx, w, userID)
	if err != nil {
		return nil, err
	}
	if purpose == humansession.VerificationConfirmAddress {
		// The use case selected ordinary confirmation from its session snapshot.
		// Recheck under the person lock before it can consume the code.
		var pending bool
		err = held.tx.QueryRow(ctx, `SELECT EXISTS (SELECT FROM kaname.users
			WHERE id=$1 AND invite_status='PENDING')`, string(userID)).Scan(&pending)
		if err == nil && pending {
			err = kaname.ErrAuthorityClassificationChanged
		}
		if err != nil {
			return nil, preparedEntryFailure(err, held.Rollback(ctx))
		}
	}
	return held, nil
}

// EmailChangeWriter — транзакция глаголов смены адреса (kaname#635, Р6, Р8):
// тот же состав, что у подтверждения адреса. Исход смены снимает прочие сессии
// человека, а запрос смены судит темп человека, и одновременные обращения
// одного человека сериализованы замком строки человека, взятым первым
// бизнес-оператором после admission entry (legacy fence либо participant). Сила
// замка — глагола, решающего по заведённому (`holdPersonAgainstEnrollment`,
// kaname#770): условие уровня (Р2) читает заведённое этой транзакцией, и
// заведение способа «2», идущее одновременно, с ним не разминётся.
func (s *RegistrationStore) EmailChangeWriter(ctx context.Context, userID domain.UserID) (*RegistrationWriter, error) {
	w, err := s.beginAdmissionSession(ctx)
	if err != nil {
		if s != nil && s.participantConfigured {
			return nil, err
		}
		return nil, mapErr(err, "EmailChange.Writer", "")
	}
	if err := w.holdPersonAgainstEnrollment(ctx, userID); err != nil {
		return nil, preparedEntryFailure(err, policyRollback(ctx, w.tx))
	}
	return &RegistrationWriter{
		humanSessionWriter: w,
		mirror:             &writeTx{readTx: readTx{tx: w.tx}},
		tx:                 w.tx,
	}, nil
}

// holdPersonOf — ПЕРВЫМ бизнес-оператором открытой транзакции строка человека взята
// замком писателя нескольких сессий; писатель сессии и писатель зеркала — над
// той же `pgx.Tx`. Отказ замка откатывает транзакцию.
func holdPersonOf(ctx context.Context, w *humanSessionWriter, userID domain.UserID) (*RegistrationWriter, error) {
	if err := w.holdPersonForSessionSet(ctx, userID); err != nil {
		w.personal.close()
		return nil, preparedEntryFailure(err, policyRollback(ctx, w.tx))
	}
	return &RegistrationWriter{
		humanSessionWriter: w,
		mirror:             &writeTx{readTx: readTx{tx: w.tx}},
		tx:                 w.tx,
	}, nil
}

// RegistrationWriter — одна транзакция трёх следствий над одной `pgx.Tx`.
type RegistrationWriter struct {
	*humanSessionWriter
	// mirror — писатель зеркала над ТОЙ ЖЕ транзакцией; его Commit несёт мост
	// отложенных отказов схемы (accounts_owner_fk, потолок темпа).
	mirror *writeTx
	tx     pgx.Tx
}

// MirrorWriter — писатель зеркала над той же транзакцией (порт зеркала —
// корневой `kaname.Writer`).
func (w *RegistrationWriter) MirrorWriter() kaname.Writer {
	if w.personal == nil {
		return w.mirror
	}
	return &personalBootstrapMirror{writeTx: w.mirror, attempt: w.personal}
}

// EnqueueOwnerBindingReconcile records generation one for the binding created
// by this registration. A worker can claim it as soon as the whole transaction
// commits, including when the request or the registering replica goes away.
func (w *RegistrationWriter) EnqueueOwnerBindingReconcile(ctx context.Context, id domain.AccessBindingID) error {
	_, err := w.tx.Exec(ctx, `INSERT INTO kaname.binding_reconcile_work (binding_id) VALUES ($1)`, string(id))
	return err
}

// Commit — фиксация ОДНОЙ транзакции; отказы, приходящие на фиксации
// (отложенные ограничения и триггеры), переводит мост корневого писателя.
func (w *RegistrationWriter) Commit(ctx context.Context) error {
	defer w.personal.close()
	if _, parallel := w.tx.(*parallelRegistrationTx); parallel {
		return w.mirror.Commit(ctx)
	}
	return w.mirror.mapCommitError(ctx, commitRegistrationTx(ctx, w.tx))
}

func commitRegistrationTx(ctx context.Context, tx pgx.Tx) error {
	finish := kaname.MeasureRegistrationPhase(ctx, kaname.RegistrationCommit)
	err := tx.Commit(ctx)
	finish()
	kaname.NoteRegistrationCommit(ctx, registrationCommitResult(err))
	return err
}

func registrationCommitResult(err error) kaname.RegistrationCommitResult {
	if err == nil {
		return kaname.RegistrationCommitAcknowledged
	}
	var server *pgconn.PgError
	if errors.Is(err, pgx.ErrTxCommitRollback) || (errors.As(err, &server) &&
		(server.SeverityUnlocalized == "ERROR" || server.Severity == "ERROR") &&
		server.Code != "40003" && !strings.HasPrefix(server.Code, "08")) {
		return kaname.RegistrationCommitRejected
	}
	return kaname.RegistrationCommitUnconfirmed
}

// Rollback — откат той же транзакции.
func (w *RegistrationWriter) Rollback(ctx context.Context) error {
	defer w.personal.close()
	finishCleanup := kaname.MeasureRegistrationPhase(ctx, kaname.RegistrationCleanup)
	defer finishCleanup()
	return policyRollback(ctx, w.tx)
}

func (s *RegistrationStore) RunRegistrationWrite(ctx context.Context, body func(context.Context, *RegistrationWriter) error) error {
	if s != nil && !s.participantConfigured {
		finishAttempt := kaname.MeasureRegistrationAttempt(ctx)
		defer finishAttempt()
	}
	return s.runAdmissionWrite(ctx, func(ctx context.Context) (*RegistrationWriter, error) {
		finishOpen := kaname.MeasureRegistrationPhase(ctx, kaname.RegistrationOpen)
		defer finishOpen()
		return s.Writer(ctx)
	}, body)
}
func (s *RegistrationStore) RunVerificationWrite(ctx context.Context, id domain.UserID, purpose humansession.VerificationWritePurpose, body func(context.Context, *RegistrationWriter) error) error {
	err := s.runAdmissionWrite(ctx, func(ctx context.Context) (*RegistrationWriter, error) {
		return s.verificationWriter(ctx, id, purpose)
	}, body)
	return s.resolvePersonalDeadline(ctx, err)
}
func (s *RegistrationStore) RunEmailChangeWrite(ctx context.Context, id domain.UserID, body func(context.Context, *RegistrationWriter) error) error {
	return s.runAdmissionWrite(ctx, func(ctx context.Context) (*RegistrationWriter, error) { return s.EmailChangeWriter(ctx, id) }, body)
}
func (s *RegistrationStore) runAdmissionWrite(ctx context.Context, open func(context.Context) (*RegistrationWriter, error), body func(context.Context, *RegistrationWriter) error) error {
	if s == nil || body == nil {
		return kaname.ErrInvalidAuthorityFencePlan
	}
	if s.participantConfigured {
		return executePreparedAttempts(ctx, open, body)
	}
	return runLegacyAdmission(ctx, open, body)
}

// Legacy не получает retry budget; отмена запроса не мешает ограниченной уборке.
func runLegacyAdmission[T preparedTransaction](ctx context.Context, open func(context.Context) (T, error), body func(context.Context, T) error) (err error) {
	w, err := open(ctx)
	if err != nil {
		return err
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if cleanupErr := w.Rollback(cleanup); cleanupErr != nil && cleanupErr != pgx.ErrTxClosed {
			err = errors.Join(err, cleanupErr)
		}
	}()
	if err = body(ctx, w); err != nil {
		return err
	}
	return w.Commit(ctx)
}
