// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/corelib/tokenpolicy"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
)

// SigningKeyRepo хранит ключи и определяет сроки переходов по часам PostgreSQL.
// Частичный уникальный индекс token_signing_keys_one_active допускает одного подписывающего.
type SigningKeyRepo struct {
	pool *pgxpool.Pool
}

// NewSigningKeyRepo — построитель.
func NewSigningKeyRepo(pool *pgxpool.Pool) *SigningKeyRepo {
	return &SigningKeyRepo{pool: pool}
}

// signingKeyColumns — проекция чтения. Перечень выписан ОДИН раз: две копии
// разошлись бы, и разошлись бы молча — на колонке, которую забыли выбрать.
const signingKeyColumns = `kid, algorithm, state, public_key_pem, private_key_wrapped,
	created_at, not_after, activated_at, retired_at, removed_at, compromised_at, retirement_seen_at`

// Publish записывает порождённый ключ с началом и сроком от одного момента БД.
func (r *SigningKeyRepo) Publish(ctx context.Context, key domain.PublishedKey, wrapped []byte, lifetime time.Duration) (time.Time, error) {
	if err := key.KID.Validate(); err != nil {
		return time.Time{}, fmt.Errorf("%w: %s", iamerr.ErrInvalidArg, err)
	}
	const q = `INSERT INTO kaname.token_signing_keys
		(kid, algorithm, state, public_key_pem, private_key_wrapped,
		 created_at, not_after)
		VALUES ($1,$2,'PUBLISHED',$3,$4,statement_timestamp(),statement_timestamp() + $5::interval)
		RETURNING not_after`
	var notAfter time.Time
	err := r.pool.QueryRow(ctx, q, key.KID, key.Algorithm, key.PublicKeyPEM, wrapped, signingKeyInterval(lifetime)).Scan(&notAfter)
	if err != nil {
		return time.Time{}, wrapPgErr(err, "SigningKey", string(key.KID))
	}
	return notAfter, nil
}

// Get читает строку по идентификатору ключа.
func (r *SigningKeyRepo) Get(ctx context.Context, kid domain.KeyID) (domain.SigningKeyRecord, error) {
	q := `SELECT ` + signingKeyColumns + ` FROM kaname.token_signing_keys WHERE kid = $1`
	row := r.pool.QueryRow(ctx, q, string(kid))
	rec, err := scanSigningKey(row)
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.SigningKeyRecord{}, fmt.Errorf("%w: SigningKey %s", iamerr.ErrNotFound, kid)
	}
	if err != nil {
		return domain.SigningKeyRecord{}, wrapPgErr(err, "SigningKey", string(kid))
	}
	return rec, nil
}

// Active возвращает подписывающий ключ.
func (r *SigningKeyRepo) Active(ctx context.Context) (domain.SigningKeyRecord, error) {
	rec, _, err := r.ActiveSnapshot(ctx)
	return rec, err
}

// ActiveSnapshot читает ключ и время начала оператора в одном запросе. Даже
// если результат задержался, время относится к выбору ключа, видимого в этом
// снимке. Отсутствие подписывающего возвращается как FailedPrecondition.
//
// Церемония читает ключ в открытой транзакции обмена кода или обновления токена.
// READ COMMITTED даёт свежий снимок при каждом чтении и проверке без второй
// связи из пула.
func (r *SigningKeyRepo) ActiveSnapshot(ctx context.Context) (domain.SigningKeyRecord, time.Time, error) {
	q := `SELECT ` + signingKeyColumns + `, statement_timestamp() FROM kaname.token_signing_keys WHERE state = 'ACTIVE'`
	// В расширенном протоколе сервер берёт снимок при Bind и обновляет
	// statement_timestamp() при Execute. Один Query ставит время до снимка.
	const mode = pgx.QueryExecModeSimpleProtocol
	var at time.Time
	rec, err := scanSigningKey(r.signingRequestRow(ctx, q, mode), &at)
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.SigningKeyRecord{}, time.Time{}, fmt.Errorf("%w: no active signing key", iamerr.ErrFailedPrecondition)
	}
	if err != nil {
		return domain.SigningKeyRecord{}, time.Time{}, wrapPgErr(err, "SigningKey", "")
	}
	return rec, at, nil
}

// CheckSigningKey допускает завершение выпуска после штатной ротации. Отзыв
// или исчезновение ключа между первоначальным снимком и подписью останавливает выдачу.
func (r *SigningKeyRepo) CheckSigningKey(ctx context.Context, kid domain.KeyID) error {
	const q = `SELECT EXISTS (SELECT FROM kaname.token_signing_keys WHERE kid = $1 AND state IN ('ACTIVE','RETIRED'))`
	var accepted bool
	if err := r.signingRequestRow(ctx, q, kid).Scan(&accepted); err != nil {
		return wrapPgErr(err, "SigningKey", string(kid))
	}
	if !accepted {
		return fmt.Errorf("%w: SigningKey %s is no longer available for issuance", iamerr.ErrFailedPrecondition, kid)
	}
	return nil
}

func (r *SigningKeyRepo) signingRequestRow(ctx context.Context, q string, args ...any) pgx.Row {
	if unit, inUnit := unitFrom(ctx); inUnit && unit.tx != nil {
		return unit.tx.QueryRow(ctx, q, args...)
	}
	if tx, inRequest := requestTx(ctx); inRequest {
		return tx.QueryRow(ctx, q, args...)
	}
	return r.pool.QueryRow(ctx, q, args...)
}

// RotationCandidate отбирает подписывающего по времени БД, без чтения материала.
// Окончательное решение о передаче принимается под блокировками.
func (r *SigningKeyRepo) RotationCandidate(ctx context.Context, lead time.Duration) (domain.KeyID, error) {
	const q = `SELECT kid, not_after <= statement_timestamp() + $1::interval
		FROM kaname.token_signing_keys WHERE state = 'ACTIVE'`
	var kid domain.KeyID
	var due bool
	err := r.pool.QueryRow(ctx, q, signingKeyInterval(lead)).Scan(&kid, &due)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", fmt.Errorf("%w: no active signing key", iamerr.ErrFailedPrecondition)
	}
	if err != nil {
		return "", wrapPgErr(err, "SigningKey", "")
	}
	if !due {
		return "", nil
	}
	return kid, nil
}

const signingKeySet = ` FROM kaname.token_signing_keys
	WHERE state IN ('PUBLISHED','ACTIVE','RETIRED')
	ORDER BY created_at, kid`

// KeySet возвращает материал ключей для проверки ключа обёртки.
func (r *SigningKeyRepo) KeySet(ctx context.Context) ([]domain.SigningKeyRecord, error) {
	q := `SELECT ` + signingKeyColumns + signingKeySet
	rows, err := r.pool.Query(ctx, q)
	if err != nil {
		return nil, wrapPgErr(err, "SigningKey", "")
	}
	defer rows.Close()
	var out []domain.SigningKeyRecord
	for rows.Next() {
		rec, err := scanSigningKey(rows)
		if err != nil {
			return nil, wrapPgErr(err, "SigningKey", "")
		}
		out = append(out, rec)
	}
	if err := rows.Err(); err != nil {
		return nil, wrapPgErr(err, "SigningKey", "")
	}
	return out, nil
}

// PublishedSet обслуживает JWKS публичной проекцией ключей.
func (r *SigningKeyRepo) PublishedSet(ctx context.Context) ([]domain.PublishedKey, error) {
	rows, err := r.pool.Query(ctx, `SELECT kid, algorithm, public_key_pem`+signingKeySet)
	if err != nil {
		return nil, wrapPgErr(err, "SigningKey", "")
	}
	keys, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (domain.PublishedKey, error) {
		var key domain.PublishedKey
		err := row.Scan(&key.KID, &key.Algorithm, &key.PublicKeyPEM)
		return key, err
	})
	if err != nil {
		return nil, wrapPgErr(err, "SigningKey", "")
	}
	return keys, nil
}

// Activate делает опубликованный ключ подписывающим. Повтор с текущим ключом идемпотентен.
func (r *SigningKeyRepo) Activate(ctx context.Context, kid domain.KeyID) error {
	_, err := r.activate(ctx, kid, nil, 0)
	return err
}

// ReplaceActive передаёт подпись только от ожидаемого ключа. Положительный
// lead требует наступления срока ротации в транзакции передачи.
func (r *SigningKeyRepo) ReplaceActive(ctx context.Context, next, expected domain.KeyID, lead time.Duration) (time.Time, error) {
	return r.activate(ctx, next, &expected, lead)
}

func (r *SigningKeyRepo) activate(ctx context.Context, next domain.KeyID, expected *domain.KeyID, lead time.Duration) (time.Time, error) {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return time.Time{}, wrapPgErr(err, "SigningKey", string(next))
	}
	defer func() { _ = tx.Rollback(ctx) }()

	// Порядок для обеих команд — подписывающий, затем опубликованный ключ.
	// Срок и штамп вывода определяются после ожидания обеих строк: пока
	// передача не зафиксирована, прежний ключ доступен новым запросам выдачи.
	const lockActive = `SELECT kid FROM kaname.token_signing_keys
		WHERE state = 'ACTIVE' AND ($1::text IS NULL OR kid = $1) FOR UPDATE`
	var current domain.KeyID
	err = tx.QueryRow(ctx, lockActive, expected).Scan(&current)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return time.Time{}, wrapPgErr(err, "SigningKey", string(next))
	}
	if expected != nil && (current == "" || current != *expected) {
		return time.Time{}, fmt.Errorf("%w: SigningKey %s is no longer the signing key", iamerr.ErrFailedPrecondition, *expected)
	}
	if expected == nil && current != "" && current == next {
		return time.Time{}, nil
	}
	const lockNext = `SELECT kid FROM kaname.token_signing_keys
		WHERE kid = $1 AND state = 'PUBLISHED' FOR UPDATE`
	var locked domain.KeyID
	if err := tx.QueryRow(ctx, lockNext, next).Scan(&locked); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return time.Time{}, fmt.Errorf("%w: SigningKey %s cannot become the signing key", iamerr.ErrFailedPrecondition, next)
		}
		return time.Time{}, wrapPgErr(err, "SigningKey", string(next))
	}
	var retiredAt *time.Time
	if current != "" {
		const demote = `UPDATE kaname.token_signing_keys
			SET state = 'RETIRED', retired_at = statement_timestamp()
			WHERE kid = $1 AND state = 'ACTIVE'
			  AND ($3 OR not_after <= statement_timestamp() + $2::interval)
			RETURNING retired_at`
		if err := tx.QueryRow(ctx, demote, current, signingKeyInterval(lead), lead == 0).Scan(&retiredAt); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return time.Time{}, fmt.Errorf("%w: SigningKey %s is no longer due for rotation", iamerr.ErrFailedPrecondition, current)
			}
			return time.Time{}, wrapPgErr(err, "SigningKey", string(current))
		}
	}
	const promote = `UPDATE kaname.token_signing_keys
		SET state = 'ACTIVE', activated_at = COALESCE($2::timestamptz, statement_timestamp())
		WHERE kid = $1 AND state = 'PUBLISHED' RETURNING kid`
	if err := tx.QueryRow(ctx, promote, next, retiredAt).Scan(&locked); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return time.Time{}, fmt.Errorf("%w: SigningKey %s cannot become the signing key", iamerr.ErrFailedPrecondition, next)
		}
		return time.Time{}, wrapPgErr(err, "SigningKey", string(next))
	}
	if err := tx.Commit(ctx); err != nil {
		return time.Time{}, wrapPgErr(err, "SigningKey", string(next))
	}
	if retiredAt == nil {
		return time.Time{}, nil
	}
	return *retiredAt, nil
}

// Retire выводит из обращения ОПУБЛИКОВАННЫЙ ключ, оставляя его в наборе на
// отсрочку.
//
// Подписывающего этот переход НЕ выводит (#314): подписывающий покидает подпись
// только передачей преемнику (ReplaceActive, Activate) либо объявлением
// утечки. Иначе вывод без преемника оставлял бы службу без подписи, а условие
// «ключ ещё не подписывает» держалось бы чтением перед записью — окном, в
// которое ключ успевает вступить в подпись.
func (r *SigningKeyRepo) Retire(ctx context.Context, kid domain.KeyID) (time.Time, error) {
	return r.transition(ctx, kid, `UPDATE kaname.token_signing_keys
		SET state = 'RETIRED', retired_at = clock_timestamp()
		WHERE kid = $1 AND state = 'PUBLISHED' RETURNING retired_at`)
}

// Compromise объявляет ключ утёкшим: он покидает набор немедленно.
//
// Отдельный глагол, а не ветка вывода из ротации: оператор, выводящий ключ, и
// оператор, объявляющий его утёкшим, принимают решения разной цены.
func (r *SigningKeyRepo) Compromise(ctx context.Context, kid domain.KeyID) error {
	_, err := r.transition(ctx, kid, `UPDATE kaname.token_signing_keys
		SET state = 'COMPROMISED', compromised_at = clock_timestamp()
		WHERE kid = $1 AND state <> 'COMPROMISED' RETURNING compromised_at`)
	return err
}

func (r *SigningKeyRepo) transition(ctx context.Context, kid domain.KeyID, q string) (time.Time, error) {
	var at time.Time
	if err := r.pool.QueryRow(ctx, q, kid).Scan(&at); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return time.Time{}, fmt.Errorf("%w: SigningKey %s cannot take this transition", iamerr.ErrFailedPrecondition, kid)
		}
		return time.Time{}, wrapPgErr(err, "SigningKey", string(kid))
	}
	return at, nil
}

const signingKeySweepBatch = 32

// ObserveRetirements отмечает только видимые в отдельном операторе RETIRED.
// Пока передача подписи не зафиксирована, читатель ещё может увидеть ACTIVE.
func (r *SigningKeyRepo) ObserveRetirements(ctx context.Context) error {
	const q = `WITH candidates AS MATERIALIZED (
		SELECT kid FROM kaname.token_signing_keys
		WHERE state = 'RETIRED' AND retirement_seen_at IS NULL
		ORDER BY created_at, kid LIMIT $1 FOR UPDATE SKIP LOCKED
	)
	UPDATE kaname.token_signing_keys AS k
	SET retirement_seen_at = clock_timestamp()
	FROM candidates AS c
	WHERE k.kid = c.kid AND k.state = 'RETIRED' AND k.retirement_seen_at IS NULL`
	if _, err := r.pool.Exec(ctx, q, signingKeySweepBatch); err != nil {
		return wrapPgErr(err, "SigningKey", "")
	}
	return nil
}

// Sweep выбирает и меняет небольшую партию одним оператором. Захваченные строки
// заняты до фиксации и пропускаются соседями. При откате их видит следующий
// проход. Последовательные состояния делают повтор после потери ответа безопасным.
func (r *SigningKeyRepo) Sweep(ctx context.Context, strandedAfter, removalGrace time.Duration) ([]domain.SigningKeySweepChange, error) {
	if strandedAfter <= 0 || removalGrace < tokenpolicy.KeyRemovalGrace {
		return nil, fmt.Errorf("%w: signing key sweep requires a positive stranded age and at least %s of removal grace",
			iamerr.ErrInvalidArg, tokenpolicy.KeyRemovalGrace)
	}
	// created_at ограничивает диапазон частичного индекса. GREATEST также
	// удерживает старые строки, в которых вывод датирован раньше активации.
	const q = `WITH candidates AS MATERIALIZED (
		SELECT k.kid FROM kaname.token_signing_keys AS k
		WHERE k.state IN ('PUBLISHED','ACTIVE','RETIRED')
		  AND k.created_at <= statement_timestamp() - LEAST($1::interval, $2::interval)
		  AND ((k.state = 'PUBLISHED' AND k.created_at <= statement_timestamp() - $1)
		    OR (k.state = 'RETIRED' AND k.retirement_seen_at IS NOT NULL
		        AND GREATEST(k.retirement_seen_at, k.retired_at, k.activated_at, k.created_at) <= statement_timestamp() - $2))
		ORDER BY k.created_at, k.kid
		LIMIT $3 FOR UPDATE SKIP LOCKED
	)
	UPDATE kaname.token_signing_keys AS k
	SET state = CASE k.state WHEN 'PUBLISHED' THEN 'RETIRED' ELSE 'REMOVED' END,
	    retired_at = CASE k.state WHEN 'PUBLISHED' THEN clock_timestamp() ELSE k.retired_at END,
	    removed_at = CASE k.state WHEN 'RETIRED' THEN clock_timestamp() END
	FROM candidates AS c
	WHERE k.kid = c.kid
	  AND ((k.state = 'PUBLISHED' AND k.created_at <= clock_timestamp() - $1)
	    OR (k.state = 'RETIRED' AND k.retirement_seen_at IS NOT NULL
	        AND GREATEST(k.retirement_seen_at, k.retired_at, k.activated_at, k.created_at) <= clock_timestamp() - $2))
	RETURNING k.kid, k.state, k.created_at, k.retired_at`
	rows, err := r.pool.Query(ctx, q,
		signingKeyInterval(strandedAfter), signingKeyInterval(removalGrace), signingKeySweepBatch)
	if err != nil {
		return nil, wrapPgErr(err, "SigningKey", "")
	}
	changes, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (domain.SigningKeySweepChange, error) {
		var change domain.SigningKeySweepChange
		err := row.Scan(&change.KID, &change.State, &change.CreatedAt, &change.RetiredAt)
		return change, err
	})
	if err != nil {
		return nil, wrapPgErr(err, "SigningKey", "")
	}
	return changes, nil
}

func signingKeyInterval(d time.Duration) pgtype.Interval {
	return pgtype.Interval{Microseconds: d.Microseconds(), Valid: true}
}

// rowScanner — общий вид pgx.Row и pgx.Rows для одной функции разбора.
type rowScanner interface{ Scan(dest ...any) error }

func scanSigningKey(row rowScanner, extra ...any) (domain.SigningKeyRecord, error) {
	var (
		rec   domain.SigningKeyRecord
		kid   string
		alg   string
		state string
	)
	fields := []any{&kid, &alg, &state, &rec.PublicKeyPEM, &rec.PrivateKeyWrapped,
		&rec.CreatedAt, &rec.NotAfter, &rec.ActivatedAt, &rec.RetiredAt,
		&rec.RemovedAt, &rec.CompromisedAt, &rec.RetirementSeenAt}
	err := row.Scan(append(fields, extra...)...)
	if err != nil {
		return domain.SigningKeyRecord{}, err
	}
	rec.KID = domain.KeyID(kid)
	rec.Algorithm = domain.SigningAlgorithm(alg)
	rec.State = domain.SigningKeyState(state)
	return rec, nil
}
