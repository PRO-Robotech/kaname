// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

// user_oauth_clients_repos.go — репозиторий персональных access-токенов
// пользователя (UserTokenService — private_key_jwt), зеркало SAOAuthClientRepo
// без federation-полей.
//
// Клиентом токен называется по идентификатору своей строки; второго имени у
// него нет (kaname#362): столбец имени клиента у прежнего внешнего издателя
// снят вместе с поиском по нему.
package pg

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/corelib/safeconv"

	"github.com/PRO-Robotech/kaname/internal/admission"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/personmarks"
	"github.com/PRO-Robotech/kaname/internal/service"
)

// ───────────────────────────────────────────────────────────────────────────
// UserOAuthClient repo
// ───────────────────────────────────────────────────────────────────────────

type UserOAuthClientRepo struct {
	pool *pgxpool.Pool
}

func NewUserOAuthClientRepo(pool *pgxpool.Pool) *UserOAuthClientRepo {
	return &UserOAuthClientRepo{pool: pool}
}

const uocCols = `id, user_id, description, created_by_user_id,
                 created_at, expires_at, last_used_at,
                 public_key_pem, key_algorithm, name, labels,
                 credential_kind, secret_hash`

func (r *UserOAuthClientRepo) Get(ctx context.Context, id domain.UserOAuthClientID) (domain.UserOAuthClient, error) {
	row := r.pool.QueryRow(ctx,
		fmt.Sprintf(`SELECT %s FROM user_oauth_clients WHERE id = $1`, uocCols),
		string(id))
	out, err := scanUserOAuthClient(row)
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.UserOAuthClient{}, iamerr.Wrapf(iamerr.ErrNotFound, "UserToken %s not found", id)
	}
	if err != nil {
		return domain.UserOAuthClient{}, mapErr(err, "", string(id))
	}
	return out, nil
}

// ErrIssuanceMomentRequired — строка удостоверения без момента выдачи. Отказ
// записи, а не подстановка часов базы (kaname#589).
var ErrIssuanceMomentRequired = errors.New("user oauth client: issuance moment is required")

// InsertForActiveOwner сверяет автора записи и удерживает строку владельца
// при выдаче обоих видов удостоверения. Право выпускать за другого человека
// по-прежнему проверяет публичная дверь.
func (r *UserOAuthClientRepo) InsertForActiveOwner(ctx context.Context, txh service.Tx, actor operations.Principal, c domain.UserOAuthClient) (domain.UserOAuthClient, error) {
	subject, named := authzguard.PrincipalSubject(ctx)
	issuer, valid := authzguard.SubjectFromPrincipal(actor)
	if !named || !valid || issuer != subject || c.CreatedByUserID == "" {
		return domain.UserOAuthClient{}, iamerr.ErrPermissionDenied
	}
	lane := shared.CreatedByLaneForUserToken(actor.ID, actor.Type == "service_account", string(c.UserID))
	if err := lane.ValidateRequested(string(c.CreatedByUserID)); err != nil {
		return domain.UserOAuthClient{}, iamerr.ErrPermissionDenied
	}

	tx := txAsPgx(txh)
	if actor.Type != "user" || actor.ID != string(c.UserID) {
		if err := lockUserTokenIssuer(ctx, tx, actor, issuer); err != nil {
			return domain.UserOAuthClient{}, err
		}
	}

	// FOR SHARE совместим с параллельной выдачей. Изменение invite_status
	// или удаление владельца ждёт завершения вставки и аудита.
	var state domain.InviteStatus
	err := tx.QueryRow(ctx, `SELECT invite_status FROM kaname.users WHERE id=$1 FOR SHARE`, string(c.UserID)).Scan(&state)
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.UserOAuthClient{}, iamerr.Wrapf(iamerr.ErrNotFound, "User %s not found", c.UserID)
	}
	if err != nil {
		return domain.UserOAuthClient{}, mapErr(err, "UserOAuthClient.LockOwner", string(c.UserID))
	}
	if !state.MayAuthenticate() {
		return domain.UserOAuthClient{}, iamerr.Wrapf(iamerr.ErrFailedPrecondition, "User %s is not active and cannot be issued a token", c.UserID)
	}
	return r.Insert(ctx, txh, c)
}

// При выдаче за другого человека у вызывающего и владельца разные строки.
// Подтверждённый адрес, состояние пользователя или состояние служебной учётки
// могут измениться после приёма запроса. Удерживаем строку вызывающего в той
// же транзакции до записи удостоверения и аудита.
func lockUserTokenIssuer(ctx context.Context, tx pgx.Tx, actor operations.Principal, subject string) error {
	var (
		err    error
		active bool
	)
	switch actor.Type {
	case "user":
		var state domain.InviteStatus
		err = tx.QueryRow(ctx, `SELECT invite_status FROM kaname.users WHERE id=$1 FOR SHARE`, actor.ID).Scan(&state)
		active = state.MayAuthenticate()
	case "service_account":
		var account domain.ServiceAccount
		err = tx.QueryRow(ctx, `SELECT enabled FROM kaname.service_accounts WHERE id=$1 FOR SHARE`, actor.ID).Scan(&account.Enabled)
		active = account.MayAuthenticate()
	default:
		return iamerr.ErrPermissionDenied
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return iamerr.ErrPermissionDenied
	}
	if err != nil {
		return mapErr(err, "UserOAuthClient.LockIssuer", actor.ID)
	}
	if !active {
		return iamerr.ErrPermissionDenied
	}
	if actor.Type == "user" {
		admitted, err := admission.Subject(ctx, personmarks.NewTransaction(tx), subject)
		if err != nil {
			return mapErr(err, "UserOAuthClient.IssuerAdmission", actor.ID)
		}
		if !admitted {
			return iamerr.ErrPermissionDenied
		}
	}
	return nil
}

// Insert персистит новую строку токена в writer-tx вызывающего. Принимает
// непрозрачный service.Tx (порт use-case), восстанавливает конкретный pgx.Tx
// через txAsPgx, чтобы pgx оставался внутри repo/kaname/pg.
//
// Момент выдачи — ОБЯЗАТЕЛЬНЫЙ вход ([ErrIssuanceMomentRequired]), а не
// подстановка часов базы: момент сравнивается с отсечкой отзыва-всех, и его
// ставит один общий источник (kaname#589). Прежний запасной путь к `now()`
// оставлял второй источник достижимым — строка без момента молча получала
// чужие часы.
func (r *UserOAuthClientRepo) Insert(ctx context.Context, txh service.Tx, c domain.UserOAuthClient) (domain.UserOAuthClient, error) {
	if c.CreatedAt.IsZero() {
		return domain.UserOAuthClient{}, fmt.Errorf("%w: credential %s", ErrIssuanceMomentRequired, c.ID)
	}
	tx := txAsPgx(txh)
	const q = `
		INSERT INTO user_oauth_clients (
		    id, user_id, description, created_by_user_id,
		    created_at, expires_at, last_used_at,
		    public_key_pem, key_algorithm, name, labels,
		    credential_kind, secret_hash
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11::jsonb,
		          $12, COALESCE($13, ''::bytea))
		RETURNING ` + uocCols
	labelsJSON, err := marshalLabels(c.Labels)
	if err != nil {
		return domain.UserOAuthClient{}, mapErr(err, "", string(c.ID))
	}
	row := tx.QueryRow(ctx, q,
		string(c.ID), string(c.UserID),
		string(c.Description), string(c.CreatedByUserID),
		c.CreatedAt.UTC(), nullableTimePtr(c.ExpiresAt), nullableTimePtr(c.LastUsedAt),
		c.PublicKeyPEM, c.KeyAlgorithm, string(c.Name), labelsJSON,
		// Вид ЗАПИСЫВАЕТСЯ. Пустой вид сюда доехать не может — глагол выдачи
		// разрешает его синхронно, до вставки, — но ограничение таблицы всё
		// равно отвергнет пустую строку: словарь закрыт.
		string(c.CredentialKind), c.SecretHash,
	)
	out, err := scanUserOAuthClient(row)
	if err != nil {
		return domain.UserOAuthClient{}, mapErr(err, "", string(c.ID))
	}
	return out, nil
}

// AccountForUser — резолвит account владельца-User по его id и состояние,
// разрешающее ему аутентифицироваться. Используется для стемпинга `account_id`
// на Issue/Revoke user-token Operation-метаданных (иначе account-scoped
// /iam/operations исключает token-операции) и для отказа в выдаче нового токена
// тому, кому аутентификация запрещена.
//
// Строка читается КАК ЕСТЬ, без фильтра по состоянию: фильтр отвечает «нет
// такого пользователя» на пользователя, который есть, — и вызывающий, увидев
// пустой результат, не отличит его от несуществующего. Состояние возвращается,
// чтобы его судили, а не выводили из отсутствия.
//
// Человек без дома (его аккаунт снят, колонка пуста — kaname#664, Р3) — пустой
// аккаунт и состояние, а не отказ: выдача личного токена ему не зависит от
// судьбы аккаунта, а метаданные операции без аккаунта законны.
//
// Нет User → ErrNotFound.
func (r *UserOAuthClientRepo) AccountForUser(ctx context.Context, id domain.UserID) (domain.AccountID, bool, error) {
	var (
		accountID    *string
		inviteStatus string
	)
	err := r.pool.QueryRow(ctx,
		`SELECT account_id, invite_status FROM users WHERE id = $1`, string(id)).Scan(&accountID, &inviteStatus)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", false, iamerr.Wrapf(iamerr.ErrNotFound, "User %s not found", id)
	}
	if err != nil {
		return "", false, mapErr(err, "UserOAuthClient.AccountForUser", string(id))
	}
	return homeAccount(accountID), domain.InviteStatus(inviteStatus).MayAuthenticate(), nil
}

// List возвращает токены владельца-User, страница по id ASC (cursor-based).
func (r *UserOAuthClientRepo) List(ctx context.Context, userID domain.UserID, pageToken string, pageSize int32) ([]domain.UserOAuthClient, string, error) {
	// page_size outside [0..maxListPageSize] is REJECTED, never clamped (a clamp
	// returns a short page indistinguishable from a complete one). 0 → the
	// platform default, the same one every other List of the service applies.
	limit, err := effectivePageSize(pageSize)
	if err != nil {
		return nil, "", err
	}
	pageSize = safeconv.ClampInt32(limit) // already bounded to [1..maxListPageSize]: no clamp happens
	q := `SELECT ` + uocCols + `
	        FROM user_oauth_clients
	       WHERE user_id = $1 AND id > $2
	       ORDER BY id ASC
	       LIMIT $3`
	rows, err := r.pool.Query(ctx, q, string(userID), pageToken, pageSize+1)
	if err != nil {
		return nil, "", mapErr(err, "UserOAuthClient.List", "")
	}
	defer rows.Close()
	var out []domain.UserOAuthClient
	for rows.Next() {
		c, err := scanUserOAuthClient(rows)
		if err != nil {
			return nil, "", mapErr(err, "UserOAuthClient.List", "")
		}
		out = append(out, c)
	}
	if err := rows.Err(); err != nil {
		return nil, "", mapErr(err, "UserOAuthClient.List", "")
	}
	var nextToken string
	if safeconv.IntToInt32(len(out)) > pageSize {
		nextToken = string(out[pageSize-1].ID)
		out = out[:pageSize]
	}
	return out, nextToken, nil
}

// DeleteOwnedByID снимает строку удостоверения ОДНИМ оператором, суженным
// владельцем. Вместе со строкой возвращается время той же транзакции,
// которое записывается в аудит отзыва.
//
// Владелец стоит в самом `WHERE`, а не в проверке перед ним: «прочитать, свериться,
// удалить» — software check-then-act, запрещённый ban #10, и под конкуренцией два
// отзыва проходят проверку оба. Здесь строку выбирает и снимает один оператор под
// row-lock: второй писатель видит уже снятую строку и получает ноль строк.
//
// found=false — ЗАКОННЫЙ исход, а не ошибка. Он покрывает три случая сразу:
// строки не было никогда, строку уже сняли, строка принадлежит другому владельцу.
// Различить их отсюда нельзя BY CONSTRUCTION, и это не упущение, а требование:
// вызывающий, которому вернули бы разные исходы, узнавал бы по различию,
// существует ли ЧУЖОЕ удостоверение (§Hardening #6). Ветки, в
// которой они могли бы разойтись, здесь просто нет.
func (r *UserOAuthClientRepo) DeleteOwnedByID(
	ctx context.Context, txh service.Tx,
	ownerID domain.UserID, id domain.UserOAuthClientID,
) (domain.UserOAuthClient, time.Time, bool, error) {
	tx := txAsPgx(txh)
	row := tx.QueryRow(ctx,
		fmt.Sprintf(`DELETE FROM user_oauth_clients WHERE id = $1 AND user_id = $2 RETURNING %s, transaction_timestamp()`, uocCols),
		string(id), string(ownerID))
	var revokedAt time.Time
	out, err := scanUserOAuthClient(row, &revokedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.UserOAuthClient{}, time.Time{}, false, nil
	}
	if err != nil {
		return domain.UserOAuthClient{}, time.Time{}, false, mapErr(err, "UserOAuthClient.DeleteOwnedByID", string(id))
	}
	return out, revokedAt, true, nil
}

// userTokenHeldTx — есть ли у человека хоть одна строка личного токена
// (kaname#458, Р3 п. 2, Р4): ключ утверждения клиента либо базовый секрет,
// независимо от срока, — одним чтением соединением открытой транзакции.
// Ошибка чтения — не «нет»: она уходит вызывающему, и исход откатывается.
func userTokenHeldTx(ctx context.Context, tx pgx.Tx, ownerID domain.UserID) (bool, error) {
	if ownerID == "" {
		return false, iamerr.Wrapf(iamerr.ErrInvalidArg, "Illegal argument user_id: required")
	}
	var held bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM user_oauth_clients WHERE user_id = $1)`, string(ownerID)).Scan(&held); err != nil {
		return false, mapErr(err, "UserOAuthClient.HeldBy", "")
	}
	return held, nil
}

// ExistsOwnedByID — есть ли у человека ownerID удостоверение id. Предикат тот
// же, что у оператора снятия выше (`id AND user_id`): строка чужого владельца
// отсюда неотличима от отсутствующей BY CONSTRUCTION, ветки, на которой они
// могли бы разойтись, нет.
//
// Ответ классифицирующий, а не решающий: снятие решает оператор снятия под
// своим замком, и проигравший гонку получает там тот же исход «нет». Ошибка
// чтения — НЕ «нет»: она уходит вызывающему как есть, чтобы неполученный ответ
// не был прочитан отсутствием строки.
func (r *UserOAuthClientRepo) ExistsOwnedByID(ctx context.Context, ownerID domain.UserID, id domain.UserOAuthClientID) (bool, error) {
	var exists bool
	err := r.pool.QueryRow(ctx,
		`SELECT EXISTS (SELECT 1 FROM user_oauth_clients WHERE id = $1 AND user_id = $2)`,
		string(id), string(ownerID)).Scan(&exists)
	if err != nil {
		return false, mapErr(err, "UserOAuthClient.ExistsOwnedByID", string(id))
	}
	return exists, nil
}

// TouchLastUsed — атомарное обновление last_used_at (RETURNING для проверки exists).
func (r *UserOAuthClientRepo) TouchLastUsed(ctx context.Context, tx pgx.Tx, id domain.UserOAuthClientID, at time.Time) error {
	tag, err := tx.Exec(ctx,
		`UPDATE user_oauth_clients SET last_used_at = $2 WHERE id = $1`,
		string(id), at)
	if err != nil {
		return mapErr(err, "UserOAuthClient.TouchLastUsed", string(id))
	}
	if tag.RowsAffected() == 0 {
		return iamerr.Wrapf(iamerr.ErrNotFound, "UserToken %s not found", id)
	}
	return nil
}

func scanUserOAuthClient(row pgx.Row, trailing ...any) (domain.UserOAuthClient, error) {
	var (
		c          domain.UserOAuthClient
		expiresAt  sql.NullTime
		lastUsedAt sql.NullTime
		labelsBody []byte
	)
	dest := []any{
		(*string)(&c.ID), (*string)(&c.UserID),
		(*string)(&c.Description), (*string)(&c.CreatedByUserID),
		&c.CreatedAt, &expiresAt, &lastUsedAt,
		&c.PublicKeyPEM, &c.KeyAlgorithm, (*string)(&c.Name), &labelsBody,
		(*string)(&c.CredentialKind), &c.SecretHash,
	}
	if err := row.Scan(append(dest, trailing...)...); err != nil {
		return domain.UserOAuthClient{}, err
	}
	if expiresAt.Valid {
		t := expiresAt.Time
		c.ExpiresAt = &t
	}
	if lastUsedAt.Valid {
		t := lastUsedAt.Time
		c.LastUsedAt = &t
	}
	labels, err := unmarshalLabels(labelsBody)
	if err != nil {
		return domain.UserOAuthClient{}, err
	}
	c.Labels = labels
	return c, nil
}
