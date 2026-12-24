// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

// iam_extension_repos.go — repository for the non-core IAM extension
// service_account_oauth_clients (SAKey — Class A static keys of service accounts).
//
// Holds only SAOAuthClientRepo; the former federation / JIT-eligibility /
// access-binding-condition repos no longer exist.
package pg

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/corelib/safeconv"

	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/service"
)

// ───────────────────────────────────────────────────────────────────────────
// ServiceAccountOAuthClient repo
// ───────────────────────────────────────────────────────────────────────────

type SAOAuthClientRepo struct {
	pool *pgxpool.Pool
}

func NewSAOAuthClientRepo(pool *pgxpool.Pool) *SAOAuthClientRepo {
	return &SAOAuthClientRepo{pool: pool}
}

const socCols = `id, sva_id, description, created_by_user_id,
                 created_at, expires_at, last_used_at,
                 public_key_pem, key_algorithm, trusted_subjects, name, labels,
                 declared_audiences, credential_kind, secret_hash`

func (r *SAOAuthClientRepo) Get(ctx context.Context, id domain.SAOAuthClientID) (domain.ServiceAccountOAuthClient, error) {
	row := r.pool.QueryRow(ctx,
		fmt.Sprintf(`SELECT %s FROM service_account_oauth_clients WHERE id = $1`, socCols),
		string(id))
	out, err := scanSAOAuthClient(row)
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.ServiceAccountOAuthClient{}, iamerr.Wrapf(iamerr.ErrNotFound, "SAOAuthClient %s not found", id)
	}
	if err != nil {
		return domain.ServiceAccountOAuthClient{}, mapErr(err, "", string(id))
	}
	return out, nil
}

// GetByClientID — клиент обмена по имени, которым он себя называет: докерная
// полоса получает имя клиента и спрашивает, какой ключ служебной учётки за ним
// стоит. Прежде тот же вопрос задавал хук выпуска внешнего поставщика; он снят
// с поставщиком (kaname#363).
//
// Имя клиента ключа — идентификатор его строки (kaname#362): второго имени у
// ключа нет. Отвечают на него ТОЛЬКО виды, которые обмениваются как клиент, —
// ключевая пара и федеративный ключ. Секрет клиентом обмена не является: его
// предъявляют как есть, и этот поиск его не находит — ровно как не находил его
// поиск по снятому столбцу, где у секрета было пусто. Расширить множество
// ответа молча значило бы дать секрету дорогу, которой у него не было.
func (r *SAOAuthClientRepo) GetByClientID(ctx context.Context, clientID domain.SAOAuthClientID) (domain.ServiceAccountOAuthClient, error) {
	row := r.pool.QueryRow(ctx,
		fmt.Sprintf(`SELECT %s FROM service_account_oauth_clients
		              WHERE id = $1 AND credential_kind = ANY ($2::text[])`, socCols),
		string(clientID), exchangedClientKinds())
	out, err := scanSAOAuthClient(row)
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.ServiceAccountOAuthClient{}, iamerr.Wrapf(iamerr.ErrNotFound, "ServiceAccount credential %s not found", clientID)
	}
	if err != nil {
		return domain.ServiceAccountOAuthClient{}, mapErr(err, "", string(clientID))
	}
	return out, nil
}

// exchangedClientKinds — виды ключа служебной учётки, которые обмениваются как
// клиент. Перечень выводится из словаря домена, а не выписывается строками:
// выписанный, он разошёлся бы со словарём молча.
func exchangedClientKinds() []string {
	return []string{string(domain.CredentialKindKeypair), string(domain.CredentialKindFederated)}
}

// Insert persists a new SA-OAuth-client row in the caller's writer-tx. Accepts
// the opaque service.Tx (sa_keys use-case port) and recovers the concrete
// pgx.Tx via txAsPgx so pgx stays confined to repo/kaname/pg.
func (r *SAOAuthClientRepo) Insert(ctx context.Context, txh service.Tx, c domain.ServiceAccountOAuthClient) (domain.ServiceAccountOAuthClient, error) {
	if domain.ValidateTrustedSubjectCount(len(c.TrustedSubjects)) != nil {
		return domain.ServiceAccountOAuthClient{}, iamerr.ErrInvalidArg
	}
	tx := txAsPgx(txh)
	found, err := holdSAKeyOwner(ctx, tx, c.SvaID)
	if err != nil {
		return domain.ServiceAccountOAuthClient{}, err
	}
	if !found {
		return domain.ServiceAccountOAuthClient{}, iamerr.ErrFailedPrecondition
	}
	const q = `
		INSERT INTO service_account_oauth_clients (
		    id, sva_id, description, created_by_user_id,
		    created_at, expires_at, last_used_at,
		    public_key_pem, key_algorithm, trusted_subjects, name, labels,
		    declared_audiences, credential_kind, secret_hash
		) VALUES ($1, $2, $3, $4, COALESCE($5, now()), $6, $7, $8, $9, $10::jsonb, $11, $12::jsonb,
		          $13::text[], $14, COALESCE($15, ''::bytea))
		RETURNING ` + socCols
	tsJSON, err := marshalTrustedSubjects(c.TrustedSubjects)
	if err != nil {
		return domain.ServiceAccountOAuthClient{}, mapErr(err, "", string(c.ID))
	}
	labelsJSON, err := marshalLabels(c.Labels)
	if err != nil {
		return domain.ServiceAccountOAuthClient{}, mapErr(err, "", string(c.ID))
	}
	row := tx.QueryRow(ctx, q,
		string(c.ID), string(c.SvaID),
		string(c.Description), string(c.CreatedByUserID),
		nullableTime(c.CreatedAt), nullableTimePtr(c.ExpiresAt), nullableTimePtr(c.LastUsedAt),
		c.PublicKeyPEM, c.KeyAlgorithm, tsJSON, string(c.Name), labelsJSON,
		// Пустой срез, а не nil: колонка объявлена NOT NULL, и «сужения не
		// объявлено» выражается ПУСТЫМ массивом. nil уехал бы NULL-ом и
		// отвергся ограничением — то есть выдача ключа без перечня перестала
		// бы работать вовсе.
		declaredAudiencesParam(c.DeclaredAudiences),
		// Вид ЗАПИСЫВАЕТСЯ. Словарь закрыт ограничением таблицы.
		string(c.CredentialKind), c.SecretHash,
	)
	out, err := scanSAOAuthClient(row)
	if err != nil {
		return domain.ServiceAccountOAuthClient{}, mapErr(err, "", string(c.ID))
	}
	return out, nil
}

// The enrolled issuer uses the final authority fence. Compatibility
// issuance and owner-bound revocation instead hold the exact service
// account and the live account generation through commit. This does
// not change global identity lookup or the key table's sealed trigger set.
func holdSAKeyOwner(ctx context.Context, tx pgx.Tx, id domain.ServiceAccountID) (bool, error) {
	const q = `WITH target AS MATERIALIZED (
        SELECT account_id FROM ONLY kaname.service_accounts WHERE id=$1 FOR SHARE
    )
    SELECT kaname.operation_hold_active_account(t.account_id,g.generation)
    FROM target t LEFT JOIN ONLY kaname.operation_live_instances g
      ON g.object_type='iam.account' AND g.object_id=t.account_id`
	var allowed *bool
	err := tx.QueryRow(ctx, q, id).Scan(&allowed)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, mapErr(err, "SAOAuthClient.Owner", "")
	}
	if allowed == nil {
		return false, iamerr.ErrUnavailable
	}
	if !*allowed {
		return false, iamerr.ErrPermissionDenied
	}
	return true, nil
}

// GetServiceAccount — pool-scoped read of the ServiceAccount behind a mapping
// row. The token hook needs it while a token is being minted, outside any
// transaction of its own; the aggregate reader in `service_account_repo.go` is
// tx-scoped, so the read lives here rather than as a second copy of the query
// somewhere in the composition root — which is where it used to live, and where
// nothing could reach it to check what it selected.
//
// It selects `enabled` because the caller decides on it. A read that stops at
// identity fields answers false for every account alive, so a check written
// against the field would refuse all of them while looking like a working gate.
// The state has to arrive before anything can judge it.
//
// Missing SA → ErrNotFound (well-formed id, no such SA).
func (r *SAOAuthClientRepo) GetServiceAccount(ctx context.Context, id domain.ServiceAccountID) (domain.ServiceAccount, error) {
	var (
		sa                domain.ServiceAccount
		name, description string
	)
	err := r.pool.QueryRow(ctx,
		`SELECT id, account_id, name, description, created_at, enabled
		   FROM service_accounts WHERE id = $1`, string(id)).Scan(
		(*string)(&sa.ID), (*string)(&sa.AccountID),
		&name, &description, &sa.CreatedAt, &sa.Enabled,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.ServiceAccount{}, iamerr.Wrapf(iamerr.ErrNotFound, "ServiceAccount %s not found", id)
	}
	if err != nil {
		return domain.ServiceAccount{}, mapErr(err, "SAOAuthClient.GetServiceAccount", string(id))
	}
	sa.Name = domain.SvcAccountName(name)
	sa.Description = domain.Description(description)
	return sa, nil
}

// AccountForServiceAccount — resolves the owning account of a ServiceAccount by
// its id, and whether that account may authenticate. Used to stamp `account_id`
// on Issue/Revoke SA-key Operation metadata (the account-scoped /iam/operations
// feed otherwise excludes token operations), and by Issue to refuse minting a
// credential for an account that may not use one.
//
// The state comes back with the account rather than through a second call so a
// caller cannot end up deciding on a field this query forgot to select — the
// exact shape of the defect this signature exists to rule out.
//
// Missing SA → ErrNotFound (well-formed id, no such SA).
func (r *SAOAuthClientRepo) AccountForServiceAccount(ctx context.Context, id domain.ServiceAccountID) (domain.AccountID, bool, error) {
	var (
		accountID string
		enabled   bool
	)
	err := r.pool.QueryRow(ctx,
		`SELECT account_id, enabled FROM service_accounts WHERE id = $1 AND `+activeAccount, string(id)).Scan(&accountID, &enabled)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", false, iamerr.Wrapf(iamerr.ErrNotFound, "ServiceAccount %s not found", id)
	}
	if err != nil {
		return "", false, mapErr(err, "SAOAuthClient.AccountForServiceAccount", string(id))
	}
	return domain.AccountID(accountID), enabled, nil
}

// OwnerUserForServiceAccount resolves the account owner (a users(id)) of a
// ServiceAccount via service_accounts → accounts. Used by SAKeyService.Issue to
// stamp a VALID created_by when the caller is a service-account principal (whose
// `sva…` id is not a users row) — the #60 analog for SA-keys. Missing SA →
// ErrNotFound ("ServiceAccount <id> not found", contract tone).
func (r *SAOAuthClientRepo) OwnerUserForServiceAccount(ctx context.Context, id domain.ServiceAccountID) (domain.UserID, error) {
	var ownerUserID string
	err := r.pool.QueryRow(ctx,
		`SELECT a.owner_user_id
		   FROM service_accounts sa
		   JOIN accounts a ON a.id = sa.account_id
		  WHERE sa.id = $1`, string(id)).Scan(&ownerUserID)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", iamerr.Wrapf(iamerr.ErrNotFound, "ServiceAccount %s not found", id)
	}
	if err != nil {
		return "", mapErr(err, "SAOAuthClient.OwnerUserForServiceAccount", string(id))
	}
	return domain.UserID(ownerUserID), nil
}

func marshalTrustedSubjects(ts []domain.TrustedSubject) ([]byte, error) {
	if len(ts) == 0 {
		return []byte("[]"), nil
	}
	type wire struct {
		Issuer         string `json:"issuer"`
		SubjectPattern string `json:"subject_pattern"`
	}
	out := make([]wire, len(ts))
	for i, t := range ts {
		out[i] = wire{Issuer: t.Issuer, SubjectPattern: t.SubjectPattern}
	}
	return json.Marshal(out)
}

func unmarshalTrustedSubjects(body []byte) ([]domain.TrustedSubject, error) {
	if len(body) == 0 {
		return nil, nil
	}
	type wire struct {
		Issuer         string `json:"issuer"`
		SubjectPattern string `json:"subject_pattern"`
	}
	var in []wire
	if err := json.Unmarshal(body, &in); err != nil {
		return nil, fmt.Errorf("unmarshal trusted_subjects: %w", err)
	}
	if len(in) == 0 {
		return nil, nil
	}
	out := make([]domain.TrustedSubject, len(in))
	for i, w := range in {
		out[i] = domain.TrustedSubject{Issuer: w.Issuer, SubjectPattern: w.SubjectPattern}
	}
	return out, nil
}

// List returns OAuth clients owned by the given SA, paged by id ASC.
func (r *SAOAuthClientRepo) List(ctx context.Context, svaID domain.ServiceAccountID, pageToken string, pageSize int32) ([]domain.ServiceAccountOAuthClient, string, error) {
	// page_size outside [0..maxListPageSize] is REJECTED, never clamped (a clamp
	// returns a short page indistinguishable from a complete one). 0 → the
	// platform default, the same one every other List of the service applies.
	limit, err := effectivePageSize(pageSize)
	if err != nil {
		return nil, "", err
	}
	pageSize = safeconv.ClampInt32(limit) // already bounded to [1..maxListPageSize]: no clamp happens
	q := `SELECT ` + socCols + `
	        FROM service_account_oauth_clients
	       WHERE sva_id = $1 AND id > $2
               AND sva_id IN (SELECT id FROM kaname.service_accounts WHERE ` + activeAccount + `)
           ORDER BY id ASC
	       LIMIT $3`
	rows, err := r.pool.Query(ctx, q, string(svaID), pageToken, pageSize+1)
	if err != nil {
		return nil, "", mapErr(err, "SAOAuthClient.List", "")
	}
	defer rows.Close()
	var out []domain.ServiceAccountOAuthClient
	for rows.Next() {
		c, err := scanSAOAuthClient(rows)
		if err != nil {
			return nil, "", mapErr(err, "SAOAuthClient.List", "")
		}
		out = append(out, c)
	}
	if err := rows.Err(); err != nil {
		return nil, "", mapErr(err, "SAOAuthClient.List", "")
	}
	var nextToken string
	if safeconv.IntToInt32(len(out)) > pageSize {
		nextToken = string(out[pageSize-1].ID)
		out = out[:pageSize]
	}
	return out, nextToken, nil
}

// DeleteOwnedByID removes the credential row with ONE statement narrowed by its
// owning service account. It returns the row with the transaction timestamp
// used for the revoke audit event.
//
// The owner sits in the `WHERE`, not in a check ahead of it: read-then-check-then-
// delete is the software check-then-act ban #10 forbids, and under concurrency both
// revokes pass the check. Here one statement selects and removes under a row lock;
// the second writer sees the row gone and gets zero rows.
//
// found=false is a LEGAL outcome, not an error. It covers three cases at once: the
// row never existed, the row was already removed, the row belongs to another owner.
// They cannot be told apart from here BY CONSTRUCTION — which is the requirement,
// not an omission: a caller handed different outcomes would learn from the
// difference whether SOMEONE ELSE'S credential exists (§Hardening #6).
// The branch on which they could diverge simply does not exist.
func (r *SAOAuthClientRepo) DeleteOwnedByID(
	ctx context.Context, txh service.Tx,
	ownerID domain.ServiceAccountID, id domain.SAOAuthClientID,
) (domain.ServiceAccountOAuthClient, time.Time, bool, error) {
	tx := txAsPgx(txh)
	found, err := holdSAKeyOwner(ctx, tx, ownerID)
	if err != nil || !found {
		return domain.ServiceAccountOAuthClient{}, time.Time{}, false, err
	}
	row := tx.QueryRow(ctx,
		fmt.Sprintf(`DELETE FROM service_account_oauth_clients WHERE id = $1 AND sva_id = $2 RETURNING %s, transaction_timestamp()`, socCols),
		string(id), string(ownerID))
	var revokedAt time.Time
	out, err := scanSAOAuthClient(row, &revokedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.ServiceAccountOAuthClient{}, time.Time{}, false, nil
	}
	if err != nil {
		return domain.ServiceAccountOAuthClient{}, time.Time{}, false, mapErr(err, "SAOAuthClient.DeleteOwnedByID", string(id))
	}
	return out, revokedAt, true, nil
}

// ExistsOwnedByID — whether service account ownerID holds key id. The predicate
// is the removal statement's own (`id AND sva_id`): a row of another owner is
// indistinguishable from an absent one BY CONSTRUCTION.
//
// The answer classifies, it does not decide: removal decides under its own row
// lock, and the loser of a race gets the same "absent" there. A read error is
// NOT "absent" — it reaches the caller as is, so an unanswered read is never
// taken for a missing row.
func (r *SAOAuthClientRepo) ExistsOwnedByID(ctx context.Context, ownerID domain.ServiceAccountID, id domain.SAOAuthClientID) (bool, error) {
	var exists bool
	err := r.pool.QueryRow(ctx,
		`SELECT EXISTS (SELECT 1 FROM service_account_oauth_clients WHERE id = $1 AND sva_id = $2)`,
		string(id), string(ownerID)).Scan(&exists)
	if err != nil {
		return false, mapErr(err, "SAOAuthClient.ExistsOwnedByID", string(id))
	}
	return exists, nil
}

// TouchLastUsed — atomic update last_used_at (RETURNING для проверки exists).
func (r *SAOAuthClientRepo) TouchLastUsed(ctx context.Context, tx pgx.Tx, id domain.SAOAuthClientID, at time.Time) error {
	tag, err := tx.Exec(ctx,
		`UPDATE service_account_oauth_clients SET last_used_at = $2 WHERE id = $1`,
		string(id), at)
	if err != nil {
		return mapErr(err, "SAOAuthClient.TouchLastUsed", string(id))
	}
	if tag.RowsAffected() == 0 {
		return iamerr.Wrapf(iamerr.ErrNotFound, "SAOAuthClient %s not found", id)
	}
	return nil
}

func scanSAOAuthClient(row pgx.Row, trailing ...any) (domain.ServiceAccountOAuthClient, error) {
	var (
		c          domain.ServiceAccountOAuthClient
		expiresAt  sql.NullTime
		lastUsedAt sql.NullTime
		tsBody     []byte
		labelsBody []byte
		audiences  []string
	)
	dest := []any{
		(*string)(&c.ID), (*string)(&c.SvaID),
		(*string)(&c.Description), (*string)(&c.CreatedByUserID),
		&c.CreatedAt, &expiresAt, &lastUsedAt,
		&c.PublicKeyPEM, &c.KeyAlgorithm, &tsBody, (*string)(&c.Name), &labelsBody,
		&audiences, (*string)(&c.CredentialKind), &c.SecretHash,
	}
	if err := row.Scan(append(dest, trailing...)...); err != nil {
		return domain.ServiceAccountOAuthClient{}, err
	}
	if expiresAt.Valid {
		t := expiresAt.Time
		c.ExpiresAt = &t
	}
	if lastUsedAt.Valid {
		t := lastUsedAt.Time
		c.LastUsedAt = &t
	}
	ts, err := unmarshalTrustedSubjects(tsBody)
	if err != nil {
		return domain.ServiceAccountOAuthClient{}, err
	}
	c.TrustedSubjects = ts
	labels, err := unmarshalLabels(labelsBody)
	if err != nil {
		return domain.ServiceAccountOAuthClient{}, err
	}
	c.Labels = labels
	// Пустой массив колонки читается как «сужения не объявлено». Отдельного
	// состояния «неизвестно» у него нет: колонка NOT NULL, и строки без
	// значения не бывает.
	if len(audiences) > 0 {
		c.DeclaredAudiences = audiences
	}
	return c, nil
}

// declaredAudiencesParam — параметр записи перечня.
//
// Существует ради одного различия, которое стоит строки: у среза Go есть nil, у
// колонки NOT NULL его нет. Отсутствие перечня и пустой перечень означают ОДНО
// И ТО ЖЕ («сужения не объявлено»), поэтому оба уезжают пустым массивом, а не
// один из них — NULL-ом, который ограничение отвергло бы.
func declaredAudiencesParam(list []string) []string {
	if list == nil {
		return []string{}
	}
	return list
}

// ───────────────────────────────────────────────────────────────────────────
