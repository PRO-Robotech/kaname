// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

// session_revocations_repo.go — extended SessionRevocationRepo methods used by
// hook handlers: revoked_by_user_id + bulk-recent lookup for warm-up cache.
package pg

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/PRO-Robotech/corelib/safeconv"

	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
)

// revokeWithAdminUpsert — the canonical session_revocations upsert SQL, shared
// by the pool-scoped RevokeWithAdmin and the tx-scoped RevokeWithAdminTx.
// При повторе одной сессии момент отзыва и его срок сохраняют свои максимумы.
// Причина и актор описывают отзыв с последним моментом; равенство допускает
// уточнение тем же порядком, что и у пользовательской отсечки.
const revokeWithAdminUpsert = `
	-- Serialize the first revocation with execution of an admitted command.
	-- The shared side is held by operation_hold_login through the effect.
	WITH held AS MATERIALIZED (
	    SELECT pg_advisory_xact_lock(1262569311,hashtext($1))
	)
	INSERT INTO session_revocations (token_jti, revoked_at, reason, user_id, ttl_expires_at, revoked_by_user_id)
	SELECT $1, COALESCE($2, now()), $3, $4, $5, NULLIF($6, '') FROM held
	ON CONFLICT (token_jti) DO UPDATE
	    SET revoked_at = GREATEST(session_revocations.revoked_at, EXCLUDED.revoked_at),
	        reason = CASE WHEN EXCLUDED.revoked_at >= session_revocations.revoked_at
	                      THEN EXCLUDED.reason ELSE session_revocations.reason END,
	        ttl_expires_at = GREATEST(session_revocations.ttl_expires_at, EXCLUDED.ttl_expires_at),
	        revoked_by_user_id = CASE WHEN EXCLUDED.revoked_at >= session_revocations.revoked_at
	                                  THEN EXCLUDED.revoked_by_user_id ELSE session_revocations.revoked_by_user_id END
	WHERE session_revocations.user_id = EXCLUDED.user_id
	RETURNING token_jti, revoked_at, reason, user_id, ttl_expires_at`

// RevokeWithAdmin — INSERT с поддержкой revoked_by_user_id (pool-scoped).
// revokedBy может быть "" (system / CAEP push).
func (r *SessionRevocationRepo) RevokeWithAdmin(ctx context.Context, s domain.SessionRevocation, revokedBy domain.UserID) (domain.SessionRevocation, error) {
	return scanRevokeWithAdmin(r.pool.QueryRow(ctx, revokeWithAdminUpsert,
		s.TokenJTI, nullableTime(s.RevokedAt), s.Reason,
		string(s.UserID), s.TTLExpiresAt, string(revokedBy),
	), s.TokenJTI)
}

// RevokeWithAdminTx — tx-scoped variant of RevokeWithAdmin. Runs the identical
// upsert on the caller-supplied tx so the revocation can commit atomically with
// an audit_outbox row (запрет #10). Same idempotent ON CONFLICT
// contract; both entry points return the effective stored record.
func (r *SessionRevocationRepo) RevokeWithAdminTx(ctx context.Context, tx pgx.Tx, s domain.SessionRevocation, revokedBy domain.UserID) (domain.SessionRevocation, error) {
	return scanRevokeWithAdmin(tx.QueryRow(ctx, revokeWithAdminUpsert,
		s.TokenJTI, nullableTime(s.RevokedAt), s.Reason,
		string(s.UserID), s.TTLExpiresAt, string(revokedBy),
	), s.TokenJTI)
}

func scanRevokeWithAdmin(row pgx.Row, jti string) (domain.SessionRevocation, error) {
	var out domain.SessionRevocation
	var userID string
	if err := row.Scan(&out.TokenJTI, &out.RevokedAt, &out.Reason, &userID, &out.TTLExpiresAt); err != nil {
		return domain.SessionRevocation{}, mapErr(err, "", jti)
	}
	out.UserID = domain.UserID(userID)
	return out, nil
}

// ListRecent — bulk-load всех jti revoked within last `window`. Используется
// api-gateway pod'ом при cold-start для warm-up in-memory кеша.
func (r *SessionRevocationRepo) ListRecent(ctx context.Context, window time.Duration) ([]domain.SessionRevocation, error) {
	if window <= 0 {
		window = 15 * time.Minute
	}
	const q = `
		SELECT token_jti, revoked_at, reason, user_id, ttl_expires_at
		  FROM session_revocations
		 WHERE revoked_at > now() - $1::interval
		   AND ttl_expires_at > now()
		 ORDER BY revoked_at DESC`
	rows, err := r.pool.Query(ctx, q, window.String())
	if err != nil {
		return nil, mapErr(err, "ListRecent", "")
	}
	defer rows.Close()
	var out []domain.SessionRevocation
	for rows.Next() {
		var sr domain.SessionRevocation
		var userID string
		if err := rows.Scan(&sr.TokenJTI, &sr.RevokedAt, &sr.Reason, &userID, &sr.TTLExpiresAt); err != nil {
			return nil, mapErr(err, "ListRecent.scan", "")
		}
		sr.UserID = domain.UserID(userID)
		out = append(out, sr)
	}
	return out, rows.Err()
}

// ListByUser — one CURSOR-PAGED page of the user's active (not-yet-expired)
// revocations, newest first.
//
// This is an audit enumeration, so a page that was cut must SAY it was cut: the
// returned token continues the walk and an empty token means the history is
// exhausted. It used to take a bare limit, apply it and return nothing else — so
// a user with more revocations than the limit had the rest of the history
// dropped while the response looked whole.
//
// Ordering is (revoked_at, token_jti) DESC — the jti breaks ties so the cursor
// is total; ordering on the timestamp alone lets two revocations of the same
// instant swap places between pages, which either repeats or skips a row.
//
// page_size outside [0..maxListPageSize] is REJECTED (ErrInvalidArg →
// INVALID_ARGUMENT), never clamped: a clamp answers 200 OK with a short page
// the caller cannot tell apart from a complete one. 0 means the default. A
// page_token that does not decode is rejected the same way — an ignored cursor
// re-serves page one under a token the caller believes advances.
func (r *SessionRevocationRepo) ListByUser(ctx context.Context, userID string, pageSize int32, pageToken string) ([]domain.SessionRevocation, string, error) {
	limit, err := effectivePageSize(pageSize)
	if err != nil {
		return nil, "", err
	}
	pageSize = safeconv.ClampInt32(limit) // already bounded to [1..maxListPageSize]: no clamp happens

	args := []any{userID, limit + 1} // +1 row probes for a next page
	cursor := ""
	if pageToken != "" {
		ts, jti, err := decodePageToken(pageToken)
		if err != nil {
			return nil, "", iamerr.Wrapf(iamerr.ErrInvalidArg, "invalid page_token")
		}
		cursor = " AND (revoked_at, token_jti) < ($3, $4)"
		args = append(args, ts, jti)
	}

	q := `
		SELECT token_jti, revoked_at, reason, user_id, ttl_expires_at
		  FROM session_revocations
		 WHERE user_id = $1 AND ttl_expires_at > now()` + cursor + `
		 ORDER BY revoked_at DESC, token_jti DESC
		 LIMIT $2`
	rows, err := r.pool.Query(ctx, q, args...)
	if err != nil {
		return nil, "", mapErr(err, "ListByUser", "")
	}
	defer rows.Close()
	var out []domain.SessionRevocation
	for rows.Next() {
		var sr domain.SessionRevocation
		var uid string
		if err := rows.Scan(&sr.TokenJTI, &sr.RevokedAt, &sr.Reason, &uid, &sr.TTLExpiresAt); err != nil {
			return nil, "", mapErr(err, "ListByUser.scan", "")
		}
		sr.UserID = domain.UserID(uid)
		out = append(out, sr)
	}
	if err := rows.Err(); err != nil {
		return nil, "", mapErr(err, "ListByUser.rows", "")
	}

	next := ""
	if int64(len(out)) > int64(pageSize) {
		last := out[pageSize-1]
		next = encodePageToken(last.RevokedAt, last.TokenJTI)
		out = out[:pageSize]
	}
	return out, next, nil
}

// GetByJTI — single-row lookup. Возвращает ErrNotFound если row нет или ttl
// уже истек.
func (r *SessionRevocationRepo) GetByJTI(ctx context.Context, jti string) (domain.SessionRevocation, error) {
	const q = `
		SELECT token_jti, revoked_at, reason, user_id, ttl_expires_at
		  FROM session_revocations
		 WHERE token_jti = $1 AND ttl_expires_at > now()`
	row := r.pool.QueryRow(ctx, q, jti)
	var sr domain.SessionRevocation
	var userID string
	err := row.Scan(&sr.TokenJTI, &sr.RevokedAt, &sr.Reason, &userID, &sr.TTLExpiresAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.SessionRevocation{}, iamerr.Wrapf(iamerr.ErrNotFound, "session revocation %s not found", jti)
	}
	if err != nil {
		return domain.SessionRevocation{}, mapErr(err, "", jti)
	}
	sr.UserID = domain.UserID(userID)
	return sr, nil
}
