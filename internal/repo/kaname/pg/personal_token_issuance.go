// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
)

// PersonalTokenIssuanceRepo records IAM-audience UserToken exchanges. A
// record proves the original binding only. The reader rechecks its validity.
type PersonalTokenIssuanceRepo struct{ pool *pgxpool.Pool }

func NewPersonalTokenIssuanceRepo(pool *pgxpool.Pool) *PersonalTokenIssuanceRepo {
	return &PersonalTokenIssuanceRepo{pool: pool}
}

func (r *PersonalTokenIssuanceRepo) RecordPersonalToken(ctx context.Context, jti, userID, clientID string, issuedAt, expiresAt time.Time) error {
	if r == nil || r.pool == nil {
		return iamerr.ErrUnavailable
	}
	if jti == "" || clientID == "" || userID == "" || issuedAt.IsZero() || !expiresAt.After(issuedAt) {
		return iamerr.ErrInvalidArg
	}
	const record = `INSERT INTO kaname.personal_token_issuances(jti,user_id,client_id,issued_at,expires_at)
 SELECT $1,u.id,c.id,$4,$5
 FROM kaname.user_oauth_clients c JOIN kaname.users u ON u.id=c.user_id
 WHERE u.id=$2 AND c.id=$3 AND u.invite_status='ACTIVE'
   AND (c.expires_at IS NULL OR c.expires_at >= $5)
   AND $5 > statement_timestamp()`
	tag, err := NewOAuthCeremonyRepo(r.pool).execWriter(ctx, record, jti, userID, clientID, issuedAt, expiresAt)
	if err != nil {
		return wrapPgErr(err, "PersonalTokenIssuance.Record", "")
	}
	if tag.RowsAffected() != 1 {
		return iamerr.ErrUnavailable
	}
	return nil
}
