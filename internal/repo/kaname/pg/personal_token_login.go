// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"errors"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/jackc/pgx/v5"

	"github.com/PRO-Robotech/corelib/tokenpolicy"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/personmarks"
	"github.com/PRO-Robotech/kaname/internal/tokenrevocation"
	"github.com/PRO-Robotech/kaname/internal/workloadfed"
)

// Standalone checks use a single primary snapshot too. On a paged read
// the same proof is repeated on the page transaction below.
func (r *HumanSessionRepo) PersonalTokenLogin(ctx context.Context, user domain.UserID, jti string) (bool, bool, error) {
	if r == nil || r.pool == nil {
		return false, false, iamerr.ErrUnavailable
	}
	tx, err := r.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return false, false, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	return personalTokenLogin(ctx, tx, user, jti)
}

func (r *publicReader) PersonalTokenLogin(ctx context.Context, user domain.UserID, jti string) (bool, bool, error) {
	return personalTokenLogin(ctx, r.tx, user, jti)
}

func (s *membershipSession) PersonalTokenLogin(ctx context.Context, user domain.UserID, jti string) (bool, bool, error) {
	return personalTokenLogin(ctx, s.tx, user, jti)
}

func (r primaryDecisionReader) PersonalTokenLogin(ctx context.Context, user domain.UserID, jti string) (bool, bool, error) {
	return personalTokenLogin(ctx, r.tx, user, jti)
}

// A row is evidence of the original principal and IAM audience. The
// registry, the individual revocation, and both cutoff keys stay live.
func personalTokenLogin(ctx context.Context, tx pgx.Tx, user domain.UserID, jti string) (valid, known bool, err error) {
	if jti == "" || user == "" {
		return false, false, nil
	}
	const read = `SELECT i.client_id, i.issued_at,
   i.user_id = $2 AND i.issued_at <= statement_timestamp() + make_interval(secs => $3)
   AND i.expires_at > statement_timestamp() - make_interval(secs => $3)
   AND EXISTS (
     SELECT FROM kaname.user_oauth_clients c JOIN kaname.users u ON u.id=c.user_id
     WHERE c.user_id=i.user_id AND c.id=i.client_id AND u.invite_status='ACTIVE'
     AND (c.expires_at IS NULL OR c.expires_at > statement_timestamp()))
   AND NOT EXISTS (
     SELECT FROM kaname.session_revocations s WHERE s.token_jti=i.jti
     AND s.ttl_expires_at > statement_timestamp())
 FROM kaname.personal_token_issuances i WHERE i.jti=$1`
	var client string
	var issued time.Time
	err = tx.QueryRow(ctx, read, jti, string(user), tokenpolicy.ClockSkew.Seconds()).Scan(&client, &issued, &valid)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, false, nil
	}
	if err != nil || !valid {
		return false, true, err
	}
	revoked, err := tokenrevocation.Revoked(ctx, personalTokenSnapshot{tx}, jwt.MapClaims{
		"sub": string(user), "jti": jti, "iat": float64(issued.Unix()),
		domain.ClaimPrincipalType: string(domain.SubjectTypeUser), domain.ClaimUserOAuthClientID: client,
	})
	return !revoked && err == nil, true, err
}

type personalTokenSnapshot struct{ tx pgx.Tx }

func (r personalTokenSnapshot) RevokedBefore(ctx context.Context, key string) (time.Time, bool, error) {
	return mintedCutoffQ(ctx, r.tx, key)
}

func (r personalTokenSnapshot) FamilyRevoked(ctx context.Context, jti string) (bool, error) {
	// A personal token cannot also be a session issuance. Even a live
	// family under this identifier makes the evidence ambiguous.
	_, found, err := issuanceOf(ctx, r.tx, jti)
	return found, err
}

func (r personalTokenSnapshot) PersonMarks(ctx context.Context, ids []string) (map[string]bool, error) {
	return personmarks.Read(ctx, r.tx, ids)
}

func (personalTokenSnapshot) ServiceAccountEnabled(context.Context, string) (bool, error) {
	return false, nil
}

func (personalTokenSnapshot) FederationChainActive(context.Context, workloadfed.ChainRef) (bool, error) {
	return false, nil
}
