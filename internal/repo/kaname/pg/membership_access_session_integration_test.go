// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build integration

package pg_test

import (
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/tokenpolicy"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/tokensigner"
	"github.com/stretchr/testify/require"
)

func TestMembershipAccessSessionHonorsTOTPBoundaryAndIssuanceRevocation(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	ctx := t.Context()
	pool := hsPool(t)
	logins := twoOperationLogins(t, pool)
	user := domain.UserID(logins.second.ctx.UserID)
	sessions := pg.NewHumanSessionRepo(pool)
	lmTOTP(t, pg.NewLoginMethodRepo(pool), user, "synthetic-membership-factor", domain.LoginMethodStateActive)

	session := hsSession(user, ceremonyPad("memac"), time.Now().UTC().Add(-10*time.Minute))
	session.OperationScope = domain.OperationScope{AccountID: logins.b}
	session.AssuranceLevel = "2"
	session.PresentedMethods = []string{"password", "totp"}
	hsIssue(t, sessions, session)
	scene := siblingOf(logins.second.ctx, "memac")
	scene.SessionID = string(session.ID)
	issued := logins.rig.exchangeIn(t, scene, 0x4640)
	token, err := logins.rig.signer.Sign(ctx, tokensigner.Request{
		Subject: string(user), Audience: []string{presentedAudience}, TokenType: tokenpolicy.TokenTypeAccess, TTL: assertionTokenTTL,
		Claims: map[string]any{domain.ClaimPrincipalType: "user", domain.ClaimPrincipalID: string(user), "acr": "2"},
	})
	require.NoError(t, err)
	require.NoError(t, logins.rig.recorder.RecordAccessToken(ctx, token.JTI, scene.FamilyID, token.IssuedAt, token.ExpiresAt))
	issued.at = token
	current, err := pg.MembershipAccessSessionForTest(logins.presented(t, issued), sessions, logins.b)
	require.NoError(t, err)

	tx, err := pool.Begin(ctx)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback(ctx) }()
	_, err = tx.Exec(ctx, "SELECT pg_advisory_xact_lock(1262569283,0),pg_advisory_xact_lock(1262569292,0)")
	require.NoError(t, err)
	var at time.Time
	require.NoError(t, tx.QueryRow(ctx, "SELECT clock_timestamp()").Scan(&at))
	setFactor := func(verifiedAt time.Time) {
		t.Helper()
		tag, err := tx.Exec(ctx, "UPDATE kaname.human_sessions SET second_factor_verified_at=$2 WHERE id=$1", session.ID, verifiedAt)
		require.NoError(t, err)
		require.EqualValues(t, 1, tag.RowsAffected())
	}
	check := func(want bool, explanation string) {
		t.Helper()
		allowed, err := current(ctx, tx, at)
		require.NoError(t, err, explanation)
		require.Equal(t, want, allowed, explanation)
	}
	setFactor(at.Add(-300*time.Second - time.Microsecond))
	check(false, "a factor older than the final window is insufficient")
	setFactor(at.Add(time.Microsecond))
	check(false, "a factor confirmed after the decision cannot authorize that decision")
	setFactor(at.Add(-300 * time.Second))
	check(true, "the factor is current at exactly 300 seconds")

	_, err = pg.NewSessionRevocationRepo(pool).RevokeWithAdminTx(ctx, tx, domain.SessionRevocation{
		TokenJTI: token.JTI, UserID: user, TTLExpiresAt: token.ExpiresAt, Reason: "membership session fixture",
	}, "")
	require.NoError(t, err)
	check(false, "the existing factor and live family cannot replace the individually revoked issuance")
}
