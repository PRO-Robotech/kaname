// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build integration

package pg_test

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/PRO-Robotech/corelib/tokenpolicy"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
)

func TestAccessTokenSweepSharesBatchBetweenIssuanceKinds(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	ctx := t.Context()
	f := newAssertionFixture(t)
	const clientID = "uocctnr0000000000007"
	f.seedUserClient(t, clientID, ctNewKey(t).publicPEM, tokenpolicy.AlgES256, nil)
	repo := kanamepg.NewOAuthCeremonyRepo(f.pool)
	scene := ceremonyScene(t, ctx, f.pool, "swm1x")
	require.NoError(t, repo.IssueAuthorizationCode(ctx, kanamepg.NewAuthorizationCode{
		Context:             scene,
		CodeDigest:          ceremonyDigest(0x5100),
		RedirectURI:         "https://app.example.test/cb",
		CodeChallenge:       ceremonyChallenge,
		CodeChallengeMethod: domain.PKCEMethodS256,
		ACR:                 "1",
		TTL:                 time.Minute,
	}))
	jti := func(tag string) string { return "tok" + ceremonyPad(tag) }
	grace := tokenpolicy.ClockSkew + tokenpolicy.RemovalSlack
	now := time.Now().UTC()
	old := now.Add(-grace - time.Hour)
	for tag, exp := range map[string]time.Time{
		"s1": old.Add(-time.Minute), "s2": old, "s3": now.Add(-time.Second), "s4": old.Add(2 * time.Minute),
	} {
		require.NoError(t, repo.RecordAccessToken(ctx, jti(tag), scene.FamilyID, exp.Add(-time.Minute), exp))
	}
	for tag, exp := range map[string]time.Time{
		"p1": old.Add(-2 * time.Minute), "p2": old, "p3": old, "p4": now.Add(-time.Second), "p5": old.Add(time.Minute),
	} {
		_, err := f.pool.Exec(ctx, `INSERT INTO kaname.personal_token_issuances(jti,user_id,client_id,issued_at,expires_at)
 VALUES($1,$2,$3,$4,$5)`, jti(tag), f.user, clientID, exp.Add(-time.Minute), exp)
		require.NoError(t, err)
	}
	remaining := func(want ...string) {
		t.Helper()
		var left []string
		require.NoError(t, f.pool.QueryRow(ctx, `SELECT ARRAY(
 SELECT jti FROM kaname.access_tokens UNION ALL SELECT jti FROM kaname.personal_token_issuances ORDER BY 1
 )`).Scan(&left))
		for i, tag := range want {
			want[i] = jti(tag)
		}
		require.Equal(t, want, left)
	}
	sweep := func(batch, count int, full bool) {
		t.Helper()
		call, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		n, gotFull, err := repo.SweepExpiredAccessTokens(call, grace, batch)
		require.NoError(t, err)
		require.EqualValues(t, count, n)
		require.Equal(t, full, gotFull)
	}

	sweep(2, 2, true)
	remaining("p2", "p3", "p4", "p5", "s2", "s3", "s4")
	locked, err := f.pool.Begin(ctx)
	require.NoError(t, err)
	defer func() { _ = locked.Rollback(context.WithoutCancel(ctx)) }()
	for _, tag := range []string{"s2", "s4"} {
		var got string
		require.NoError(t, locked.QueryRow(ctx, `SELECT jti FROM kaname.access_tokens WHERE jti=$1 FOR UPDATE`, jti(tag)).Scan(&got))
	}

	// The ceremony queue cannot use its quota. The two oldest personal
	// rows share an expiry, so the lower issuance ID goes first.
	sweep(1, 1, true)
	remaining("p3", "p4", "p5", "s2", "s3", "s4")
	sweep(2, 2, true)
	remaining("p4", "s2", "s3", "s4")
	require.NoError(t, locked.Rollback(ctx))
	sweep(2, 2, true)
	remaining("p4", "s3")
	sweep(2, 0, false)
}
