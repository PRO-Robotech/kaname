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
	pg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
)

func TestPersonalTokenLoginWithFreshRuntime(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	r, _ := writerProtocolRigBeforePreparation(t)
	user := bindingPublicOwner(t, r)
	const client = "uocctnr0000000000006"
	fixture := assertionFixture{pool: r.admin, user: user}
	fixture.seedUserClient(t, client, ctNewKey(t).publicPEM, tokenpolicy.AlgES256, nil)
	jti := "tok" + ceremonyPad("px67")
	now := time.Now().UTC().Truncate(time.Second)
	repo := pg.NewPersonalTokenIssuanceRepo(r.runtime)
	require.NoError(t, repo.RecordPersonalToken(r.ctx, jti, user, client, now, now.Add(time.Hour)))
	ok, known, err := pg.NewHumanSessionRepo(r.runtime).PersonalTokenLogin(r.ctx, domain.UserID(user), jti)
	require.NoError(t, err)
	require.True(t, known)
	require.True(t, ok)
	var canSweep bool
	require.NoError(t, r.runtime.QueryRow(r.ctx,
		"SELECT has_table_privilege(current_user,'kaname.personal_token_issuances','DELETE')").Scan(&canSweep))
	require.True(t, canSweep)
}

func TestPersonalTokenLoginRequiresLiveIssuance(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	ctx := t.Context()
	f := newAssertionFixture(t)
	user := domain.UserID(f.user)
	const first = "uocctnr0000000000004"
	const second = "uocctnr0000000000005"
	for _, id := range []string{first, second} {
		f.seedUserClient(t, id, ctNewKey(t).publicPEM, tokenpolicy.AlgES256, nil)
	}
	repo := pg.NewPersonalTokenIssuanceRepo(f.pool)
	sessions := pg.NewHumanSessionRepo(f.pool)
	issued := time.Now().UTC().Truncate(time.Second).Add(-time.Minute)
	expires := issued.Add(time.Hour)
	tok := func(tag string) string { return "tok" + ceremonyPad(tag) }
	login := func(tag string, owner domain.UserID, want, recorded bool) {
		t.Helper()
		current, known, err := sessions.PersonalTokenLogin(ctx, owner, tok(tag))
		require.NoError(t, err)
		require.Equal(t, recorded, known, tag)
		require.Equal(t, want, current, tag)
	}
	other := domain.UserID("usrbbbbbbbbbbbbbbbbb")
	require.Error(t, repo.RecordPersonalToken(ctx, tok("p1"), string(other), first, issued, expires))
	login("p1", user, false, false)
	for tag, id := range map[string]string{"p1": first, "p2": first, "p3": second} {
		require.NoError(t, repo.RecordPersonalToken(ctx, tok(tag), f.user, id, issued, expires))
		login(tag, user, true, true)
	}
	require.Error(t, repo.RecordPersonalToken(ctx, tok("p1"), f.user, second, issued, expires))
	login("p1", other, false, true)
	login("p1", user, true, true)
	// No session or MFA evidence is inferred from this read proof.
	sid, _, valid, err := sessions.OperationSession(ctx, user, "", tok("p1"))
	require.NoError(t, err)
	require.False(t, valid)
	require.Empty(t, sid)
	_, err = pg.NewSessionRevocationRepo(f.pool).RevokeWithAdmin(ctx, domain.SessionRevocation{
		UserID: user, TokenJTI: tok("p1"), TTLExpiresAt: expires, Reason: "logout",
	}, user)
	require.NoError(t, err)
	login("p1", user, false, true)
	login("p2", user, true, true)
	cutoffs := pg.NewMintedTokenRevocationRepo(f.pool)
	require.NoError(t, cutoffs.Revoke(ctx, first, issued, "revoked", f.user))
	login("p2", user, false, true)
	login("p3", user, true, true)
	require.NoError(t, pg.NewSessionRevocationsAdapter(f.pool).RevokeAllUserTokens(ctx, user, issued, "logout", user))
	login("p3", user, false, true)
	require.NoError(t, repo.RecordPersonalToken(ctx, tok("p4"), f.user, second, issued.Add(time.Second), expires))
	login("p4", user, true, true)
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	_, _, err = sessions.PersonalTokenLogin(cancelled, user, tok("p4"))
	require.Error(t, err)
}

func TestPersonalTokenLoginExpiryAndBoundedSweep(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	ctx := t.Context()
	f := newAssertionFixture(t)
	const id = "uocctnr0000000000006"
	f.seedUserClient(t, id, ctNewKey(t).publicPEM, tokenpolicy.AlgES256, nil)
	grace := tokenpolicy.ClockSkew + tokenpolicy.RemovalSlack
	now := time.Now().UTC()
	sessions := pg.NewHumanSessionRepo(f.pool)
	for i, exp := range []time.Time{now.Add(-grace - time.Hour), now.Add(-grace - 2*time.Hour), now.Add(time.Hour)} {
		jti := "tok" + ceremonyPad([]string{"p5", "p6", "p7"}[i])
		_, err := f.pool.Exec(ctx, `INSERT INTO kaname.personal_token_issuances
 (jti,user_id,client_id,issued_at,expires_at) VALUES ($1,$2,$3,$4,$5)`, jti, f.user, id, now.Add(-grace-3*time.Hour), exp)
		require.NoError(t, err)
		valid, known, err := sessions.PersonalTokenLogin(ctx, domain.UserID(f.user), jti)
		require.NoError(t, err)
		require.True(t, known)
		require.Equal(t, exp.After(now), valid)
	}
	sweeper := pg.NewOAuthCeremonyRepo(f.pool)
	for _, limit := range []int{1, 100} {
		n, full, err := sweeper.SweepExpiredAccessTokens(ctx, grace, limit)
		require.NoError(t, err)
		require.EqualValues(t, 1, n)
		require.Equal(t, limit == 1, full)
	}
	valid, known, err := sessions.PersonalTokenLogin(ctx, domain.UserID(f.user), "tok"+ceremonyPad("p7"))
	require.NoError(t, err)
	require.True(t, valid && known)
}
