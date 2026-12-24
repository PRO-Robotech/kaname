// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"bytes"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgtype"
	"github.com/stretchr/testify/require"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_keys"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/humansession"
	"github.com/PRO-Robotech/kaname/internal/assurance"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/keywrap"
	"github.com/PRO-Robotech/kaname/internal/passwordverify"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/totpverify"
	"github.com/PRO-Robotech/kaname/internal/webauthnverify"
	"github.com/PRO-Robotech/kaname/internal/webauthnverify/webauthntest"
)

type sessionFactorVerifierObserver struct{}

func (sessionFactorVerifierObserver) VerificationObserved(passwordverify.Outcome) {}

func TestHumanSessionRecordsFreshCommandFactorsThroughStepUp(t *testing.T) {
	ctx := t.Context()
	pool := hsPool(t)
	user := lmPeople(t, pool, "cmfac", 1)[0]
	sessions := pg.NewHumanSessionRepo(pool)
	methods := pg.NewLoginMethodRepo(pool)
	keys := pg.NewAccessKeyRepo(pool)
	akCeiling(t, pool, 10)
	const rp = "command-factor.example.test"
	const origin = "https://" + rp
	authenticator := webauthntest.New(t, webauthntest.AlgES256)
	key := akKey(user, "command-factor")
	key.CredentialID, key.PublicKey = authenticator.CredentialID(), authenticator.COSEPublicKey(t)
	key = akInsert(t, keys, key)

	wrapper, err := keywrap.New(bytes.Repeat([]byte{7}, keywrap.KeySize))
	require.NoError(t, err)
	totp, err := totpverify.New(wrapper)
	require.NoError(t, err)
	totpSecret, err := totpverify.NewSecret()
	require.NoError(t, err)
	totpMaterial, err := totp.Wrap(totpSecret)
	require.NoError(t, err)
	_, err = methods.Create(ctx, domain.LoginMethod{
		UserID: user, Kind: domain.LoginMethodTOTP, Verifier: totpMaterial, State: domain.LoginMethodStateActive,
	})
	require.NoError(t, err)

	hasher, err := passwordverify.NewHasher(passwordverify.Declared{
		Format: domain.PasswordHashFormatArgon2id,
		Params: map[domain.PasswordHashCostParam]uint32{
			domain.CostParamArgon2Memory: 65536, domain.CostParamArgon2Iterations: 3, domain.CostParamArgon2Parallelism: 4,
		},
	})
	require.NoError(t, err)
	const password = "synthetic session factor password"
	passwordMaterial, err := hasher.Hash(password)
	require.NoError(t, err)
	_, err = methods.Create(ctx, domain.LoginMethod{
		UserID: user, Kind: domain.LoginMethodPassword, Verifier: passwordMaterial, State: domain.LoginMethodStateActive,
	})
	require.NoError(t, err)
	verifier, err := passwordverify.New(2, sessionFactorVerifierObserver{})
	require.NoError(t, err)
	require.NoError(t, verifier.SetDecoy(passwordMaterial))
	codes, err := passwordverify.NewBackupCodes()
	require.NoError(t, err)
	set, err := hasher.HashSet(codes)
	require.NoError(t, err)
	w, err := sessions.PersonWriter(ctx, user)
	require.NoError(t, err)
	defer func() { _ = w.Rollback(ctx) }()
	at := time.Now().UTC().Truncate(time.Microsecond)
	require.NoError(t, w.ReplaceLookupSet(ctx, domain.LoginMethod{
		UserID: user, Kind: domain.LoginMethodLookupSecret, Verifier: set,
		State: domain.LoginMethodStateActive, CreatedAt: at,
	}))
	require.NoError(t, w.Commit(ctx))

	deps := humansession.SecondFactorDeps{
		Store: sessions, Methods: methods, TOTP: totp, Sets: verifier, SetHasher: hasher, Verifier: verifier,
		Limits:    humansession.Limits{AddressAttempts: 6, AddressWindow: time.Minute, SourceAttempts: 10, SourceWindow: time.Minute},
		Freshness: 5 * time.Minute, Domain: rp,
		Keys: humansession.StepUpKeys{
			Store: pg.NewAccessKeyStepUpRepo(pool, keys), ChallengeTTL: access_keys.ChallengeTTL,
			Binding:          webauthnverify.Binding{RPID: rp, Origins: []string{origin}, Algorithms: []webauthnverify.Algorithm{webauthnverify.AlgES256}},
			UserVerification: access_keys.UserVerificationAssertion,
		},
	}
	stepUp, err := humansession.NewStepUpUseCase(deps)
	require.NoError(t, err)
	begin, err := humansession.NewStepUpAccessKeyBeginUseCase(deps)
	require.NoError(t, err)

	sessionA, sessionB := hsSession(user, "cmfaca", at), hsSession(user, "cmfacb", at)
	sessionB.AssuranceLevel = "2"
	sessionB.PresentedMethods = []string{"webauthn"}
	bearerA, bearerB := hsIssue(t, sessions, sessionA), hsIssue(t, sessions, sessionB)

	type times struct {
		totp, webauthn, lookup, loginTOTP pgtype.Timestamptz
	}
	read := func(id domain.HumanSessionID) times {
		t.Helper()
		var result times
		require.NoError(t, pool.QueryRow(ctx, `SELECT second_factor_verified_at,webauthn_verified_at,lookup_secret_verified_at,login_totp_verified_at
FROM kaname.human_sessions WHERE id=$1`, string(id)).Scan(&result.totp, &result.webauthn, &result.lookup, &result.loginTOTP))
		return result
	}
	require.Equal(t, times{}, read(sessionA.ID))
	initialB := read(sessionB.ID)
	require.True(t, initialB.webauthn.Valid)
	require.True(t, initialB.webauthn.Time.Equal(sessionB.AuthenticatedAt))
	require.False(t, initialB.lookup.Valid)
	require.False(t, initialB.totp.Valid)

	lookup := func(bearer domain.SessionBearer, code string) (humansession.StepUpOutput, error) {
		return stepUp.Execute(ctx, humansession.StepUpInput{
			Bearer: bearer, Method: assurance.MethodLookupSecret, Code: code, Source: "203.0.113.7",
		})
	}
	withLookupOnly, err := lookup(bearerB, codes[0])
	require.NoError(t, err)
	require.NotNil(t, withLookupOnly.BackupCodeSet, "the code was consumed")
	require.NotContains(t, withLookupOnly.View.Session.PresentedMethods, "password")
	afterLookupB := read(sessionB.ID)
	require.True(t, afterLookupB.lookup.Valid, "record the time of the successful lookup before a password is presented")
	require.Equal(t, initialB.webauthn, afterLookupB.webauthn)
	require.False(t, afterLookupB.totp.Valid)
	require.False(t, afterLookupB.loginTOTP.Valid)
	withPassword, err := stepUp.Execute(ctx, humansession.StepUpInput{
		Bearer: withLookupOnly.Bearer, Method: assurance.MethodPassword, Password: password, Source: "203.0.113.7",
	})
	require.NoError(t, err)
	require.Contains(t, withPassword.View.Session.PresentedMethods, "password")
	require.Equal(t, afterLookupB, read(sessionB.ID), "password presented later does not refresh the earlier lookup")

	withLookup, err := lookup(bearerA, codes[1])
	require.NoError(t, err)
	require.Equal(t, sessionA.ID, withLookup.View.Session.ID)
	require.Equal(t, "2", withLookup.View.Session.AssuranceLevel)
	afterLookup := read(sessionA.ID)
	require.True(t, afterLookup.lookup.Valid)
	require.False(t, afterLookup.totp.Valid)
	require.False(t, afterLookup.webauthn.Valid)
	_, err = lookup(withLookup.Bearer, codes[1])
	require.ErrorIs(t, err, humansession.ErrAuthenticationFailed)
	require.Equal(t, afterLookup, read(sessionA.ID), "a spent code cannot refresh its timestamp")

	presentKey := func(assertedOrigin string) (humansession.StepUpOutput, error) {
		t.Helper()
		challenge, err := begin.Execute(ctx, humansession.StepUpAccessKeyBeginInput{Bearer: withLookup.Bearer})
		require.NoError(t, err)
		assertion := authenticator.Assert(t, webauthntest.AssertionOptions{
			Challenge: challenge.Challenge, Origin: assertedOrigin, RPID: challenge.RPID, UserVerified: true,
		})
		return stepUp.Execute(ctx, humansession.StepUpInput{
			Bearer: withLookup.Bearer, Method: assurance.MethodWebAuthn, Source: "203.0.113.7",
			Assertion: &humansession.AssertionPresentation{
				CredentialID: assertion.CredentialID, ClientDataJSON: assertion.ClientDataJSON,
				AuthenticatorData: assertion.AuthenticatorData, Signature: assertion.Signature, UserHandle: key.UserHandle,
			},
		})
	}
	_, err = presentKey("https://other.example.test")
	require.ErrorIs(t, err, humansession.ErrAuthenticationFailed)
	require.Equal(t, afterLookup, read(sessionA.ID))
	withKey, err := presentKey(origin)
	require.NoError(t, err)
	require.Equal(t, sessionA.ID, withKey.View.Session.ID)
	require.Equal(t, "3", withKey.View.Session.AssuranceLevel)
	afterKey := read(sessionA.ID)
	require.True(t, afterKey.webauthn.Valid)
	require.Equal(t, afterLookup.lookup, afterKey.lookup)
	require.False(t, afterKey.totp.Valid)
	require.Equal(t, afterLookupB, read(sessionB.ID))

	rotated, err := domain.NewSessionBearer()
	require.NoError(t, err)
	rotate, err := sessions.PersonWriter(ctx, user)
	require.NoError(t, err)
	defer func() { _ = rotate.Rollback(ctx) }()
	require.NoError(t, rotate.RotateBearer(ctx, sessionA.ID, rotated.Digest(), time.Now().UTC()))
	require.NoError(t, rotate.Commit(ctx))
	require.Equal(t, afterKey, read(sessionA.ID), "rotating the bearer does not refresh the proof")

	t.Run("remove_second_factor_clears_lookup_and_totp", func(t *testing.T) {
		// Record a prior TOTP confirmation through the session writer. The
		// removal below consumes its own unused backup code.
		writer, err := sessions.PersonWriter(ctx, user)
		require.NoError(t, err)
		defer func() { _ = writer.Rollback(ctx) }()
		_, err = writer.PresentInSession(ctx, sessionA.ID, []string{"totp"}, "3", rotated.Digest(),
			humansession.PresentationTime{At: time.Now().UTC(), TOTP: humansession.ConfirmTOTPStepUp})
		require.NoError(t, err)
		require.NoError(t, writer.Commit(ctx))
		beforeRemove := read(sessionA.ID)
		require.True(t, beforeRemove.totp.Valid)
		require.True(t, beforeRemove.lookup.Valid)

		remove, err := humansession.NewRemoveSecondFactorUseCase(deps)
		require.NoError(t, err)
		out, err := remove.Execute(ctx, humansession.RemoveSecondFactorInput{
			Bearer: rotated, Source: "203.0.113.7",
			Factor: humansession.SecondFactorPresentation{Method: assurance.MethodLookupSecret, Code: codes[2]},
		})
		require.NoError(t, err)
		require.Equal(t, sessionA.ID, out.View.Session.ID)
		require.Equal(t, "3", out.View.Session.AssuranceLevel)
		require.Equal(t, times{webauthn: beforeRemove.webauthn}, read(sessionA.ID))
	})
}

func TestAccessKeyRevokeWriterClearsRetainedWebAuthnCommandProof(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	ctx := t.Context()
	pool := hsPool(t)
	people := lmPeople(t, pool, "keyproof", 2)
	user := people[0]
	sessions := pg.NewHumanSessionRepo(pool)
	keys := pg.NewAccessKeyRepo(pool)
	akCeiling(t, pool, 10)
	key := akInsert(t, keys, akKey(user, "revoked-session-key"))
	akInsert(t, keys, akKey(user, "remaining-session-key"))
	at := time.Now().UTC().Truncate(time.Microsecond)
	open := func(person domain.UserID, tag string) domain.HumanSessionID {
		t.Helper()
		session := hsSession(person, tag, at)
		session.AssuranceLevel = "3"
		session.PresentedMethods = []string{"password", "webauthn", "lookup_secret", "totp"}
		hsIssue(t, sessions, session)
		return session.ID
	}
	keep, other, stranger := open(user, "keykeep"), open(user, "keyother"), open(people[1], "keystranger")
	type state struct {
		webauthn, lookup, loginTOTP pgtype.Timestamptz
		level                       string
		ended                       bool
	}
	read := func(id domain.HumanSessionID) state {
		t.Helper()
		var result state
		require.NoError(t, pool.QueryRow(ctx, `SELECT webauthn_verified_at,lookup_secret_verified_at,login_totp_verified_at,
 assurance_level,ended_at IS NOT NULL FROM ONLY kaname.human_sessions WHERE id=$1`, id).
			Scan(&result.webauthn, &result.lookup, &result.loginTOTP, &result.level, &result.ended))
		return result
	}
	retained, ended, unrelated := read(keep), read(other), read(stranger)
	require.True(t, retained.webauthn.Valid)
	require.True(t, retained.lookup.Valid)
	require.True(t, retained.loginTOTP.Valid)
	require.False(t, retained.ended)

	writer, err := keys.RevokeWriter(ctx, user)
	require.NoError(t, err)
	defer func() { _ = writer.Rollback(ctx) }()
	locked, err := writer.LockKeysOf(ctx, user)
	require.NoError(t, err)
	require.Len(t, locked, 2)
	_, found, err := writer.DeleteOwnedByID(ctx, user, key.ID)
	require.NoError(t, err)
	require.True(t, found)
	count, err := writer.EndOtherSessions(ctx, user, keep, time.Now().UTC(), domain.RevokeReasonAccessKeyRevoked)
	require.NoError(t, err)
	require.Equal(t, 1, count)
	require.NoError(t, writer.Commit(ctx))

	retained.webauthn = pgtype.Timestamptz{}
	ended.ended = true
	require.Equal(t, retained, read(keep))
	require.Equal(t, ended, read(other))
	require.Equal(t, unrelated, read(stranger))
	require.Equal(t, 1, akCount(t, pool, user))
}
