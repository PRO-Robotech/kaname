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
		totp, webauthn, lookup pgtype.Timestamptz
	}
	read := func(id domain.HumanSessionID) times {
		t.Helper()
		var result times
		require.NoError(t, pool.QueryRow(ctx, `SELECT second_factor_verified_at,webauthn_verified_at,lookup_secret_verified_at
FROM kaname.human_sessions WHERE id=$1`, string(id)).Scan(&result.totp, &result.webauthn, &result.lookup))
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
	require.Equal(t, initialB, read(sessionB.ID), "password from A does not qualify lookup in B")
	_, err = stepUp.Execute(ctx, humansession.StepUpInput{
		Bearer: withLookupOnly.Bearer, Method: assurance.MethodPassword, Password: password, Source: "203.0.113.7",
	})
	require.NoError(t, err)
	require.Equal(t, initialB, read(sessionB.ID), "password presented later does not refresh the earlier lookup")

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
	require.Equal(t, initialB, read(sessionB.ID))

	rotated, err := domain.NewSessionBearer()
	require.NoError(t, err)
	rotate, err := sessions.PersonWriter(ctx, user)
	require.NoError(t, err)
	defer func() { _ = rotate.Rollback(ctx) }()
	require.NoError(t, rotate.RotateBearer(ctx, sessionA.ID, rotated.Digest(), time.Now().UTC()))
	require.NoError(t, rotate.Commit(ctx))
	require.Equal(t, afterKey, read(sessionA.ID), "rotating the bearer does not refresh the proof")
}
