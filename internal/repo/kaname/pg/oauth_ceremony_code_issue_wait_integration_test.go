// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"

	"github.com/PRO-Robotech/corelib/oauthceremony"
	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/corelib/tokenpolicy"
	internaliam "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/internal_iam"
	ceremonyapi "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/oauth_ceremony"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/signingkeys"
	"github.com/PRO-Robotech/kaname/internal/ceremonyport"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/tokenrevocation"
	"github.com/PRO-Robotech/kaname/internal/tokensigner"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

const codeIssueAudience = "registry.kacho.local"

type codeIssueFixture struct {
	ctx              context.Context
	pool, observer   *pgxpool.Pool
	keys             *signingkeys.Keystore
	vaults           *kanamepg.CeremonyVaults
	engine           *oauthceremony.Ceremony
	exchange         *ceremonyapi.ExchangeUseCase
	scene            domain.CeremonyContext
	request          oauthceremony.TokenRequest
	codeDigest       string
	cutoff, authTime time.Time
}

type publicCodeSecretVerifier struct{}

func (publicCodeSecretVerifier) VerifyClientSecret(context.Context, string, oauthceremony.PresentedSecret) (oauthceremony.SecretVerdict, error) {
	return 0, errors.New("a public client must not use a secret verifier")
}

func newCodeIssueFixture(t *testing.T) *codeIssueFixture {
	t.Helper()
	if testing.Short() {
		t.Skip("skipping integration test")
	}
	ctx, pool := narrowPool(t, 1)
	observer := replicaPool(t, ctx, pool.Config().ConnConfig.ConnString())
	return newCodeIssueFixtureWithPools(t, ctx, pool, observer)
}

func newCodeIssueFixtureWithPools(t *testing.T, ctx context.Context, pool, observer *pgxpool.Pool) *codeIssueFixture {
	t.Helper()
	ctx, cancel := context.WithTimeout(ctx, 3*sceneWaitLimit)
	t.Cleanup(cancel)

	scene := ceremonyScene(t, ctx, pool, "vwt1")
	scene.Scope = []string{"openid"}
	_, err := pool.Exec(ctx, `
		UPDATE kaname.interactive_clients
		   SET audiences = ARRAY[$1], grant_types = ARRAY['authorization_code','refresh_token']
		 WHERE client_id = $2`, codeIssueAudience, scene.ClientID)
	require.NoError(t, err)

	vaults := ceremonyVaults(t, pool)
	repo := kanamepg.NewOAuthCeremonyRepo(pool)
	keys := signingMaintenanceKeystore(t, kanamepg.NewSigningKeyRepo(pool))
	require.NoError(t, keys.EnsureSigningKey(ctx))
	signer, err := tokensigner.NewFromKeySnapshot(tokensigner.SnapshotConfig{
		Issuer: contourIssuer, IssueTimeout: 3 * time.Second, MaxTokenTTL: tokenpolicy.MaxTokenTTL,
	}, keys)
	require.NoError(t, err)
	access, err := ceremonyport.NewAccessTokens(signer, keys, repo, kanamepg.NewCeremonyIssuanceRule(pool))
	require.NoError(t, err)
	grants, err := ceremonyport.NewGrants(repo)
	require.NoError(t, err)
	engine, err := oauthceremony.New(oauthceremony.Config{
		AuthorizationEndpoint:     "https://iam.kacho.local/iam/v1/authorize",
		TokenEndpoint:             "https://iam.kacho.local/iam/v1/token",
		AccessTokenLifespan:       10 * time.Minute,
		RefreshTokenLifespan:      tokenpolicy.MaxRefreshTokenFamilyTTL,
		AuthorizationCodeLifespan: tokenpolicy.MaxAuthorizationCodeTTL,
		ScopeMatching:             oauthceremony.ScopeMatchingExact,
		RefreshTokenIssuance:      oauthceremony.RefreshTokenIssuanceAlways,
		MinParameterEntropy:       8,
		PortTimeout:               3 * time.Second,
		OperationTimeout:          6 * time.Second,
		NewGrantID:                func(context.Context) (string, error) { return scene.FamilyID, nil },
	}, oauthceremony.Ports{
		Clients: vaults, AuthorizationCodes: vaults, AccessTokens: vaults, RefreshTokens: vaults,
		Grants: grants, AccessTokenIssuer: access, ClientSecrets: publicCodeSecretVerifier{}, Transaction: vaults,
	})
	require.NoError(t, err)
	exchange, err := ceremonyapi.NewExchangeUseCase(ceremonyapi.ExchangeDeps{
		Engine: engine, Units: vaults, SettleTimeout: 3 * time.Second,
	})
	require.NoError(t, err)
	return &codeIssueFixture{ctx: ctx, pool: pool, observer: observer, keys: keys, vaults: vaults,
		engine: engine, exchange: exchange, scene: scene}
}

func (f *codeIssueFixture) issueImmediatelyAfterLogin(t *testing.T) {
	t.Helper()
	const redirect = "https://app.example.test/cb"
	const verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	intent, err := f.engine.Authorize(f.ctx, oauthceremony.AuthorizationRequest{
		ClientID: f.scene.ClientID, RedirectURI: redirect,
		ResponseKinds: []oauthceremony.ResponseKind{oauthceremony.ResponseKindCode},
		Scopes:        f.scene.Scope, Audiences: []string{codeIssueAudience}, State: "code-clock-boundary",
		Additional: map[string][]string{
			"code_challenge": {ceremonyChallenge}, "code_challenge_method": {"S256"},
		},
	})
	require.NoError(t, err)

	// Choose the cutoff before a fresh login, on the same real clock. Neither
	// the clock nor an existing session's authenticated_at is overwritten.
	require.Eventually(t, func() bool {
		err := f.pool.QueryRow(f.ctx, "SELECT clock_timestamp()").Scan(&f.cutoff)
		return err == nil && f.cutoff.Sub(f.cutoff.Truncate(time.Second)) < 75*time.Millisecond
	}, sceneWaitLimit, 5*time.Millisecond, "align the cutoff to the beginning of a primary second")
	require.NoError(t, f.pool.QueryRow(f.ctx, `
		INSERT INTO kaname.human_sessions
		    (id,user_id,bearer_digest,authenticated_at,last_presented_at,expires_at,assurance_level,presented_methods)
		VALUES ($1,$2,$3,clock_timestamp(),clock_timestamp(),clock_timestamp()+interval '1 hour','1',ARRAY['password'])
		RETURNING authenticated_at`, "hs-"+ceremonyPad("vwtrecent"), f.scene.UserID, ceremonyDigest(0x7dff01)).Scan(&f.authTime))
	f.scene.SessionID = "hs-" + ceremonyPad("vwtrecent")
	require.Equal(t, f.cutoff.Unix(), f.authTime.Unix())
	require.True(t, f.authTime.After(f.cutoff))
	result, err := f.engine.CompleteAuthorization(f.ctx, intent, oauthceremony.AuthorizationGrant{
		Subject: f.scene.UserID, SessionID: f.scene.SessionID,
		ACR: "1", AuthTime: f.authTime, GrantedScopes: f.scene.Scope, GrantedAudiences: []string{codeIssueAudience},
	})
	require.NoError(t, err)
	require.True(t, len(result.Parameters["code"]) == 1, "authorization returns one code")
	code := result.Parameters["code"][0]
	sum := sha256.Sum256([]byte(code))
	f.codeDigest = hex.EncodeToString(sum[:])
	f.request = oauthceremony.TokenRequest{
		Grant: oauthceremony.GrantAuthorizationCode, ClientID: f.scene.ClientID, Code: code,
		RedirectURI: redirect, CodeVerifier: verifier,
	}
	var at time.Time
	require.NoError(t, f.pool.QueryRow(f.ctx, "SELECT clock_timestamp()").Scan(&at))
	require.True(t, at.Before(f.cutoff.Truncate(time.Second).Add(500*time.Millisecond)),
		"the exchange must start in the same second with time left before its boundary")
}

func (f *codeIssueFixture) publishCutoff(t *testing.T, at time.Time) {
	t.Helper()
	require.NoError(t, kanamepg.NewUserTokenRevocationRepo(f.observer).UpsertRevokeAll(f.ctx,
		domain.UserTokenRevocation{UserID: domain.UserID(f.scene.UserID), RevokeBefore: at,
			Reason: domain.RevokeReasonAdminForceLogout}, domain.UserID(f.scene.UserID)))
}

func (f *codeIssueFixture) requireState(t *testing.T, consumed bool, access, refresh int) {
	t.Helper()
	var gotConsumed bool
	var gotAccess, gotRefresh int
	err := f.observer.QueryRow(f.ctx, `
		SELECT c.deactivated_at IS NOT NULL,
		       (SELECT count(*) FROM kaname.access_tokens a WHERE a.family_id = c.family_id),
		       (SELECT count(*) FROM kaname.refresh_tokens r WHERE r.family_id = c.family_id)
		  FROM kaname.authorization_codes c WHERE c.code_digest = $1`, f.codeDigest).Scan(&gotConsumed, &gotAccess, &gotRefresh)
	require.NoError(t, err)
	require.Equal(t, consumed, gotConsumed, "code consumption")
	require.Equal(t, access, gotAccess, "access issuance")
	require.Equal(t, refresh, gotRefresh, "refresh issuance")
}

type codeExchangeOutcome struct {
	result oauthceremony.TokenResult
	err    error
}

func (f *codeIssueFixture) startWaiting(t *testing.T, ctx context.Context) (chan<- struct{}, <-chan codeExchangeOutcome) {
	t.Helper()
	waiting := make(chan struct{})
	resume := make(chan struct{}, 1)
	kanamepg.SetCodeIssueWaitForTest(f.vaults, func(ctx context.Context, after, sample, received time.Time) error {
		close(waiting)
		select {
		case <-ctx.Done():
		case <-resume:
		}
		return tokensigner.WaitForIssueSecond(ctx, after, sample, received)
	})
	done := make(chan codeExchangeOutcome, 1)
	go func() {
		result, err := f.exchange.Execute(ctx, f.request)
		done <- codeExchangeOutcome{result, err}
	}()
	select {
	case <-waiting:
	case ended := <-done:
		t.Fatalf("exchange ended before the pre-consume wait: %v", ended.err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	return resume, done
}

func TestOAuthCodeExchangeSurvivesDelayedSubjectCutoff(t *testing.T) {
	f := newCodeIssueFixture(t)
	f.issueImmediatelyAfterLogin(t)
	result, err := f.exchange.Execute(f.ctx, f.request)
	require.NoError(t, err)
	require.True(t, result.AccessToken != "" && result.RefreshToken != "", "exchange returns a complete pair")
	f.requireState(t, true, 1, 1)

	// Commit the previously chosen cutoff only after the new login and
	// exchange. The presentation rule reads it on the other pool.
	f.publishCutoff(t, f.cutoff)
	jwks := signingProbeJWKS(t, f.keys)
	now, err := kanamepg.NewSharedClock(f.observer).Now(f.ctx)
	require.NoError(t, err)
	active, err := kanamepg.NewSigningKeyRepo(f.observer).Active(f.ctx)
	require.NoError(t, err)
	parsed, err := parseSigningProbeJWT(t, jwks, tokensigner.Token{Token: result.AccessToken, KID: active.KID}, codeIssueAudience, now)
	require.NoError(t, err)
	require.True(t, parsed.Valid)
	revoked, err := tokenrevocation.Revoked(f.ctx, kanamepg.NewMintedTokenRevocationRepo(f.observer), parsed.Claims.(jwt.MapClaims))
	require.NoError(t, err)
	require.False(t, revoked, "the later session's first access token survives publication of the older cutoff")
	iat, err := parsed.Claims.GetIssuedAt()
	require.NoError(t, err)
	require.False(t, iat.Time.Before(f.authTime))
}

func TestOAuthCodeExchangeWaitLeavesPoolAndRowsFree(t *testing.T) {
	f := newCodeIssueFixture(t)
	f.issueImmediatelyAfterLogin(t)
	resume, done := f.startWaiting(t, f.ctx)
	require.Zero(t, f.pool.Stat().AcquiredConns(), "the exchange owns no connection while waiting")
	probeCtx, cancel := context.WithTimeout(f.ctx, time.Second)
	defer cancel()
	require.NoError(t, f.pool.Ping(probeCtx), "another query can use the only connection")

	tx, err := f.observer.Begin(probeCtx)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback(probeCtx) }()
	for _, row := range []struct{ query, key string }{
		{"SELECT 1 FROM kaname.token_families WHERE id = $1 FOR UPDATE NOWAIT", f.scene.FamilyID},
		{"SELECT 1 FROM kaname.authorization_codes WHERE code_digest = $1 FOR UPDATE NOWAIT", f.codeDigest},
	} {
		var marker int
		require.NoError(t, tx.QueryRow(probeCtx, row.query, row.key).Scan(&marker), "exchange has not taken a row lock")
	}
	require.NoError(t, tx.Rollback(probeCtx))
	f.requireState(t, false, 0, 0)
	resume <- struct{}{}
	out := <-done
	require.NoError(t, out.err)
	require.True(t, out.result.AccessToken != "" && out.result.RefreshToken != "", "exchange returns a complete pair")
	f.requireState(t, true, 1, 1)
}

func TestOAuthCodeExchangeCanceledWaitPreservesTheCode(t *testing.T) {
	f := newCodeIssueFixture(t)
	f.issueImmediatelyAfterLogin(t)
	ctx, cancel := context.WithCancel(f.ctx)
	defer cancel()
	_, done := f.startWaiting(t, ctx)
	cancel()
	out := <-done
	require.ErrorIs(t, out.err, context.Canceled)
	require.True(t, out.result.AccessToken == "" && out.result.RefreshToken == "", "canceled exchange returns no tokens")
	f.requireState(t, false, 0, 0)
	require.Zero(t, f.pool.Stat().AcquiredConns())
	kanamepg.SetCodeIssueWaitForTest(f.vaults, tokensigner.WaitForIssueSecond)
	result, err := f.exchange.Execute(f.ctx, f.request)
	require.NoError(t, err, "the same unused code remains exchangeable")
	require.True(t, result.AccessToken != "" && result.RefreshToken != "", "retry returns a complete pair")
	f.requireState(t, true, 1, 1)
}

func TestOAuthCodeExchangeWaitRechecksCutoffAndPKCE(t *testing.T) {
	t.Run("cutoff-published-during-wait", func(t *testing.T) {
		f := newCodeIssueFixture(t)
		f.issueImmediatelyAfterLogin(t)
		resume, done := f.startWaiting(t, f.ctx)
		f.publishCutoff(t, f.authTime)
		resume <- struct{}{}
		out := <-done
		require.ErrorIs(t, out.err, domain.ErrCeremonySubjectCutOff)
		require.True(t, out.result.AccessToken == "" && out.result.RefreshToken == "", "revoked exchange returns no tokens")
		f.requireState(t, false, 0, 0)
	})
	t.Run("invalid-pkce-still-consumes-code", func(t *testing.T) {
		f := newCodeIssueFixture(t)
		f.issueImmediatelyAfterLogin(t)
		f.request.CodeVerifier = "qBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
		resume, done := f.startWaiting(t, f.ctx)
		resume <- struct{}{}
		out := <-done
		require.ErrorIs(t, out.err, oauthceremony.ErrInvalidGrant)
		require.True(t, out.result.AccessToken == "" && out.result.RefreshToken == "", "invalid proof returns no tokens")
		f.requireState(t, true, 0, 0)
	})
}

func (f *codeIssueFixture) requireCodeExpiry(t *testing.T, expiry time.Time) {
	t.Helper()
	require.Eventually(t, func() bool {
		var expired bool
		err := f.observer.QueryRow(f.ctx, "SELECT clock_timestamp() >= $1", expiry).Scan(&expired)
		return err == nil && expired
	}, 2*time.Second, 5*time.Millisecond, "the primary reaches the code's expiry")
}

func (f *codeIssueFixture) requireCodeUnavailable(t *testing.T, out codeExchangeOutcome) {
	t.Helper()
	require.ErrorIs(t, out.err, domain.ErrCeremonyCodeUnavailable)
	require.NotErrorIs(t, out.err, oauthceremony.ErrAuthorizationCodeConsumed)
	require.True(t, out.result.AccessToken == "" && out.result.RefreshToken == "", "unavailable code yields no tokens")
	reason, exists := familyReason(t, f.observer, f.scene.FamilyID)
	require.True(t, exists)
	require.Nil(t, reason, "unavailable code must leave its family live")
}

func TestOAuthCodeExchangeExpiryIsNotReplay(t *testing.T) {
	t.Run("before-transaction", func(t *testing.T) {
		f := newCodeIssueFixture(t)
		f.issueImmediatelyAfterLogin(t)
		resume, done := f.startWaiting(t, f.ctx)
		var expiry time.Time
		require.NoError(t, f.observer.QueryRow(f.ctx, `
			UPDATE kaname.authorization_codes SET expires_at = clock_timestamp() + interval '100 milliseconds'
			 WHERE code_digest = $1 RETURNING expires_at`, f.codeDigest).Scan(&expiry))
		f.requireCodeExpiry(t, expiry)
		resume <- struct{}{}
		f.requireCodeUnavailable(t, <-done)
		f.requireState(t, false, 0, 0)
	})
	t.Run("while-waiting-on-code-row", func(t *testing.T) {
		f := newCodeIssueFixture(t)
		f.issueImmediatelyAfterLogin(t)
		resume, done := f.startWaiting(t, f.ctx)
		var expiry time.Time
		require.NoError(t, f.observer.QueryRow(f.ctx, `
			UPDATE kaname.authorization_codes SET expires_at = clock_timestamp() + interval '1500 milliseconds'
			 WHERE code_digest = $1 RETURNING expires_at`, f.codeDigest).Scan(&expiry))
		holder := replicaPool(t, f.ctx, f.pool.Config().ConnConfig.ConnString())
		tx, err := holder.Begin(f.ctx)
		require.NoError(t, err)
		defer func() { _ = tx.Rollback(f.ctx) }()
		// Take only a row lock, leaving its tuple version unchanged. An UPDATE
		// that checked expiry before waiting would not recheck its predicate.
		_, err = tx.Exec(f.ctx, "SELECT 1 FROM kaname.authorization_codes WHERE code_digest = $1 FOR NO KEY UPDATE", f.codeDigest)
		require.NoError(t, err)
		resume <- struct{}{}
		blockCtx, cancel := context.WithTimeout(f.ctx, 2*time.Second)
		defer cancel()
		pid := backendPID(t, blockCtx, tx)
		blocked := awaitBlockedBy(t, blockCtx, f.observer, pid, "code consumption")
		var beganBeforeExpiry bool
		require.NoError(t, f.observer.QueryRow(f.ctx, `SELECT xact_start < $2 FROM pg_stat_activity WHERE pid = $1`,
			blocked, expiry).Scan(&beganBeforeExpiry))
		require.True(t, beganBeforeExpiry, "the exchange transaction began before expiry")
		f.requireCodeExpiry(t, expiry)
		require.True(t, stillBlockedBy(t, f.ctx, f.observer, blocked, pid))
		require.NoError(t, tx.Commit(f.ctx))
		f.requireCodeUnavailable(t, <-done)
		f.requireState(t, false, 0, 0)
	})
	t.Run("deleted-before-transaction", func(t *testing.T) {
		f := newCodeIssueFixture(t)
		f.issueImmediatelyAfterLogin(t)
		resume, done := f.startWaiting(t, f.ctx)
		tag, err := f.observer.Exec(f.ctx, "DELETE FROM kaname.authorization_codes WHERE code_digest = $1", f.codeDigest)
		require.NoError(t, err)
		require.EqualValues(t, 1, tag.RowsAffected())
		resume <- struct{}{}
		f.requireCodeUnavailable(t, <-done)
	})
}

type allowCodeIssueForceLogoutAdmin struct{}

func (allowCodeIssueForceLogoutAdmin) Check(context.Context, string, string, string) (bool, error) {
	return true, nil
}

func TestOAuthCodeExchangeWaitHonorsForceLogout(t *testing.T) {
	f := newCodeIssueFixture(t)
	admin := ceremonyScene(t, f.ctx, f.observer, "vwt01")
	f.issueImmediatelyAfterLogin(t)
	resume, done := f.startWaiting(t, f.ctx)

	handler := internaliam.NewHandler(internaliam.NewLookupSubjectUseCase(nil), nil).
		WithAdminChecker(allowCodeIssueForceLogoutAdmin{}).
		WithOperations(operations.NewRepo(f.observer, "kaname")).
		WithOwnSessions(kanamepg.NewHumanSessionRepo(f.observer)).
		WithCutoffClock(kanamepg.NewSharedClock(f.observer))
	adminCtx := operations.WithPrincipal(f.ctx, operations.Principal{Type: "user", ID: admin.UserID})
	op, err := handler.ForceLogout(adminCtx, &iamv1.ForceLogoutRequest{UserId: f.scene.UserID})
	require.NoError(t, err)
	require.True(t, op.GetDone())
	resume <- struct{}{}
	out := <-done
	require.ErrorIs(t, out.err, domain.ErrCeremonySubjectCutOff)
	require.NotErrorIs(t, out.err, oauthceremony.ErrAuthorizationCodeConsumed)
	require.True(t, out.result.AccessToken == "" && out.result.RefreshToken == "", "the exchange issues no tokens after logout")
	f.requireState(t, false, 0, 0)

	var ended, family string
	var userCutoff, mintedCutoff time.Time
	require.NoError(t, f.observer.QueryRow(f.ctx, `
		SELECT s.ended_reason, f.revoked_reason, u.revoke_before, m.revoke_before
		  FROM kaname.human_sessions s
		  JOIN kaname.token_families f ON f.session_id = s.id
		  JOIN kaname.user_token_revocations u ON u.user_id = s.user_id
		  JOIN kaname.minted_token_revocations m ON m.subject = s.user_id
		 WHERE s.id = $1 AND f.id = $2`, f.scene.SessionID, f.scene.FamilyID).Scan(
		&ended, &family, &userCutoff, &mintedCutoff))
	require.Equal(t, domain.RevokeReasonAdminForceLogout, ended)
	require.EqualValues(t, domain.FamilyRevokedBySessionEnd, family)
	require.True(t, mintedCutoff.Equal(userCutoff) && !userCutoff.Before(f.authTime))
}

func TestOAuthCodeExchangeWaitRefusesRevokedFamily(t *testing.T) {
	f := newCodeIssueFixture(t)
	f.issueImmediatelyAfterLogin(t)
	resume, done := f.startWaiting(t, f.ctx)
	rows, err := kanamepg.NewOAuthCeremonyRepo(f.observer).RevokeFamily(
		f.ctx, f.scene.FamilyID, domain.FamilyRevokedByClientRevocation)
	require.NoError(t, err)
	require.EqualValues(t, 1, rows)
	resume <- struct{}{}
	out := <-done
	require.ErrorIs(t, out.err, domain.ErrCeremonyCodeUnavailable)
	require.NotErrorIs(t, out.err, oauthceremony.ErrAuthorizationCodeConsumed)
	require.True(t, out.result.AccessToken == "" && out.result.RefreshToken == "", "the revoked family issues no tokens")
	f.requireState(t, false, 0, 0)
	reason, exists := familyReason(t, f.observer, f.scene.FamilyID)
	require.True(t, exists)
	require.NotNil(t, reason)
	require.EqualValues(t, domain.FamilyRevokedByClientRevocation, *reason)
}

func TestOAuthCodeExchangeConcurrentLiveCodeStillSignalsReplay(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test")
	}
	ctx, shoulders := ceremonyShoulders(t)
	for _, shoulder := range shoulders {
		t.Run(shoulder.name, func(t *testing.T) {
			f := newCodeIssueFixtureWithPools(t, ctx, shoulder.pool, shoulder.seed)
			f.issueImmediatelyAfterLogin(t)
			bothFetched := make(chan struct{}, 2)
			resume := make(chan struct{})
			kanamepg.SetCodeIssueWaitForTest(f.vaults, func(ctx context.Context, after, sample, received time.Time) error {
				bothFetched <- struct{}{}
				select {
				case <-resume:
				case <-ctx.Done():
				}
				return tokensigner.WaitForIssueSecond(ctx, after, sample, received)
			})
			done := make(chan codeExchangeOutcome, 2)
			for range 2 {
				go func() {
					result, err := f.exchange.Execute(f.ctx, f.request)
					done <- codeExchangeOutcome{result, err}
				}()
			}
			for range 2 {
				select {
				case <-bothFetched:
				case ended := <-done:
					t.Fatalf("exchange ended before both callers fetched the live code: %v", ended.err)
				case <-f.ctx.Done():
					t.Fatal(f.ctx.Err())
				}
			}
			close(resume)
			first, second := <-done, <-done
			if first.err != nil {
				first, second = second, first
			}
			require.NoError(t, first.err)
			require.True(t, first.result.AccessToken != "" && first.result.RefreshToken != "", "the winner issues one pair")
			require.ErrorIs(t, second.err, oauthceremony.ErrAuthorizationCodeConsumed)
			require.True(t, second.result.AccessToken == "" && second.result.RefreshToken == "", "replay issues no tokens")
			f.requireState(t, true, 1, 1)
			reason, exists := familyReason(t, f.observer, f.scene.FamilyID)
			require.True(t, exists)
			require.NotNil(t, reason)
			require.EqualValues(t, domain.FamilyRevokedByCodeReplay, *reason)
		})
	}
}
