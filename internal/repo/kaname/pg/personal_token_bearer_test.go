// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"net/http"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/tokenpolicy"
	"github.com/PRO-Robotech/kaname/internal/clienttokenwire"
	"github.com/PRO-Robotech/kaname/internal/failurewindow"
	"github.com/PRO-Robotech/kaname/internal/presentedcred"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/service"
	"github.com/PRO-Robotech/kaname/internal/tokensigner"
	"github.com/stretchr/testify/require"
)

func personalTokenReadBearer(t *testing.T, f assertionFixture, users *pg.UserOAuthClientRepo, key ctClientKey, tokenID string) (string, *presentedcred.Reader, func()) {
	t.Helper()
	keys := ctBuildWithClock(t, f, time.Now).keys
	signer, err := tokensigner.New(tokensigner.Config{
		Issuer: ctIssuer, Clock: pg.NewSharedClock(f.pool), MaxTokenTTL: tokenpolicy.MaxTokenTTL,
	}, keys)
	require.NoError(t, err)
	claims := service.NewTokenEnrichmentService(service.TokenEnrichmentConfig{Domain: "kacho.local"}).
		WithUserTokenPort(&ctUserAdapter{users: pg.NewUserPoolRepo(f.pool)}).
		WithOwnClientPort(&ctOwnAdapter{userClients: users})
	endpoint, err := clienttokenwire.FromPool(f.pool, clienttokenwire.BuildConfig{
		ExpectedAudience:         ctIssuer,
		AssertionLifetimeCeiling: tokenpolicy.MaxAssertionLifetime,
		FederatedLifetimeCeiling: tokenpolicy.MaxFederatedAssertionLifetime,
		ClockSkew:                tokenpolicy.ClockSkew,
		Clock:                    time.Now,
		AllowedAudiences:         []string{ctAudience},
		DefaultAudience:          ctAudience,
		PersonalTokenAudience:    ctAudience,
		TokenTTL:                 15 * time.Minute,
		BodyCeiling:              64 << 10,
		PeerTimeout:              3 * time.Second,
		ExchangesPerClientPerSec: 1 << 20,
		InFlightCeiling:          64,
		FailedProofsPerSource:    failurewindow.MaxStoredFailures,
		FailedProofWindow:        time.Minute,
		Source:                   func(*http.Request) string { return "personal-token-read" },
	}, signer, claims)
	require.NoError(t, err)
	code, body := ctPost(t, endpoint, ctAssertion(t, key, tokenID, "read-"+tokenID, time.Now().UTC()))
	require.Equal(t, http.StatusOK, code)
	bearer, _ := body["access_token"].(string)
	require.NotEmpty(t, bearer)
	const cacheTTL = time.Second
	readAt := time.Now()
	reader, err := presentedcred.New(presentedcred.Config{
		Issuer: ctIssuer, Audience: ctAudience, AllowedAlgorithms: []string{tokenpolicy.AlgES256},
		Keys: keys, Revocations: pg.NewMintedTokenRevocationRepo(f.pool), RevocationCacheTTL: cacheTTL,
		Clock: func() time.Time { return readAt },
	})
	require.NoError(t, err)
	return bearer, reader, func() { readAt = time.Now().Add(2 * cacheTTL) }
}
