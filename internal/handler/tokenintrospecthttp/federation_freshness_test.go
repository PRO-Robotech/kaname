// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package tokenintrospecthttp_test

import (
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/require"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/handler/tokenintrospecthttp"
	"github.com/PRO-Robotech/kaname/internal/signingkeygen"
	"github.com/PRO-Robotech/kaname/internal/workloadfed"
)

func mintR4Token(t *testing.T, now, exp time.Time, credID string, pub *domain.PublishedKey) string {
	t.Helper()
	mat, err := signingkeygen.Generate(domain.SigningAlgES256)
	require.NoError(t, err)
	key, err := jwt.ParseECPrivateKeyFromPEM(mat.PrivateKeyPEM)
	require.NoError(t, err)
	kid := "kaname-r4-" + credID
	tok := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims{
		"iss":                               testIssuer,
		"sub":                               "sva_r4_01",
		"aud":                               []string{"https://access.example.invalid"},
		"iat":                               now.Unix(),
		"nbf":                               now.Unix(),
		"exp":                               exp.Unix(),
		"jti":                               "jti-" + credID,
		domain.ClaimSAKeyID:                 credID,
		domain.ClaimAccountID:               "acc_r4_01",
		domain.ClaimFederationMode:          workloadfed.ModeR4ProviderRef,
		domain.ClaimFederationProviderID:    "wip_r4_01",
		domain.ClaimFederationPolicyVersion: 1,
		domain.ClaimFederationSourceKeyID:   "wik_r4_01",
	})
	tok.Header["kid"] = kid
	tok.Header["typ"] = "at+jwt"
	raw, err := tok.SignedString(key)
	require.NoError(t, err)
	*pub = domain.PublishedKey{KID: domain.KeyID(kid), Algorithm: domain.SigningAlgES256, PublicKeyPEM: mat.PublicKeyPEM}
	return raw
}

func TestIntrospect_R4FreshUntilAndChainRevocation(t *testing.T) {
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	var pub domain.PublishedKey
	tokLong := mintR4Token(t, now.Add(-10*time.Second), now.Add(5*time.Minute), "soc_r4_01", &pub)
	keys := stubKeys{keys: []domain.PublishedKey{pub}}

	// Active R4 token returns exp and fresh_until <= now + 2s.
	h := tokenintrospecthttp.NewHandler(tokenintrospecthttp.Config{
		Issuer:      testIssuer,
		Keys:        keys,
		Revocations: stubRevocations{fedActive: map[string]bool{"soc_r4_01": true}},
		Clock:       func() time.Time { return now },
	})
	code, out := ask(t, h, tokLong)
	require.Equal(t, http.StatusOK, code)
	require.Equal(t, true, out["active"])
	require.Equal(t, float64(now.Add(5*time.Minute).Unix()), out["exp"])
	freshStr, ok := out["fresh_until"].(string)
	require.True(t, ok)
	freshAt, err := time.Parse(time.RFC3339Nano, freshStr)
	require.NoError(t, err)
	require.Equal(t, now.Add(2*time.Second), freshAt)

	// Token expiring in 1s must clamp fresh_until to exp.
	var pubShort domain.PublishedKey
	tokShort := mintR4Token(t, now.Add(-10*time.Second), now.Add(time.Second), "soc_r4_02", &pubShort)
	hShort := tokenintrospecthttp.NewHandler(tokenintrospecthttp.Config{
		Issuer:      testIssuer,
		Keys:        stubKeys{keys: []domain.PublishedKey{pubShort}},
		Revocations: stubRevocations{fedActive: map[string]bool{"soc_r4_02": true}},
		Clock:       func() time.Time { return now },
	})
	code, out = ask(t, hShort, tokShort)
	require.Equal(t, http.StatusOK, code)
	require.Equal(t, true, out["active"])
	freshShort, err := time.Parse(time.RFC3339Nano, out["fresh_until"].(string))
	require.NoError(t, err)
	require.Equal(t, now.Add(time.Second), freshShort)

	// Revoked R4 chain returns active=false without fresh_until.
	hRevoked := tokenintrospecthttp.NewHandler(tokenintrospecthttp.Config{
		Issuer:      testIssuer,
		Keys:        keys,
		Revocations: stubRevocations{fedActive: map[string]bool{"soc_r4_01": false}},
		Clock:       func() time.Time { return now },
	})
	code, out = ask(t, hRevoked, tokLong)
	require.Equal(t, http.StatusOK, code)
	require.Equal(t, false, out["active"])
	_, hasFresh := out["fresh_until"]
	require.False(t, hasFresh)

	// Chain store error returns 503 fail-closed.
	hErr := tokenintrospecthttp.NewHandler(tokenintrospecthttp.Config{
		Issuer:      testIssuer,
		Keys:        keys,
		Revocations: stubRevocations{fedErr: errors.New("db down")},
		Clock:       func() time.Time { return now },
	})
	code, _ = ask(t, hErr, tokLong)
	require.Equal(t, http.StatusServiceUnavailable, code)
}
