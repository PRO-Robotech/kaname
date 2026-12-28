// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package workloadfed

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/require"

	"github.com/PRO-Robotech/corelib/tokenpolicy"
	"github.com/PRO-Robotech/kaname/internal/clientassertion"
)

type stubExchangeStore struct {
	candidates map[string]ExchangeCandidate         // aud+"|"+kid -> candidate
	bindings   map[string]ExchangeBindingResolution // providerID+"|"+sub -> resolution
	candErr    error
	bindErr    error
}

func (s *stubExchangeStore) ResolveExchangeCandidate(_ context.Context, aud, kid string) (ExchangeCandidate, error) {
	if s.candErr != nil {
		return ExchangeCandidate{}, s.candErr
	}
	c, ok := s.candidates[aud+"|"+kid]
	if !ok {
		return ExchangeCandidate{}, ErrUnknownProvider
	}
	return c, nil
}

func (s *stubExchangeStore) ResolveBindingForExchange(_ context.Context, providerID, subject, _, _ string) (ExchangeBindingResolution, error) {
	if s.bindErr != nil {
		return ExchangeBindingResolution{}, s.bindErr
	}
	b, ok := s.bindings[providerID+"|"+subject]
	if !ok {
		return ExchangeBindingResolution{}, ErrUnknownBinding
	}
	return b, nil
}

func signES256JWT(t *testing.T, priv *ecdsa.PrivateKey, header, claims map[string]any) string {
	t.Helper()
	tok := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims(claims))
	for k, v := range header {
		tok.Header[k] = v
	}
	raw, err := tok.SignedString(priv)
	require.NoError(t, err)
	return raw
}

func signRawJSONJWT(t *testing.T, priv *ecdsa.PrivateKey, hdrJSON, payJSON string) string {
	t.Helper()
	h := base64.RawURLEncoding.EncodeToString([]byte(hdrJSON))
	p := base64.RawURLEncoding.EncodeToString([]byte(payJSON))
	signingInput := h + "." + p
	hasher := crypto.SHA256.New()
	hasher.Write([]byte(signingInput))
	r, s, err := ecdsa.Sign(rand.Reader, priv, hasher.Sum(nil))
	require.NoError(t, err)
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func TestVerifier_VerifySubjectToken(t *testing.T) {
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	privA, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	pemA := encodePubPEM(t, &privA.PublicKey)
	thumbA, err := JWKThumbprintSHA256(&privA.PublicKey)
	require.NoError(t, err)

	privB, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	pemB := encodePubPEM(t, &privB.PublicKey)
	thumbB, err := JWKThumbprintSHA256(&privB.PublicKey)
	require.NoError(t, err)

	staleFuture := now.Add(20 * time.Minute)
	digestA := "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	digestB := "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

	newStore := func() *stubExchangeStore {
		return &stubExchangeStore{
			candidates: map[string]ExchangeCandidate{
				"https://kaname.example/r4/wip_a|k1": {
					Provider: ExternalIssuer{
						ID: "wip_a", AccountID: "acc_a", Issuer: "https://oidc.shared.example",
						Profile: ProfileKubernetes, AssertionAudience: "https://kaname.example/r4/wip_a",
						State: IssuerStateActive,
					},
					Key: IssuerKey{ID: "wik_a1", ProviderID: "wip_a", KID: "k1", ThumbprintSHA256: thumbA, Algorithm: tokenpolicy.AlgES256, PublicKeyPEM: pemA},
				},
				"https://kaname.example/r4/wip_b|k1": {
					Provider: ExternalIssuer{
						ID: "wip_b", AccountID: "acc_b", Issuer: "https://oidc.shared.example",
						Profile: ProfileKubernetes, AssertionAudience: "https://kaname.example/r4/wip_b",
						State: IssuerStateActive,
					},
					Key: IssuerKey{ID: "wik_b1", ProviderID: "wip_b", KID: "k1", ThumbprintSHA256: thumbB, Algorithm: tokenpolicy.AlgES256, PublicKeyPEM: pemB},
				},
			},
			bindings: map[string]ExchangeBindingResolution{
				"wip_a|system:serviceaccount:payments:backend": {
					Binding:           SubjectBinding{CredentialID: "soc_a1", ProviderID: "wip_a", PolicyVersion: 1, PolicyDigest: digestA, AccountID: "acc_a", SvaID: "sva_a", Subject: "system:serviceaccount:payments:backend"},
					Policy:            IssuerPolicy{ProviderID: "wip_a", Version: 1, AccountID: "acc_a", Digest: digestA, TrustMode: TrustModeManagedPush, AllowedAlgorithms: []string{tokenpolicy.AlgES256}, MaxJWTLifetimeSeconds: 3600, MaxAccessTokenTTLSeconds: 300, ActiveGeneration: 1},
					Snapshot:          KeysetSnapshot{ProviderID: "wip_a", PolicyVersion: 1, Generation: 1, StaleAfter: &staleFuture},
					KeyInSnapshot:     true,
					DeclaredAudiences: []string{"https://access.example.invalid"},
					SAEnabled:         true,
				},
				"wip_b|system:serviceaccount:payments:backend": {
					Binding:           SubjectBinding{CredentialID: "soc_b1", ProviderID: "wip_b", PolicyVersion: 1, PolicyDigest: digestB, AccountID: "acc_b", SvaID: "sva_b", Subject: "system:serviceaccount:payments:backend"},
					Policy:            IssuerPolicy{ProviderID: "wip_b", Version: 1, AccountID: "acc_b", Digest: digestB, TrustMode: TrustModeManagedPush, AllowedAlgorithms: []string{tokenpolicy.AlgES256}, MaxJWTLifetimeSeconds: 3600, MaxAccessTokenTTLSeconds: 300, ActiveGeneration: 1},
					Snapshot:          KeysetSnapshot{ProviderID: "wip_b", PolicyVersion: 1, Generation: 1, StaleAfter: &staleFuture},
					KeyInSnapshot:     true,
					DeclaredAudiences: []string{"https://access.example.invalid"},
					SAEnabled:         true,
				},
			},
		}
	}

	makeVerifier := func(st *stubExchangeStore) *Verifier {
		v, err := NewVerifier(VerifierConfig{
			OwnIssuer: "https://kaname.example",
			Clock:     func() time.Time { return now },
			Store:     st,
		})
		require.NoError(t, err)
		return v
	}

	t.Run("two accounts identical iss/sub isolated by aud and repeatable presentation", func(t *testing.T) {
		v := makeVerifier(newStore())
		tokA := signES256JWT(t, privA, map[string]any{"kid": "k1"}, map[string]any{
			"iss": "https://oidc.shared.example",
			"aud": []string{"https://kaname.example/r4/wip_a"},
			"sub": "system:serviceaccount:payments:backend",
			"iat": now.Add(-30 * time.Second).Unix(),
			"exp": now.Add(90 * time.Second).Unix(),
		})
		tokB := signES256JWT(t, privB, map[string]any{"kid": "k1"}, map[string]any{
			"iss": "https://oidc.shared.example",
			"aud": "https://kaname.example/r4/wip_b",
			"sub": "system:serviceaccount:payments:backend",
			"iat": now.Add(-30 * time.Second).Unix(),
			"exp": now.Add(10 * time.Minute).Unix(),
		})

		resA1, err := v.VerifySubjectToken(context.Background(), tokA)
		require.NoError(t, err)
		require.Equal(t, "sva_a", resA1.Binding.SvaID)
		require.Equal(t, now.Add(90*time.Second), resA1.NotAfter)

		// Presenting the exact same projected JWT again succeeds (no single-use jti burn).
		resA2, err := v.VerifySubjectToken(context.Background(), tokA)
		require.NoError(t, err)
		require.Equal(t, "sva_a", resA2.Binding.SvaID)

		resB, err := v.VerifySubjectToken(context.Background(), tokB)
		require.NoError(t, err)
		require.Equal(t, "sva_b", resB.Binding.SvaID)
	})

	t.Run("multi-aud, own issuer, duplicate JSON keys, crit, embedded jwk rejected", func(t *testing.T) {
		v := makeVerifier(newStore())

		multiAud := signES256JWT(t, privA, map[string]any{"kid": "k1"}, map[string]any{
			"iss": "https://oidc.shared.example",
			"aud": []string{"https://kaname.example/r4/wip_a", "https://kaname.example/r4/wip_b"},
			"sub": "system:serviceaccount:payments:backend",
			"iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(),
		})
		res, err := v.VerifySubjectToken(context.Background(), multiAud)
		require.Error(t, err)
		require.Equal(t, clientassertion.OutcomeAudienceMismatch, res.Outcome)

		ownIss := signES256JWT(t, privA, map[string]any{"kid": "k1"}, map[string]any{
			"iss": "https://kaname.example",
			"aud": "https://kaname.example/r4/wip_a",
			"sub": "system:serviceaccount:payments:backend",
			"iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(),
		})
		res, err = v.VerifySubjectToken(context.Background(), ownIss)
		require.Error(t, err)
		require.Equal(t, clientassertion.OutcomeIssuerUntrusted, res.Outcome)

		embeddedJWK := signES256JWT(t, privA, map[string]any{"kid": "k1", "jwk": map[string]any{"kty": "EC"}}, map[string]any{
			"iss": "https://oidc.shared.example",
			"aud": "https://kaname.example/r4/wip_a",
			"sub": "system:serviceaccount:payments:backend",
			"iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(),
		})
		res, err = v.VerifySubjectToken(context.Background(), embeddedJWK)
		require.Error(t, err)
		require.Equal(t, clientassertion.OutcomeMalformedSerialization, res.Outcome)

		critTok := signES256JWT(t, privA, map[string]any{"kid": "k1", "crit": []string{"exp-ext"}}, map[string]any{
			"iss": "https://oidc.shared.example",
			"aud": "https://kaname.example/r4/wip_a",
			"sub": "system:serviceaccount:payments:backend",
			"iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(),
		})
		res, err = v.VerifySubjectToken(context.Background(), critTok)
		require.Error(t, err)
		require.Equal(t, clientassertion.OutcomeUnsupportedCritical, res.Outcome)

		dupPayload := signRawJSONJWT(t, privA, `{"alg":"ES256","kid":"k1"}`,
			`{"iss":"https://oidc.shared.example","aud":"https://kaname.example/r4/wip_a","sub":"system:serviceaccount:payments:backend","sub":"other","iat":1797940770,"exp":1797941070}`)
		res, err = v.VerifySubjectToken(context.Background(), dupPayload)
		require.Error(t, err)
		require.Equal(t, clientassertion.OutcomeDuplicateHeaderMember, res.Outcome)
	})

	t.Run("stale snapshot, emergency key ban, reassignment fence, and exp boundary without skew extension", func(t *testing.T) {
		// Stale snapshot closes exchange.
		st := newStore()
		past := now.Add(-1 * time.Second)
		b := st.bindings["wip_a|system:serviceaccount:payments:backend"]
		b.Snapshot.StaleAfter = &past
		st.bindings["wip_a|system:serviceaccount:payments:backend"] = b
		tok := signES256JWT(t, privA, map[string]any{"kid": "k1"}, map[string]any{
			"iss": "https://oidc.shared.example", "aud": "https://kaname.example/r4/wip_a",
			"sub": "system:serviceaccount:payments:backend",
			"iat": now.Add(-10 * time.Second).Unix(), "exp": now.Add(5 * time.Minute).Unix(),
		})
		res, err := makeVerifier(st).VerifySubjectToken(context.Background(), tok)
		require.Error(t, err)
		require.Equal(t, clientassertion.OutcomeSnapshotStale, res.Outcome)

		// Emergency key revocation.
		st = newStore()
		cand := st.candidates["https://kaname.example/r4/wip_a|k1"]
		cand.KeyRevoked = true
		st.candidates["https://kaname.example/r4/wip_a|k1"] = cand
		res, err = makeVerifier(st).VerifySubjectToken(context.Background(), tok)
		require.Error(t, err)
		require.Equal(t, clientassertion.OutcomeKeyRevoked, res.Outcome)

		// Reassignment fence blocks iat <= fence.min_iat, allows iat > fence.min_iat.
		st = newStore()
		b = st.bindings["wip_a|system:serviceaccount:payments:backend"]
		b.Fence = &SubjectFence{ProviderID: "wip_a", Subject: "system:serviceaccount:payments:backend", MinIAT: now.Add(-10 * time.Second)}
		st.bindings["wip_a|system:serviceaccount:payments:backend"] = b
		res, err = makeVerifier(st).VerifySubjectToken(context.Background(), tok)
		require.Error(t, err)
		require.Equal(t, clientassertion.OutcomeReassignmentFenced, res.Outcome)

		freshTok := signES256JWT(t, privA, map[string]any{"kid": "k1"}, map[string]any{
			"iss": "https://oidc.shared.example", "aud": "https://kaname.example/r4/wip_a",
			"sub": "system:serviceaccount:payments:backend",
			"iat": now.Add(-5 * time.Second).Unix(), "exp": now.Add(5 * time.Minute).Unix(),
		})
		_, err = makeVerifier(st).VerifySubjectToken(context.Background(), freshTok)
		require.NoError(t, err)

		// Inclusive expiry boundary: exp == now must fail (NO clock skew extension!).
		expNowTok := signES256JWT(t, privA, map[string]any{"kid": "k1"}, map[string]any{
			"iss": "https://oidc.shared.example", "aud": "https://kaname.example/r4/wip_a",
			"sub": "system:serviceaccount:payments:backend",
			"iat": now.Add(-10 * time.Second).Unix(), "exp": now.Unix(),
		})
		res, err = makeVerifier(newStore()).VerifySubjectToken(context.Background(), expNowTok)
		require.Error(t, err)
		require.Equal(t, clientassertion.OutcomeExpired, res.Outcome)

		// Store unavailability maps to OutcomeRegistryUnavailable (OurSide).
		stErr := newStore()
		stErr.candErr = errors.New("pg down")
		res, err = makeVerifier(stErr).VerifySubjectToken(context.Background(), tok)
		require.Error(t, err)
		require.Equal(t, clientassertion.OutcomeRegistryUnavailable, res.Outcome)
		require.True(t, clientassertion.OurSide(res.Outcome))
	})

	// Sanity check unused json import avoided.
	_ = json.Number("1")
}
