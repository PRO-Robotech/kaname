// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package clienttokenhttp_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/require"

	"github.com/PRO-Robotech/corelib/tokenpolicy"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/client_token"
	"github.com/PRO-Robotech/kaname/internal/clientassertion"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/handler/ceremonyhttp"
	"github.com/PRO-Robotech/kaname/internal/handler/clienttokenhttp"
	"github.com/PRO-Robotech/kaname/internal/service"
	"github.com/PRO-Robotech/kaname/internal/tokensigner"
	"github.com/PRO-Robotech/kaname/internal/workloadfed"
)

type stubWorkloadLane struct {
	calls      int
	lastIn     client_token.WorkloadExchangeInput
	out        client_token.WorkloadExchangeOutput
	outcome    clientassertion.Outcome
	retryAfter time.Duration
	err        error
}

func (s *stubWorkloadLane) Exchange(_ context.Context, in client_token.WorkloadExchangeInput) (
	client_token.WorkloadExchangeOutput, clientassertion.Outcome, time.Duration, error,
) {
	s.calls++
	s.lastIn = in
	if s.err != nil {
		return client_token.WorkloadExchangeOutput{}, s.outcome, s.retryAfter, s.err
	}
	return s.out, clientassertion.OutcomeAccepted, 0, nil
}

func workloadForm(subjectToken string) url.Values {
	f := url.Values{}
	f.Set("grant_type", workloadfed.RFC8693GrantExchange)
	f.Set("subject_token_type", workloadfed.RFC8693SubjectJWT)
	f.Set("subject_token", subjectToken)
	f.Set("requested_token_type", workloadfed.RFC8693IssuedAccess)
	f.Set("audience", "https://api.kacho.example")
	return f
}

func postRawForm(h http.Handler, path string, rawBody string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(rawBody))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestWorkloadExchangeHTTP_DisabledToggleReturnsUnsupportedGrantType(t *testing.T) {
	t.Parallel()

	s := newStand(t) // WorkloadExchange is nil (toggle off)
	rec := s.post(t, workloadForm("a.b.c"))
	require.Equal(t, http.StatusBadRequest, rec.Code)
	require.Equal(t, "unsupported_grant_type", errorCode(t, rec.Body.Bytes()))
	require.EqualValues(t, 1, s.h.Outcomes()[clientassertion.OutcomeUnsupportedGrantType])

	// Existing client_credentials grant still works unchanged.
	recCC := s.post(t, goodForm())
	require.Equal(t, http.StatusOK, recCC.Code)

	// Discovery omits token-exchange when disabled and includes it when enabled.
	discOff, err := ceremonyhttp.NewDiscovery(ceremonyhttp.DiscoveryConfig{
		Issuer:                "https://id.kacho.example",
		AuthorizationEndpoint: "https://id.kacho.example/oauth/authorize",
		TokenEndpoint:         "https://id.kacho.example/iam/v1/token",
		GrantTypes:            []string{"authorization_code", "refresh_token", tokenpolicy.GrantTypeClientCredentials, tokenpolicy.GrantTypeJWTBearer},
		Scopes:                []string{"openid"},
	})
	require.NoError(t, err)
	recDiscOff := httptest.NewRecorder()
	discOff.ServeHTTP(recDiscOff, httptest.NewRequest(http.MethodGet, "/.well-known/oauth-authorization-server", nil))
	require.NotContains(t, recDiscOff.Body.String(), workloadfed.RFC8693GrantExchange)

	discOn, err := ceremonyhttp.NewDiscovery(ceremonyhttp.DiscoveryConfig{
		Issuer:                "https://id.kacho.example",
		AuthorizationEndpoint: "https://id.kacho.example/oauth/authorize",
		TokenEndpoint:         "https://id.kacho.example/iam/v1/token",
		GrantTypes:            []string{"authorization_code", "refresh_token", tokenpolicy.GrantTypeClientCredentials, tokenpolicy.GrantTypeJWTBearer, workloadfed.RFC8693GrantExchange},
		Scopes:                []string{"openid"},
	})
	require.NoError(t, err)
	recDiscOn := httptest.NewRecorder()
	discOn.ServeHTTP(recDiscOn, httptest.NewRequest(http.MethodGet, "/.well-known/oauth-authorization-server", nil))
	require.Contains(t, recDiscOn.Body.String(), workloadfed.RFC8693GrantExchange)
}

func TestWorkloadExchangeHTTP_StrictFormContractRejectedBeforeVerification(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		path string
		body string
	}{
		{
			name: "query_params_rejected",
			path: clienttokenhttp.TokenPath + "?extra=1",
			body: workloadForm("a.b.c").Encode(),
		},
		{
			name: "duplicate_grant_type",
			path: clienttokenhttp.TokenPath,
			body: workloadForm("a.b.c").Encode() + "&grant_type=" + url.QueryEscape(workloadfed.RFC8693GrantExchange),
		},
		{
			name: "duplicate_subject_token",
			path: clienttokenhttp.TokenPath,
			body: workloadForm("a.b.c").Encode() + "&subject_token=d.e.f",
		},
		{
			name: "duplicate_audience",
			path: clienttokenhttp.TokenPath,
			body: workloadForm("a.b.c").Encode() + "&audience=https://other.example",
		},
		{
			name: "mixed_assertion_param",
			path: clienttokenhttp.TokenPath,
			body: workloadForm("a.b.c").Encode() + "&assertion=x.y.z",
		},
		{
			name: "mixed_client_assertion_param",
			path: clienttokenhttp.TokenPath,
			body: workloadForm("a.b.c").Encode() + "&client_assertion=x.y.z",
		},
		{
			name: "mixed_client_assertion_type_param",
			path: clienttokenhttp.TokenPath,
			body: workloadForm("a.b.c").Encode() + "&client_assertion_type=foo",
		},
		{
			name: "unsupported_actor_token",
			path: clienttokenhttp.TokenPath,
			body: workloadForm("a.b.c").Encode() + "&actor_token=x.y.z",
		},
		{
			name: "unsupported_actor_token_type",
			path: clienttokenhttp.TokenPath,
			body: workloadForm("a.b.c").Encode() + "&actor_token_type=foo",
		},
		{
			name: "unsupported_resource",
			path: clienttokenhttp.TokenPath,
			body: workloadForm("a.b.c").Encode() + "&resource=https://api.kacho.example",
		},
		{
			name: "unsupported_scope",
			path: clienttokenhttp.TokenPath,
			body: workloadForm("a.b.c").Encode() + "&scope=openid",
		},
		{
			name: "wrong_subject_token_type",
			path: clienttokenhttp.TokenPath,
			body: url.Values{
				"grant_type":         {workloadfed.RFC8693GrantExchange},
				"subject_token_type": {workloadfed.RFC8693IssuedAccess},
				"subject_token":      {"a.b.c"},
			}.Encode(),
		},
		{
			name: "wrong_requested_token_type",
			path: clienttokenhttp.TokenPath,
			body: url.Values{
				"grant_type":           {workloadfed.RFC8693GrantExchange},
				"subject_token_type":   {workloadfed.RFC8693SubjectJWT},
				"subject_token":        {"a.b.c"},
				"requested_token_type": {workloadfed.RFC8693SubjectJWT},
			}.Encode(),
		},
		{
			name: "empty_subject_token",
			path: clienttokenhttp.TokenPath,
			body: url.Values{
				"grant_type":         {workloadfed.RFC8693GrantExchange},
				"subject_token_type": {workloadfed.RFC8693SubjectJWT},
				"subject_token":      {""},
			}.Encode(),
		},
		{
			name: "empty_audience_value",
			path: clienttokenhttp.TokenPath,
			body: url.Values{
				"grant_type":         {workloadfed.RFC8693GrantExchange},
				"subject_token_type": {workloadfed.RFC8693SubjectJWT},
				"subject_token":      {"a.b.c"},
				"audience":           {""},
			}.Encode(),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			lane := &stubWorkloadLane{}
			h, err := clienttokenhttp.NewHandler(clienttokenhttp.Config{
				BodyCeiling:      testBodyCeiling,
				InFlightCeiling:  testInFlightCeiling,
				FailedProofs:     testFailedProofs(t),
				Source:           peerHost,
				WorkloadExchange: lane,
			}, &stubVerifier{}, &stubIssuer{})
			require.NoError(t, err)

			rec := postRawForm(h, tc.path, tc.body)
			require.Equal(t, http.StatusBadRequest, rec.Code)
			require.Equal(t, "invalid_request", errorCode(t, rec.Body.Bytes()))
			require.Zero(t, lane.calls, "malformed form must never reach verifier/exchange")
		})
	}
}

func TestWorkloadExchangeHTTP_ErrorMappingAndNoSecretLeakage(t *testing.T) {
	t.Parallel()

	const rawSecretSubjectToken = "eyJhbGciOiJSUzI1NiJ9.SUPER-SECRET-WORKLOAD-PAYLOAD.sig123"

	t.Run("auth and trust refusals are byte-identical 400 invalid_request with dedicated counters and no raw token in logs", func(t *testing.T) {
		outcomes := []clientassertion.Outcome{
			clientassertion.OutcomeSignatureMismatch,
			clientassertion.OutcomeSnapshotStale,
			clientassertion.OutcomeKeyRevoked,
			clientassertion.OutcomeProfileClaimMismatch,
			clientassertion.OutcomeReassignmentFenced,
			clientassertion.OutcomeExpired,
			clientassertion.OutcomeOwnerNotActive,
		}
		var reference string
		for _, o := range outcomes {
			var logBuf bytes.Buffer
			lane := &stubWorkloadLane{outcome: o, err: errors.New("refused: " + string(o))}
			h, err := clienttokenhttp.NewHandler(clienttokenhttp.Config{
				BodyCeiling:      testBodyCeiling,
				InFlightCeiling:  testInFlightCeiling,
				FailedProofs:     testFailedProofs(t),
				Source:           peerHost,
				Logger:           slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug})),
				WorkloadExchange: lane,
			}, &stubVerifier{}, &stubIssuer{})
			require.NoError(t, err)

			rec := postRawForm(h, clienttokenhttp.TokenPath, workloadForm(rawSecretSubjectToken).Encode())
			require.Equal(t, http.StatusBadRequest, rec.Code, "outcome=%s", o)
			require.Equal(t, "no-store", rec.Header().Get("Cache-Control"))
			require.Equal(t, "no-cache", rec.Header().Get("Pragma"))
			if reference == "" {
				reference = rec.Body.String()
			}
			require.Equal(t, reference, rec.Body.String(), "trust refusal %s must be byte-identical", o)
			require.Equal(t, "invalid_request", errorCode(t, rec.Body.Bytes()))
			require.EqualValues(t, 1, h.Outcomes()[o])
			require.NotContains(t, rec.Body.String(), rawSecretSubjectToken)
			require.NotContains(t, logBuf.String(), rawSecretSubjectToken)
		}
	})

	t.Run("target audience mismatch returns 400 invalid_target", func(t *testing.T) {
		lane := &stubWorkloadLane{outcome: clientassertion.OutcomeTargetAmbiguous, err: errors.New("ambiguous audience")}
		h, err := clienttokenhttp.NewHandler(clienttokenhttp.Config{
			BodyCeiling:      testBodyCeiling,
			InFlightCeiling:  testInFlightCeiling,
			FailedProofs:     testFailedProofs(t),
			Source:           peerHost,
			WorkloadExchange: lane,
		}, &stubVerifier{}, &stubIssuer{})
		require.NoError(t, err)

		rec := postRawForm(h, clienttokenhttp.TokenPath, workloadForm(rawSecretSubjectToken).Encode())
		require.Equal(t, http.StatusBadRequest, rec.Code)
		require.Equal(t, "invalid_target", errorCode(t, rec.Body.Bytes()))
		require.EqualValues(t, 1, h.Outcomes()[clientassertion.OutcomeTargetAmbiguous])
	})

	t.Run("our-side audit or PG failure returns 503 temporarily_unavailable without token and logs ERROR", func(t *testing.T) {
		var logBuf bytes.Buffer
		lane := &stubWorkloadLane{outcome: clientassertion.OutcomeIssuanceFailed, err: errors.New("audit_outbox insert failed")}
		h, err := clienttokenhttp.NewHandler(clienttokenhttp.Config{
			BodyCeiling:      testBodyCeiling,
			InFlightCeiling:  testInFlightCeiling,
			FailedProofs:     testFailedProofs(t),
			Source:           peerHost,
			Logger:           slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug})),
			WorkloadExchange: lane,
		}, &stubVerifier{}, &stubIssuer{})
		require.NoError(t, err)

		rec := postRawForm(h, clienttokenhttp.TokenPath, workloadForm(rawSecretSubjectToken).Encode())
		require.Equal(t, http.StatusServiceUnavailable, rec.Code)
		require.Equal(t, "temporarily_unavailable", errorCode(t, rec.Body.Bytes()))
		require.NotContains(t, rec.Body.String(), "access_token")
		require.Contains(t, logBuf.String(), `"level":"ERROR"`)
		require.NotContains(t, logBuf.String(), rawSecretSubjectToken)
	})

	t.Run("pace exceeded returns 429 temporarily_unavailable with Retry-After", func(t *testing.T) {
		lane := &stubWorkloadLane{
			outcome:    clientassertion.OutcomeClientPaceExceeded,
			retryAfter: 2 * time.Second,
			err:        errors.New("pace exceeded"),
		}
		h, err := clienttokenhttp.NewHandler(clienttokenhttp.Config{
			BodyCeiling:      testBodyCeiling,
			InFlightCeiling:  testInFlightCeiling,
			FailedProofs:     testFailedProofs(t),
			Source:           peerHost,
			WorkloadExchange: lane,
		}, &stubVerifier{}, &stubIssuer{})
		require.NoError(t, err)

		rec := postRawForm(h, clienttokenhttp.TokenPath, workloadForm(rawSecretSubjectToken).Encode())
		require.Equal(t, http.StatusTooManyRequests, rec.Code)
		require.Equal(t, "temporarily_unavailable", errorCode(t, rec.Body.Bytes()))
		require.Equal(t, "2", rec.Header().Get("Retry-After"))
	})
}

// ── End-to-End Real Crypto + Single-Source Claims + Signer + Handler Test ───

type memWorkloadExchangeStore struct {
	cand       workloadfed.ExchangeCandidate
	binding    workloadfed.ExchangeBindingResolution
	confirmErr error
	confirmed  []workloadfed.ConfirmExchangeRequest
}

func (m *memWorkloadExchangeStore) ResolveExchangeCandidate(context.Context, string, string) (workloadfed.ExchangeCandidate, error) {
	return m.cand, nil
}

func (m *memWorkloadExchangeStore) ResolveBindingForExchange(context.Context, string, string, string, string) (workloadfed.ExchangeBindingResolution, error) {
	return m.binding, nil
}

func (m *memWorkloadExchangeStore) ConfirmExchangeAndAudit(_ context.Context, req workloadfed.ConfirmExchangeRequest) error {
	m.confirmed = append(m.confirmed, req)
	return m.confirmErr
}

type memOwnClientPort struct {
	soc domain.ServiceAccountOAuthClient
	sa  domain.ServiceAccount
}

func (m memOwnClientPort) GetUserToken(context.Context, domain.UserOAuthClientID) (domain.UserOAuthClient, error) {
	return domain.UserOAuthClient{}, errors.New("unused")
}
func (m memOwnClientPort) GetSAKey(context.Context, domain.SAOAuthClientID) (domain.ServiceAccountOAuthClient, error) {
	return m.soc, nil
}
func (m memOwnClientPort) GetServiceAccount(context.Context, domain.ServiceAccountID) (domain.ServiceAccount, error) {
	return m.sa, nil
}

type staticSignerKey struct {
	mat tokensigner.SigningMaterial
}

func (s staticSignerKey) ActiveSigningKey(context.Context) (tokensigner.SigningMaterial, error) {
	return s.mat, nil
}

type staticSignerClock struct{ t time.Time }

func (c staticSignerClock) Now(context.Context) (time.Time, error) { return c.t, nil }

func TestWorkloadExchangeHTTP_EndToEndRealJWTAndSingleSourceClaims(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 22, 14, 0, 0, 0, time.UTC)

	// External workload issuer RSA key.
	extPriv, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	extPubDER, err := x509.MarshalPKIXPublicKey(&extPriv.PublicKey)
	require.NoError(t, err)
	extPubPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: extPubDER}))
	extThumb, err := workloadfed.JWKThumbprintSHA256(&extPriv.PublicKey)
	require.NoError(t, err)

	// Kaname signing key.
	kanamePriv, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	kanamePrivPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(kanamePriv)})
	kanamePubDER, err := x509.MarshalPKIXPublicKey(&kanamePriv.PublicKey)
	require.NoError(t, err)
	kanamePubPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: kanamePubDER}))

	signer, err := tokensigner.New(tokensigner.Config{
		Issuer:      "https://id.kacho.example",
		Clock:       staticSignerClock{t: now},
		MaxTokenTTL: 30 * time.Minute,
	}, staticSignerKey{mat: tokensigner.SigningMaterial{
		KID:           "k_kaname_1",
		Algorithm:     domain.SigningAlgRS256,
		PrivateKeyPEM: kanamePrivPEM,
		PublicKeyPEM:  kanamePubPEM,
	}})
	require.NoError(t, err)

	ownPort := memOwnClientPort{
		soc: domain.ServiceAccountOAuthClient{ID: "saoc_r4_1", SvaID: "sva_r4_1"},
		sa:  domain.ServiceAccount{ID: "sva_r4_1", AccountID: "acc_r4_1", Enabled: true},
	}
	enricher := service.NewTokenEnrichmentService(service.TokenEnrichmentConfig{Domain: "https://api.kacho.example"}).
		WithClock(func() time.Time { return now }).
		WithOwnClientPort(ownPort).
		WithSAPort(ownPort)

	staleAfter := now.Add(20 * time.Minute)
	store := &memWorkloadExchangeStore{
		cand: workloadfed.ExchangeCandidate{
			Provider: workloadfed.ExternalIssuer{
				ID:                "extiss_r4_1",
				AccountID:         "acc_r4_1",
				Issuer:            "https://kubernetes.default.svc.cluster.local",
				Profile:           workloadfed.ProfileKubernetes,
				AssertionAudience: "urn:kaname:fed:v1:acc_r4_1:extiss_r4_1",
				State:             workloadfed.IssuerStateActive,
			},
			Key: workloadfed.IssuerKey{
				ID:               "extkey_r4_1",
				ProviderID:       "extiss_r4_1",
				KID:              "k8s-k1",
				ThumbprintSHA256: extThumb,
				Algorithm:        "RS256",
				PublicKeyPEM:     extPubPEM,
			},
		},
		binding: workloadfed.ExchangeBindingResolution{
			Binding: workloadfed.SubjectBinding{
				CredentialID:  "saoc_r4_1",
				ProviderID:    "extiss_r4_1",
				PolicyVersion: 3,
				AccountID:     "acc_r4_1",
				SvaID:         "sva_r4_1",
				Subject:       "system:serviceaccount:prod:payments",
				ProfileConstraints: workloadfed.ProfileConstraints{
					Kubernetes: &workloadfed.KubernetesConstraints{
						Namespace:          "prod",
						ServiceAccountName: "payments",
					},
				},
			},
			Policy: workloadfed.IssuerPolicy{
				ProviderID:               "extiss_r4_1",
				Version:                  3,
				AccountID:                "acc_r4_1",
				TrustMode:                workloadfed.TrustModeManagedPush,
				AllowedAlgorithms:        []string{"RS256"},
				MaxJWTLifetimeSeconds:    3600,
				MaxAccessTokenTTLSeconds: 300,
				ActiveGeneration:         7,
			},
			Snapshot: workloadfed.KeysetSnapshot{
				ProviderID:    "extiss_r4_1",
				PolicyVersion: 3,
				Generation:    7,
				StaleAfter:    &staleAfter,
			},
			KeyInSnapshot:     true,
			DeclaredAudiences: []string{"https://api.kacho.example"},
			SAEnabled:         true,
			DBNow:             now,
		},
	}

	wfVerifier, err := workloadfed.NewVerifier(workloadfed.VerifierConfig{
		OwnIssuer:         "https://id.kacho.example",
		ReservedAudiences: []string{"https://api.kacho.example"},
		ClockSkew:         30 * time.Second,
		Clock:             func() time.Time { return now },
		Store:             store,
	})
	require.NoError(t, err)

	wfUC, err := client_token.NewWorkloadExchange(client_token.WorkloadExchangeConfig{
		AllowedAudiences: []string{"https://api.kacho.example", "https://registry.kacho.example"},
		TokenTTL:         15 * time.Minute,
		Clock:            func() time.Time { return now },
	}, wfVerifier, signer, enricher, store)
	require.NoError(t, err)

	h, err := clienttokenhttp.NewHandler(clienttokenhttp.Config{
		BodyCeiling:      testBodyCeiling,
		InFlightCeiling:  testInFlightCeiling,
		FailedProofs:     testFailedProofs(t),
		Source:           peerHost,
		WorkloadExchange: wfUC,
	}, &stubVerifier{}, &stubIssuer{})
	require.NoError(t, err)

	// Sign a real external K8s projected JWT with remaining lifetime 120s AND external groups/scope
	// that MUST NOT leak into Kaname's access token.
	extTok := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
		"iss":    "https://kubernetes.default.svc.cluster.local",
		"sub":    "system:serviceaccount:prod:payments",
		"aud":    []string{"urn:kaname:fed:v1:acc_r4_1:extiss_r4_1"},
		"iat":    now.Add(-5 * time.Minute).Unix(),
		"exp":    now.Add(120 * time.Second).Unix(),
		"groups": []string{"system:masters"},
		"scope":  "admin:all",
		"kubernetes.io": map[string]any{
			"namespace": "prod",
			"serviceaccount": map[string]any{
				"name": "payments",
			},
		},
	})
	extTok.Header["kid"] = "k8s-k1"
	rawExtJWT, err := extTok.SignedString(extPriv)
	require.NoError(t, err)

	// Omit audience -> singleton intersection resolves unambiguously to https://api.kacho.example.
	form := url.Values{
		"grant_type":         {workloadfed.RFC8693GrantExchange},
		"subject_token_type": {workloadfed.RFC8693SubjectJWT},
		"subject_token":      {rawExtJWT},
	}

	exchangeOnce := func() (string, jwt.MapClaims) {
		rec := postRawForm(h, clienttokenhttp.TokenPath, form.Encode())
		require.Equal(t, http.StatusOK, rec.Code, "body=%s", rec.Body.String())
		require.Equal(t, "no-store", rec.Header().Get("Cache-Control"))
		require.Equal(t, "no-cache", rec.Header().Get("Pragma"))
		var resp map[string]any
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
		require.Equal(t, workloadfed.RFC8693IssuedAccess, resp["issued_token_type"])
		require.Equal(t, "Bearer", resp["token_type"])
		require.EqualValues(t, 120, resp["expires_in"])

		rawAccess, _ := resp["access_token"].(string)
		parsed, err := jwt.Parse(rawAccess, func(*jwt.Token) (any, error) { return &kanamePriv.PublicKey, nil },
			jwt.WithValidMethods([]string{"RS256"}),
			jwt.WithoutClaimsValidation())
		require.NoError(t, err)
		return rawAccess, parsed.Claims.(jwt.MapClaims)
	}

	// Repeatable presentation: presenting the exact same projected K8s JWT twice produces two valid tokens with distinct JTIs.
	_, claims1 := exchangeOnce()
	_, claims2 := exchangeOnce()

	require.NotEqual(t, claims1["jti"], claims2["jti"], "repeatable presentation must mint distinct internal JTIs")
	require.Equal(t, "service_account", claims1[domain.ClaimPrincipalType])
	require.Equal(t, "sva_r4_1", claims1[domain.ClaimPrincipalID])
	require.Equal(t, "saoc_r4_1", claims1[domain.ClaimSAKeyID])
	require.Equal(t, "acc_r4_1", claims1[domain.ClaimAccountID])
	require.Equal(t, workloadfed.ModeR4ProviderRef, claims1[domain.ClaimFederationMode])
	require.Equal(t, "extiss_r4_1", claims1[domain.ClaimFederationProviderID])
	require.EqualValues(t, 3, claims1[domain.ClaimFederationPolicyVersion])
	require.Equal(t, "extkey_r4_1", claims1[domain.ClaimFederationSourceKeyID])
	require.Equal(t, []any{"https://api.kacho.example"}, claims1["aud"])
	_, hasGroups := claims1["groups"]
	_, hasScope := claims1["scope"]
	require.False(t, hasGroups)
	require.False(t, hasScope)
	require.Len(t, store.confirmed, 2)
}
