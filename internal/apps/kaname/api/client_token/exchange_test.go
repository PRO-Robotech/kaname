// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package client_token_test

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/client_token"
	"github.com/PRO-Robotech/kaname/internal/clientassertion"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/service"
	"github.com/PRO-Robotech/kaname/internal/tokensigner"
	"github.com/PRO-Robotech/kaname/internal/workloadfed"
)

type stubWorkloadVerifier struct {
	res workloadfed.VerifiedExchange
	err error
}

func (s *stubWorkloadVerifier) VerifySubjectToken(context.Context, string) (workloadfed.VerifiedExchange, error) {
	return s.res, s.err
}

type stubWorkloadConfirmer struct {
	err  error
	reqs []workloadfed.ConfirmExchangeRequest
}

func (s *stubWorkloadConfirmer) ConfirmExchangeAndAudit(_ context.Context, req workloadfed.ConfirmExchangeRequest) error {
	s.reqs = append(s.reqs, req)
	return s.err
}

type stubWorkloadSigner struct {
	now     time.Time
	seq     int
	lastReq tokensigner.Request
	signErr error
	issuer  string
}

func (s *stubWorkloadSigner) Issuer() string { return s.issuer }

func (s *stubWorkloadSigner) Sign(_ context.Context, req tokensigner.Request) (tokensigner.Token, error) {
	s.lastReq = req
	if s.signErr != nil {
		return tokensigner.Token{}, s.signErr
	}
	s.seq++
	iat := s.now.UTC().Truncate(time.Second)
	exp := iat.Add(req.TTL)
	if !req.NotAfter.IsZero() && exp.After(req.NotAfter) {
		exp = req.NotAfter.UTC()
	}
	exp = exp.Truncate(time.Second)
	if !exp.After(iat) {
		return tokensigner.Token{}, tokensigner.ErrExpiryRequired
	}
	jti := fmt.Sprintf("tok_r4_%d", s.seq)
	return tokensigner.Token{
		Token:     "signed-jwt-" + jti,
		KID:       "k_kaname_1",
		JTI:       jti,
		IssuedAt:  iat,
		ExpiresAt: exp,
	}, nil
}

type stubWorkloadClaims struct {
	accountID string
	err       error
	lastHook  service.TokenHookContext
}

func (s *stubWorkloadClaims) ClaimsForAssertionClient(
	_ context.Context,
	client domain.AssertionClient,
	hookCtx service.TokenHookContext,
) (map[string]any, service.ResolvedPrincipal, error) {
	s.lastHook = hookCtx
	if s.err != nil {
		return nil, service.ResolvedPrincipal{}, s.err
	}
	m := map[string]any{
		domain.ClaimPrincipalType: "service_account",
		domain.ClaimPrincipalID:   client.OwnerID,
		domain.ClaimSAKeyID:       client.ID,
		domain.ClaimAccountID:     s.accountID,
	}
	if hookCtx.Federation != nil {
		m[domain.ClaimFederationMode] = hookCtx.Federation.Mode
		m[domain.ClaimFederationProviderID] = hookCtx.Federation.ProviderID
		m[domain.ClaimFederationPolicyVersion] = hookCtx.Federation.PolicyVersion
		m[domain.ClaimFederationSourceKeyID] = hookCtx.Federation.SourceKeyID
	}
	return m, service.ResolvedPrincipal{Kind: service.PrincipalServiceAccount}, nil
}

func makeVerifiedFixture(now time.Time) workloadfed.VerifiedExchange {
	return workloadfed.VerifiedExchange{
		Outcome: clientassertion.OutcomeAccepted,
		Provider: workloadfed.ExternalIssuer{
			ID:                "extiss_1",
			AccountID:         "acc_1",
			Issuer:            "https://kubernetes.default.svc",
			Profile:           workloadfed.ProfileKubernetes,
			AssertionAudience: "urn:kaname:fed:v1:acc_1:extiss_1",
			State:             workloadfed.IssuerStateActive,
		},
		Policy: workloadfed.IssuerPolicy{
			ProviderID:               "extiss_1",
			Version:                  2,
			AccountID:                "acc_1",
			TrustMode:                workloadfed.TrustModeManagedPush,
			MaxAccessTokenTTLSeconds: 300,
		},
		Snapshot: workloadfed.KeysetSnapshot{
			ProviderID:    "extiss_1",
			PolicyVersion: 2,
			Generation:    4,
		},
		Key: workloadfed.IssuerKey{
			ID:               "extkey_1",
			ProviderID:       "extiss_1",
			KID:              "k1",
			ThumbprintSHA256: "thumb_1",
			Algorithm:        "RS256",
		},
		Binding: workloadfed.SubjectBinding{
			CredentialID:  "saoc_1",
			ProviderID:    "extiss_1",
			PolicyVersion: 2,
			AccountID:     "acc_1",
			SvaID:         "sva_1",
			Subject:       "system:serviceaccount:prod:api",
		},
		DeclaredAudiences: []string{"https://api.kacho.example", "https://registry.kacho.example"},
		SubjectIAT:        now.Add(-2 * time.Minute),
		SubjectEXP:        now.Add(10 * time.Minute),
		ExternalJTI:       "ext-jti-1",
		NotAfter:          now.Add(90 * time.Second),
		EffectiveMaxTTL:   5 * time.Minute,
	}
}

func TestWorkloadExchange_ClampingOriginClaimsDistinctJTIAndAuditConfirm(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	verifier := &stubWorkloadVerifier{res: makeVerifiedFixture(now)}
	signer := &stubWorkloadSigner{now: now, issuer: "https://id.kacho.example"}
	claims := &stubWorkloadClaims{accountID: "acc_1"}
	confirmer := &stubWorkloadConfirmer{}

	uc, err := client_token.NewWorkloadExchange(client_token.WorkloadExchangeConfig{
		AllowedAudiences: []string{"https://api.kacho.example", "https://registry.kacho.example"},
		TokenTTL:         15 * time.Minute, // must be capped by 5m AND clamped by 90s NotAfter
		Clock:            func() time.Time { return now },
	}, verifier, signer, claims, confirmer)
	require.NoError(t, err)

	out1, outcome1, _, err := uc.Exchange(context.Background(), client_token.WorkloadExchangeInput{
		SubjectToken:      "raw.external.jwt",
		RequestedAudience: "https://api.kacho.example",
	})
	require.NoError(t, err)
	require.Equal(t, clientassertion.OutcomeAccepted, outcome1)
	require.Equal(t, workloadfed.TokenTypeAccessToken, out1.IssuedTokenType)
	require.Equal(t, "Bearer", out1.TokenType)
	require.Equal(t, 90, out1.ExpiresIn, "exp must be clamped strictly to earliest NotAfter (90s)")
	require.Equal(t, []string{"https://api.kacho.example"}, signer.lastReq.Audience)
	require.Equal(t, workloadfed.ModeR4ProviderRef, signer.lastReq.Claims[domain.ClaimFederationMode])
	require.Equal(t, "extiss_1", signer.lastReq.Claims[domain.ClaimFederationProviderID])
	require.Equal(t, int64(2), signer.lastReq.Claims[domain.ClaimFederationPolicyVersion])
	require.Equal(t, "extkey_1", signer.lastReq.Claims[domain.ClaimFederationSourceKeyID])
	_, hasGroups := signer.lastReq.Claims["groups"]
	_, hasScope := signer.lastReq.Claims["scope"]
	require.False(t, hasGroups, "external groups must never enter issued claims")
	require.False(t, hasScope, "external scope must never enter issued claims")

	// Repeatable presentation mints a distinct internal JTI and confirms each exchange.
	out2, outcome2, _, err := uc.Exchange(context.Background(), client_token.WorkloadExchangeInput{
		SubjectToken:      "raw.external.jwt",
		RequestedAudience: "https://api.kacho.example",
	})
	require.NoError(t, err)
	require.Equal(t, clientassertion.OutcomeAccepted, outcome2)
	require.NotEqual(t, out1.AccessToken, out2.AccessToken)
	require.Len(t, confirmer.reqs, 2)
	require.NotEqual(t, confirmer.reqs[0].MintedJTI, confirmer.reqs[1].MintedJTI)
	require.Equal(t, workloadfed.HashSubject("extiss_1", "system:serviceaccount:prod:api"), confirmer.reqs[0].SubjectHash)
	require.Equal(t, "acc_1", confirmer.reqs[0].AccountID)
}

func TestWorkloadExchange_TargetAudienceNarrowing(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	signer := &stubWorkloadSigner{now: now, issuer: "https://id.kacho.example"}
	claims := &stubWorkloadClaims{accountID: "acc_1"}
	confirmer := &stubWorkloadConfirmer{}

	t.Run("multiple declared audiences without explicit audience returns OutcomeTargetAmbiguous", func(t *testing.T) {
		uc, err := client_token.NewWorkloadExchange(client_token.WorkloadExchangeConfig{
			AllowedAudiences: []string{"https://api.kacho.example", "https://registry.kacho.example", "https://other.kacho.example"},
			TokenTTL:         5 * time.Minute,
			Clock:            func() time.Time { return now },
		}, &stubWorkloadVerifier{res: makeVerifiedFixture(now)}, signer, claims, confirmer)
		require.NoError(t, err)

		out, outcome, _, err := uc.Exchange(context.Background(), client_token.WorkloadExchangeInput{
			SubjectToken: "raw.external.jwt",
		})
		require.Error(t, err)
		require.Equal(t, clientassertion.OutcomeTargetAmbiguous, outcome)
		require.Empty(t, out.AccessToken)
	})

	t.Run("requested audience in landing but outside declared returns OutcomeTargetAmbiguous", func(t *testing.T) {
		uc, err := client_token.NewWorkloadExchange(client_token.WorkloadExchangeConfig{
			AllowedAudiences: []string{"https://api.kacho.example", "https://registry.kacho.example", "https://other.kacho.example"},
			TokenTTL:         5 * time.Minute,
			Clock:            func() time.Time { return now },
		}, &stubWorkloadVerifier{res: makeVerifiedFixture(now)}, signer, claims, confirmer)
		require.NoError(t, err)

		out, outcome, _, err := uc.Exchange(context.Background(), client_token.WorkloadExchangeInput{
			SubjectToken:      "raw.external.jwt",
			RequestedAudience: "https://other.kacho.example",
		})
		require.Error(t, err)
		require.Equal(t, clientassertion.OutcomeTargetAmbiguous, outcome)
		require.Empty(t, out.AccessToken)
	})

	t.Run("singleton effective set succeeds when audience omitted", func(t *testing.T) {
		fix := makeVerifiedFixture(now)
		fix.DeclaredAudiences = []string{"https://api.kacho.example"}
		uc, err := client_token.NewWorkloadExchange(client_token.WorkloadExchangeConfig{
			AllowedAudiences: []string{"https://api.kacho.example", "https://registry.kacho.example"},
			TokenTTL:         5 * time.Minute,
			Clock:            func() time.Time { return now },
		}, &stubWorkloadVerifier{res: fix}, signer, claims, confirmer)
		require.NoError(t, err)

		out, outcome, _, err := uc.Exchange(context.Background(), client_token.WorkloadExchangeInput{
			SubjectToken: "raw.external.jwt",
		})
		require.NoError(t, err)
		require.Equal(t, clientassertion.OutcomeAccepted, outcome)
		require.NotEmpty(t, out.AccessToken)
		require.Equal(t, []string{"https://api.kacho.example"}, signer.lastReq.Audience)
	})
}

func TestWorkloadExchange_ConfirmAndAuditFailureWithholdsToken(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)

	cases := []struct {
		name        string
		confirmErr  error
		wantOutcome clientassertion.Outcome
	}{
		{"audit_outbox_db_error_is_our_side_503", errors.New("pg primary write failed"), clientassertion.OutcomeIssuanceFailed},
		{"concurrent_key_ban", workloadfed.ErrKeyMaterialRevoked, clientassertion.OutcomeKeyRevoked},
		{"concurrent_binding_or_sa_revoke", workloadfed.ErrChainInactive, clientassertion.OutcomeOwnerNotActive},
		{"concurrent_snapshot_stale", workloadfed.ErrSnapshotStale, clientassertion.OutcomeSnapshotStale},
		{"concurrent_fence", workloadfed.ErrReassignmentFenced, clientassertion.OutcomeReassignmentFenced},
		{"deadline_elapsed_at_primary", workloadfed.ErrExchangeExpired, clientassertion.OutcomeExpired},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			uc, err := client_token.NewWorkloadExchange(client_token.WorkloadExchangeConfig{
				AllowedAudiences: []string{"https://api.kacho.example"},
				TokenTTL:         5 * time.Minute,
				Clock:            func() time.Time { return now },
			}, &stubWorkloadVerifier{res: makeVerifiedFixture(now)},
				&stubWorkloadSigner{now: now, issuer: "https://id.kacho.example"},
				&stubWorkloadClaims{accountID: "acc_1"},
				&stubWorkloadConfirmer{err: tc.confirmErr})
			require.NoError(t, err)

			out, outcome, _, err := uc.Exchange(context.Background(), client_token.WorkloadExchangeInput{
				SubjectToken:      "raw.external.jwt",
				RequestedAudience: "https://api.kacho.example",
			})
			require.Error(t, err)
			require.Equal(t, tc.wantOutcome, outcome)
			require.Empty(t, out.AccessToken, "signed JWT MUST NOT be released when confirmation or audit fails")
		})
	}
}
