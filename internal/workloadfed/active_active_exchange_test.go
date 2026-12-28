// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package workloadfed

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/PRO-Robotech/corelib/tokenpolicy"
	"github.com/PRO-Robotech/kaname/internal/clientassertion"
)

type sharedWorkloadPaceStub struct {
	used    map[string]bool
	err     error
	calls   int
	refunds int
}

const workloadPaceRetryAfter = 1500 * time.Millisecond

func (p *sharedWorkloadPaceStub) ReserveContext(_ context.Context, key string) (func(), time.Duration, bool, error) {
	p.calls++
	if p.err != nil {
		return nil, 0, false, p.err
	}
	if p.used[key] {
		return nil, workloadPaceRetryAfter, false, nil
	}
	p.used[key] = true
	return func() {
		delete(p.used, key)
		p.refunds++
	}, 0, true, nil
}

type countedExchangeStore struct {
	*stubExchangeStore
	lookups int
}

func (s *countedExchangeStore) ResolveExchangeCandidate(ctx context.Context, aud, kid string) (ExchangeCandidate, error) {
	s.lookups++
	return s.stubExchangeStore.ResolveExchangeCandidate(ctx, aud, kid)
}

func TestVerifier_SharedWorkloadExchangePace(t *testing.T) {
	t.Parallel()

	const (
		ownIssuer = "https://kaname.example"
		issuer    = "https://oidc.example"
		audience  = "https://kaname.example/r4/test"
		subject   = "system:serviceaccount:test:backend"
		other     = "system:serviceaccount:test:worker"
		kid       = "key"
	)
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	binding := ExchangeBindingResolution{
		Binding:       SubjectBinding{ProviderID: "provider", AccountID: "account"},
		Policy:        IssuerPolicy{AccountID: "account", TrustMode: TrustModePinned, AllowedAlgorithms: []string{tokenpolicy.AlgES256}},
		Snapshot:      KeysetSnapshot{Generation: 1},
		KeyInSnapshot: true,
		SAEnabled:     true,
	}
	store := &countedExchangeStore{stubExchangeStore: &stubExchangeStore{
		candidates: map[string]ExchangeCandidate{
			audience + "|" + kid: {
				Provider: ExternalIssuer{
					ID: "provider", AccountID: "account", Issuer: issuer, AssertionAudience: audience,
					Profile: ProfileKubernetes, State: IssuerStateActive,
				},
				Key: IssuerKey{ID: "key-id", Algorithm: tokenpolicy.AlgES256, PublicKeyPEM: encodePubPEM(t, &key.PublicKey)},
			},
		},
		bindings: map[string]ExchangeBindingResolution{
			"provider|" + subject: binding,
			"provider|" + other:   binding,
		},
	}}
	pace := &sharedWorkloadPaceStub{used: make(map[string]bool)}
	cfg := VerifierConfig{
		OwnIssuer: ownIssuer,
		Clock:     func() time.Time { return now },
		Store:     store,
		Pace:      pace,
	}
	first, err := NewVerifier(cfg)
	require.NoError(t, err)
	second, err := NewVerifier(cfg)
	require.NoError(t, err)

	signedToken := func(sub, id string) string {
		return signES256JWT(t, key, map[string]any{"kid": kid}, map[string]any{
			"iss": issuer, "aud": audience, "sub": sub, "jti": id,
			"iat": now.Add(-time.Second).Unix(), "exp": now.Add(time.Minute).Unix(),
		})
	}
	next := signedToken(subject, "second")
	requireOutcome := func(v *Verifier, raw string, outcome clientassertion.Outcome, wait time.Duration, lookups, refunds int) {
		t.Helper()

		reservations := pace.calls
		got, err := v.VerifySubjectToken(t.Context(), raw)
		if outcome == clientassertion.OutcomeAccepted {
			require.NoError(t, err)
		} else {
			require.Error(t, err)
		}
		require.Equal(t, outcome, got.Outcome)
		require.Equal(t, wait, got.RetryAfter)
		require.Equal(t, reservations+1, pace.calls, "each exchange reserves quota once")
		require.Equal(t, lookups, store.lookups)
		require.Equal(t, refunds, pace.refunds)
	}

	requireOutcome(first, signedToken(subject, "first"), clientassertion.OutcomeAccepted, 0, 1, 0)
	requireOutcome(second, next, clientassertion.OutcomeClientPaceExceeded, workloadPaceRetryAfter, 1, 0)
	requireOutcome(second, signedToken(other, "independent"), clientassertion.OutcomeAccepted, 0, 2, 0)

	pace.err = errors.New("test quota store unavailable")
	requireOutcome(second, next, clientassertion.OutcomeQuotaUnavailable, 0, 2, 0)
	pace.err = nil
	clear(pace.used)

	store.candErr = errors.New("test registry unavailable")
	requireOutcome(first, next, clientassertion.OutcomeRegistryUnavailable, 0, 3, 1)
	store.candErr = nil
	requireOutcome(second, next, clientassertion.OutcomeAccepted, 0, 4, 1)
}
