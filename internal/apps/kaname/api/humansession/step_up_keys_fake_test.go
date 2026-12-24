// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package humansession_test

// step_up_keys_fake_test.go — дублёр ветви ключа церемонии повышения
// (kaname#827) для проб глаголов второго фактора, чей предмет — не ключ:
// испытаний он не выдаёт, ключей не знает. Позванный — отвечает «нет»
// значением, а не отказом хранилища: проба, которой ветвь ключа понадобилась
// бы, увидела бы это отказом, а не успехом.

import (
	"bytes"
	"context"
	"log/slog"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_keys"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/humansession"
	"github.com/PRO-Robotech/kaname/internal/assurance"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/webauthnverify"
	"github.com/PRO-Robotech/kaname/internal/webauthnverify/webauthntest"
)

type noStepUpChallenges struct{}

func (noStepUpChallenges) IssueStepUpChallenge(context.Context, domain.StepUpChallenge) error {
	return nil
}

func (noStepUpChallenges) ConsumeStepUpChallenge(context.Context, domain.HumanSessionID, []byte, time.Time) (bool, error) {
	return false, nil
}

func (noStepUpChallenges) StepUpChallengeState(context.Context, domain.HumanSessionID, []byte, time.Time) (domain.StepUpChallengeState, error) {
	return domain.StepUpChallengeNotIssued, nil
}

func (noStepUpChallenges) KeyByCredentialID(context.Context, []byte) (domain.AccessKey, bool, error) {
	return domain.AccessKey{}, false, nil
}

func (noStepUpChallenges) CredentialIDsOf(context.Context, domain.UserID) ([][]byte, error) {
	return nil, nil
}

// sfKeys — ветвь ключа глаголов второго фактора проб: привязка с непустым
// перечнем происхождений (ключи включены), хранилище — дублёр выше.
func sfKeys() humansession.StepUpKeys {
	return humansession.StepUpKeys{
		Store: noStepUpChallenges{},
		Binding: webauthnverify.Binding{RPID: clkRPID, Origins: []string{clkOrigin},
			Algorithms: []webauthnverify.Algorithm{webauthnverify.AlgES256}},
		ChallengeTTL: access_keys.ChallengeTTL, UserVerification: access_keys.UserVerificationAssertion,
	}
}

type issuedStepUpChallenge struct {
	noStepUpChallenges
	key       domain.AccessKey
	challenge domain.StepUpChallenge
}

func (s *issuedStepUpChallenge) ConsumeStepUpChallenge(_ context.Context, session domain.HumanSessionID, challenge []byte, now time.Time) (bool, error) {
	if session != s.challenge.SessionID || !bytes.Equal(challenge, s.challenge.Challenge) || !now.Before(s.challenge.ExpiresAt) {
		return false, nil
	}
	s.challenge = domain.StepUpChallenge{}
	return true, nil
}

func (s *issuedStepUpChallenge) KeyByCredentialID(_ context.Context, id []byte) (domain.AccessKey, bool, error) {
	return s.key, bytes.Equal(id, s.key.CredentialID), nil
}

func TestStepUp_PreviouslyRegisteredAlgorithmMustStillBeAllowed(t *testing.T) {
	for _, policy := range []webauthnverify.Algorithm{webauthnverify.AlgES256, webauthnverify.AlgEdDSA} {
		t.Run(policy.Name(), func(t *testing.T) {
			h := newSFHarness(t)
			const email, password = "policy@example.invalid", "correct horse battery"
			user := h.person(t, "usr-policy", email, password, true)
			login := h.mustLogin(t, email, password)
			auth := webauthntest.New(t, webauthntest.AlgES256)
			key := domain.AccessKey{
				ID: "ak-policy", UserID: user.ID, CredentialID: auth.CredentialID(), PublicKey: auth.COSEPublicKey(t),
				Algorithm: auth.Algorithm(), UserHandle: bytes.Repeat([]byte{7}, 64),
			}
			h.store.accessKeyRows[key.ID] = user.ID
			raw := bytes.Repeat([]byte{9}, domain.AccessKeyChallengeBytes)
			keys := sfKeys()
			keys.Binding.Algorithms = []webauthnverify.Algorithm{policy}
			keys.Store = &issuedStepUpChallenge{key: key, challenge: domain.StepUpChallenge{
				Challenge: raw, SessionID: login.View.Session.ID, IssuedAt: h.clock, ExpiresAt: h.clock.Add(keys.ChallengeTTL),
			}}
			stepUp, err := humansession.NewStepUpUseCase(humansession.SecondFactorDeps{
				Store: h.store, Methods: fakeMethods{h.store}, TOTP: h.totp, Sets: h.verifier, SetHasher: h.hasher,
				Verifier: h.verifier, Limits: sfLimits(), Freshness: sfWindow, Domain: sfDomain, Keys: keys,
				Observer: h.obs, Now: func() time.Time { return h.clock }, Logger: slog.New(slog.DiscardHandler),
			})
			require.NoError(t, err)
			assertion := auth.Assert(t, webauthntest.AssertionOptions{Challenge: raw, Origin: clkOrigin, RPID: clkRPID, UserVerified: true})
			out, err := stepUp.Execute(context.Background(), humansession.StepUpInput{
				Bearer: login.Bearer, Method: assurance.MethodWebAuthn, Source: "203.0.113.7",
				Assertion: &humansession.AssertionPresentation{
					CredentialID: assertion.CredentialID, ClientDataJSON: assertion.ClientDataJSON,
					AuthenticatorData: assertion.AuthenticatorData, Signature: assertion.Signature, UserHandle: key.UserHandle,
				},
			})
			if policy == webauthnverify.AlgES256 {
				require.NoError(t, err)
				require.Contains(t, out.View.Session.PresentedMethods, assurance.MethodWebAuthn.String())
			} else {
				require.ErrorIs(t, err, humansession.ErrAuthenticationFailed)
				require.Empty(t, out.Bearer.CookieValue())
			}
		})
	}
}
