// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package humansession_test

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/humansession"
	"github.com/PRO-Robotech/kaname/internal/assurance"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/passwordverify"
	"github.com/PRO-Robotech/kaname/internal/testsupport/momentclock"
	"github.com/PRO-Robotech/kaname/internal/totpverify"
)

// Calls are synchronous. Count the actual comparisons as well as time. A slow
// password hash can otherwise hide an accidentally skipped TOTP comparison.
type factorTimingProbe struct {
	humansession.TOTPVerifier
	humansession.SetVerifier
	humansession.TimingEnvelope
	totp, sets, floors int
}

func (p *factorTimingProbe) Verify(v domain.LoginVerifier, last totpverify.LastAccepted, code string, at time.Time) totpverify.Result {
	p.totp++
	return p.TOTPVerifier.Verify(v, last, code, at)
}

func (p *factorTimingProbe) SetCandidate(ctx context.Context, v domain.LoginVerifier, code string) (passwordverify.SetCandidate, error) {
	p.sets++
	return p.SetVerifier.SetCandidate(ctx, v, code)
}

func (p *factorTimingProbe) Floor() time.Duration {
	p.floors++
	return p.TimingEnvelope.Floor()
}

// KANAME_FACTOR_TIMING=1 go test -count=1 -v -run '^TestF12_33_' ./internal/apps/kaname/api/humansession
// Use synthetic accounts, the real verifiers and a fixed logical clock. Only
// the measured wall clock advances. The opt-in run uses the same criterion as F3-31.
func TestF12_33_SecondFactorRefusals(t *testing.T) {
	measure := os.Getenv("KANAME_FACTOR_TIMING") == "1"
	const attempts = 1000
	limits := humansession.Limits{AddressAttempts: attempts, AddressWindow: time.Hour,
		SourceAttempts: attempts, SourceWindow: time.Hour}
	h := newSFHarnessWithLimits(t, limits)
	ctx := context.Background()
	const a, b, c = "active@example.invalid", "absent@example.invalid", "pending@example.invalid"
	const correct, wrong, source = "correct horse battery", "wrong", "203.0.113.7"
	session, secret, codes := h.enrolled(t, "usr-factor-a", a, correct)
	h.person(t, "usr-factor-b", b, correct, true)
	h.person(t, "usr-factor-c", c, correct, true)
	pending := h.freshSession(t, c, correct)
	_, err := h.enroll.Execute(ctx, humansession.EnrollInput{Bearer: pending.Bearer})
	require.NoError(t, err)

	probe := &factorTimingProbe{TOTPVerifier: h.totp, SetVerifier: h.verifier, TimingEnvelope: h.envelopePort}
	var ceiling time.Duration
	rounds := 1
	if measure {
		envelope, err := passwordverify.NewEnvelope(h.verifier, passwordverify.NopEnvelopeObserver{}, passwordverify.WallClockCostMeter)
		require.NoError(t, err)
		cfg := h.hasher.Declared()
		cal, err := envelope.Admit(ctx, domain.PasswordCostClass{Format: cfg.Format, Params: cfg.Params}, passwordverify.EnvelopeTriggerStartup)
		require.NoError(t, err)
		ceiling = timingFitnessCeiling(cal.Cost)
		require.NoError(t, timingCeilingFault(ceiling, cal.Cost))
		probe.TimingEnvelope = envelope
		rounds = timingLaneN
	}
	now := func() time.Time { return h.clock }
	login, err := humansession.NewLoginUseCase(humansession.LoginDeps{
		CutoffClock: momentclock.Func(now), Store: h.store, Users: fakeUsers{h.store}, Methods: fakeMethods{h.store},
		Verifier: h.verifier, Hasher: h.hasher, Limits: limits, TTL: ucTTL, Observer: h.obs, Now: now,
		Logger: slog.New(slog.DiscardHandler), Envelope: probe, TOTP: probe, Sets: probe,
	})
	require.NoError(t, err)
	t.Logf("samples per class=%d, address and source N=%d T=%s, floor=%s", rounds, attempts, limits.SourceWindow, probe.TimingEnvelope.Floor())
	repeat := probeTOTP(t, secret, h.step()-1)
	current := probeTOTP(t, secret, h.step())
	next := probeTOTP(t, secret, h.step()+1)
	bad := "000000"
	for i := 1; bad == current || bad == repeat || bad == next; i++ {
		bad = fmt.Sprintf("%06d", i)
	}
	totp := func(code string) *humansession.SecondFactorPresentation {
		return &humansession.SecondFactorPresentation{Method: assurance.MethodTOTP, Code: code}
	}
	backup := &humansession.SecondFactorPresentation{Method: assurance.MethodLookupSecret, Code: codes[0]}
	cases := []struct {
		email, password string
		factor          *humansession.SecondFactorPresentation
	}{
		{a, wrong, nil}, {a, wrong, totp(current)}, {a, correct, totp(bad)}, {a, correct, totp(repeat)},
		{"", "", totp(bad)}, {"", "", totp(repeat)},
		{b, wrong, totp(current)}, {c, wrong, totp(current)}, {a, wrong, backup}, {b, wrong, backup},
		{b, correct, totp(current)},
	}
	rows := make([]timingRow, len(cases))
	for i := range rows {
		rows[i].lane = &timingLane{name: fmt.Sprintf("F12-33.%02d", i+1)}
	}
	// Both step-up calls are much quicker than a login. Cycle every
	// nonzero stride so that neither always follows the other on a warm
	// CPU. Eleven is prime, so each cycle visits every class exactly once.
	require.Len(t, cases, 11)
	for round := 0; round < rounds; round++ {
		stride := 1 + round%(len(cases)-1)
		for offset := range cases {
			i := (offset*stride + round) % len(cases)
			tc, lane := cases[i], rows[i].lane
			probe.totp, probe.sets, probe.floors = 0, 0, 0
			start := time.Now()
			if tc.email == "" {
				_, err = h.stepUp.Execute(ctx, humansession.StepUpInput{
					Bearer: session.Bearer, Method: assurance.MethodTOTP, Code: tc.factor.Code, Source: source,
				})
			} else {
				_, err = login.Execute(ctx, humansession.LoginInput{
					Email: tc.email, Password: tc.password, Source: source, SecondFactor: tc.factor,
				})
			}
			lane.samples = append(lane.samples, time.Since(start))
			require.ErrorIs(t, err, humansession.ErrAuthenticationFailed, lane.name)
			if tc.email == "" {
				continue
			}
			require.Equal(t, 1, probe.floors, lane.name)
			if tc.factor != nil && tc.factor.Method == assurance.MethodTOTP {
				require.Equal(t, 1, probe.totp, lane.name)
			}
			if tc.factor == backup {
				require.Equal(t, 1, probe.sets, lane.name)
			}
		}
	}
	if !measure {
		return
	}
	for i := range rows {
		r := &rows[i]
		r.median, r.iqr = r.lane.stats()
		t.Logf("%s median=%s IQR=%s", r.lane.name, r.median, r.iqr)
	}
	if reason, unfit := timingUnfitLane(rows, ceiling); unfit {
		t.Fatal(reason)
	}
	for _, pair := range [][2]int{{1, 2}, {1, 3}, {2, 3}, {5, 6}, {2, 7}, {2, 8}, {7, 8}, {9, 10}, {7, 11}} {
		failures, lines := timingPairFailures([]timingRow{rows[pair[0]-1], rows[pair[1]-1]})
		t.Log(lines)
		if len(failures) != 0 {
			t.Error(failures)
		}
	}
}
