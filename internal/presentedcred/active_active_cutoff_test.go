// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package presentedcred_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/presentedcred"
)

func TestKAN_REV_04_ActiveActiveCutoffRevocationAcrossReaders(t *testing.T) {
	const clientID = "utk-test-client"
	for _, tc := range []struct {
		name        string
		cutoffKey   string
		cutoffDelta time.Duration
		unavailable bool
		refused     bool
	}{
		{name: "subject cutoff equals iat", cutoffKey: testSubject, refused: true},
		{name: "subject cutoff follows iat", cutoffKey: testSubject, cutoffDelta: time.Microsecond, refused: true},
		{name: "client cutoff equals iat", cutoffKey: clientID, refused: true},
		{name: "token issued after cutoff", cutoffKey: testSubject, cutoffDelta: -time.Second},
		{name: "cutoff lookup unavailable", unavailable: true, refused: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			warm := newStand(t)
			cold := newStand(t, func(cfg *presentedcred.Config, _ *stand) {
				cfg.Keys = warm.keys
				cfg.Revocations = warm.revs
			})
			warm.revs.families = map[string]bool{testJTI: false}
			token := goodMint(warm.key, warm.now)
			if tc.cutoffKey == clientID {
				token.claims[domain.ClaimUserOAuthClientID] = clientID
			}
			raw := token.sign(t)

			p, present, err := warm.present(t, raw)
			if err != nil || !present || p.ID != testSubject {
				t.Fatalf("initial presentation: principal=%v, present=%v, err=%v", p, present, err)
			}
			if tc.unavailable {
				warm.revs.err = errors.New("cutoff lookup unavailable")
			} else {
				warm.revs.revoke(tc.cutoffKey, warm.now.Add(tc.cutoffDelta))
			}

			// The family is still live. Neither reader advances its clock or
			// receives a local notification before the next presentation.
			for _, replica := range []struct {
				name  string
				stand *stand
			}{{"warm", warm}, {"cold", cold}} {
				t.Run(replica.name, func(t *testing.T) {
					p, present, err := replica.stand.present(t, raw)
					switch {
					case !tc.refused:
						if err != nil || !present || p.ID != testSubject {
							t.Fatalf("newer token: principal=%v, present=%v, err=%v", p, present, err)
						}
					case err == nil || present:
						t.Fatalf("presentation must be refused: principal=%v, present=%v, err=%v", p, present, err)
					default:
						assertSingleRefusal(t, err)
					}
					stats := replica.stand.reader.Stats()
					if (stats.Unavailable == 1) != tc.unavailable || stats.Unavailable > 1 {
						t.Fatalf("availability outcome: %+v", stats)
					}
				})
			}
		})
	}
}

// notifyingRevocations delivers the watcher event after the authority has
// taken its snapshot, before it returns that result to the reader.
type notifyingRevocations struct {
	*stubRevocations
	afterRead func()
}

func (r notifyingRevocations) RevokedBefore(ctx context.Context, subject string) (time.Time, bool, error) {
	cutoff, found, err := r.stubRevocations.RevokedBefore(ctx, subject)
	if subject == testSubject {
		r.afterRead()
	}
	return cutoff, found, err
}

func TestKAN_REV_04_WatcherOverlapsAuthorityRead(t *testing.T) {
	for _, tc := range []struct {
		name                string
		initial, subsequent string
		wantReads           int
		wantPresent         bool
		wantUnavailable     bool
	}{
		{name: "cutoff advances during check", subsequent: "revoked", wantReads: 2},
		{name: "authority unavailable on reread", subsequent: "error", wantReads: 2, wantUnavailable: true},
		{name: "event during both reads stays bounded", wantReads: 2, wantPresent: true},
		{name: "refusal is final", initial: "revoked", wantReads: 1},
		{name: "failure is final", initial: "error", wantReads: 1, wantUnavailable: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reads := 0
			s := newStand(t, func(cfg *presentedcred.Config, s *stand) {
				s.revs.families = map[string]bool{testJTI: false}
				setState := func(state string) {
					s.revs.mu.Lock()
					defer s.revs.mu.Unlock()
					s.revs.err, s.revs.before = nil, nil
					switch state {
					case "error":
						s.revs.err = errors.New("authority unavailable")
					case "revoked":
						s.revs.before = map[string]time.Time{testSubject: s.now}
					}
				}
				setState(tc.initial)
				cfg.Revocations = notifyingRevocations{s.revs, func() {
					reads++
					if reads > tc.wantReads {
						t.Fatal("too many authority reads")
					}
					setState(tc.subsequent)
					s.reader.InvalidateAll()
				}}
			})
			p, present, err := s.present(t, goodMint(s.key, s.now).sign(t))
			if reads != tc.wantReads || present != tc.wantPresent || (err == nil) != tc.wantPresent {
				t.Fatalf("reads=%d present=%t err=%v", reads, present, err)
			}
			if present {
				if p.ID != testSubject {
					t.Fatal("wrong principal")
				}
			} else {
				assertSingleRefusal(t, err)
			}
			if u := s.reader.Stats().Unavailable; (u == 1) != tc.wantUnavailable || u > 1 {
				t.Fatalf("unavailable count = %d", u)
			}
		})
	}
}
