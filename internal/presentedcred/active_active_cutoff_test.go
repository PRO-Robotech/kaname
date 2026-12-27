// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package presentedcred_test

import (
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
