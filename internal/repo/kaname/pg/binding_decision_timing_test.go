// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"errors"
	"testing"

	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/jackc/pgx/v5"
)

func TestBindingDecisionLoginDigest(t *testing.T) {
	const login = "synthetic_runtime"
	for _, tc := range []struct {
		name, startup, session, want string
	}{
		{"same login", login, login, kaname.BindingEvidenceDigest("login", login)},
		{"different login", "synthetic_owner", login, ""},
		{"missing server login", login, "", ""},
		{"both missing", "", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := bindingDecisionLoginDigest(tc.startup, tc.session); got != tc.want {
				t.Fatalf("login evidence mismatch: got=%q want=%q", got, tc.want)
			}
		})
	}
}

func TestBindingDecisionEndIgnoresUnconfirmedTermination(t *testing.T) {
	for _, err := range []error{pgx.ErrTxClosed, pgx.ErrTxCommitRollback, errors.New("lost acknowledgement")} {
		t.Run(err.Error(), func(t *testing.T) {
			start := kaname.BindingClockNS()
			timing := kaname.BindingDecisionTiming{SendNS: start}
			confirmBindingDecisionEnd(&timing, &err, nil)
			if timing.Commit || timing.Rollback || timing.EndNS != 0 {
				t.Fatalf("unconfirmed termination recorded as acknowledgement: %+v", timing)
			}
			endBindingDecisionTiming(&timing)
			if timing.Commit || timing.Rollback || timing.EndNS < start {
				t.Fatalf("unconfirmed termination lost its final mark: %+v", timing)
			}
		})
	}
}
