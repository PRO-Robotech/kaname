// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"

	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/jackc/pgx/v5"
)

// measureBindingDecisionRC observes the actual begin on the connection that
// finished discovery, including an RC retry within the same decision attempt.
func measureBindingDecisionRC(timing *kaname.BindingDecisionTiming, rr *pgx.Conn, begin func(context.Context, pgx.TxOptions) (pgx.Tx, error)) func(context.Context, pgx.TxOptions) (pgx.Tx, error) {
	rrPID := rr.PgConn().PID()
	return func(ctx context.Context, opts pgx.TxOptions) (pgx.Tx, error) {
		// Describe the last RC transaction of the attempt. A retry must not
		// inherit evidence from a previously rolled-back transaction.
		timing.SameBackend = false
		timing.LoginVerified = false
		timing.LoginSHA256 = ""
		timing.AuthorityStartNS = 0
		timing.AuthorityDoneNS = 0
		timing.Authority = false
		timing.Entry = ""
		timing.IdentitySHA256 = ""
		timing.PublicationVerified = false
		timing.RCStartNS = kaname.BindingClockNS()
		tx, err := begin(ctx, opts)
		if err == nil {
			rc := tx.Conn()
			timing.SameBackend = rc == rr && rrPID != 0 && rc.PgConn().PID() == rrPID
			timing.LoginSHA256 = bindingDecisionLoginDigest(rc.Config().User, rc.PgConn().ParameterStatus("session_authorization"))
			timing.LoginVerified = timing.LoginSHA256 != ""
		}
		return tx, err
	}
}

// PostgreSQL reports session_authorization on the connection. Cross-check it
// with the login used for startup and retain only the digest.
func bindingDecisionLoginDigest(startupUser, sessionUser string) string {
	if startupUser == "" || startupUser != sessionUser {
		return ""
	}
	return kaname.BindingEvidenceDigest("login", startupUser)
}

// Confirm the explicit RC termination before the surrounding cleanup defers.
func confirmBindingDecisionEnd(timing *kaname.BindingDecisionTiming, decisionErr *error, tx pgx.Tx) {
	ended := kaname.BindingClockNS()
	if *decisionErr == nil && !tx.Conn().IsClosed() && tx.Conn().PgConn().TxStatus() == 'I' {
		timing.EndNS = ended
		timing.Rollback = timing.CheckOnly
		timing.Commit = !timing.CheckOnly
	}
}

// For an unconfirmed attempt the final mark includes the existing cleanup.
func endBindingDecisionTiming(timing *kaname.BindingDecisionTiming) {
	if !timing.Rollback && !timing.Commit {
		timing.EndNS = kaname.BindingClockNS()
	}
}
