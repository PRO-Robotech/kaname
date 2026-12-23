// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"time"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/jackc/pgx/v5"
)

// Revalidate the original human login on the primary after acquiring the
// session and cutoff locks. A standing credential cannot name a session.
// Administrative state reads require a living login but no fresh step-up.
func accountAccessSessionCurrent(ctx context.Context, tx pgx.Tx, user domain.UserID, session domain.HumanSessionID, account domain.AccountID, at time.Time, stepUp bool) (bool, error) {
	if user == "" || session == "" || account == "" || at.IsZero() {
		return false, nil
	}
	const sql = `SELECT EXISTS (
		SELECT 1 FROM kaname.operation_live_session($1,$2,NULL) l
		JOIN ONLY kaname.human_sessions s ON s.id=l.session_id
		WHERE (l.scope_mode='global' OR (l.scope_mode='account' AND l.account_id=$3))
		  AND s.expires_at>$4 AND NOT ` + sessionCutOffBySubjectSQL + `) `
	var active bool
	if err := tx.QueryRow(ctx, sql, string(user), string(session), string(account), at).Scan(&active); err != nil {
		return false, mapErr(err, "AccountAccess.Session", "")
	}
	if !active || !stepUp {
		return active, nil
	}
	return AccountSuspensionFactorCurrent(ctx, tx, user, session, at)
}

// AccountSuspensionFactorCurrent is the shared primary decision for the
// step-up boundary checks and for commands. No verifier leaves the database.
func AccountSuspensionFactorCurrent(ctx context.Context, tx pgx.Tx, operator domain.UserID, session domain.HumanSessionID, at time.Time) (bool, error) {
	if operator == "" || session == "" || at.IsZero() {
		return false, nil
	}
	var ok bool
	err := tx.QueryRow(ctx, `SELECT kaname.account_access_factor_current($1,$2,$3)`, string(operator), string(session), at).Scan(&ok)
	if err != nil {
		return false, mapErr(err, "AccountSuspensionFactorCurrent", "")
	}
	return ok, nil
}
