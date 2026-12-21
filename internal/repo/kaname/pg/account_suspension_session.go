// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"time"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/jackc/pgx/v5"
)

// AccountSuspensionFactorCurrent checks only the operator's session and TOTP.
// The caller supplies the decision time read from the primary after acquiring
// the write barriers. The account grant must be decided separately in this tx.
func AccountSuspensionFactorCurrent(ctx context.Context, tx pgx.Tx, operator domain.UserID, session domain.HumanSessionID, at time.Time) (bool, error) {
	if operator == "" || session == "" || at.IsZero() {
		return false, nil
	}
	const q = `SELECT EXISTS (
 SELECT 1 FROM kaname.human_sessions s
 JOIN kaname.users u ON u.id=s.user_id
 WHERE s.id=$1 AND s.user_id=$2
   AND s.ended_at IS NULL AND s.expires_at > $3
   AND u.invite_status=$4
   AND s.second_factor_verified_at >= s.authenticated_at
   AND s.second_factor_verified_at BETWEEN $3::timestamptz - interval '300 seconds' AND $3
   AND NOT ` + sessionCutOffBySubjectSQL + `
   AND EXISTS (SELECT 1 FROM ` + loginMethodsTable + ` m
     WHERE m.user_id=s.user_id AND m.kind=$5 AND m.state='active')
 )`
	var current bool
	if err := tx.QueryRow(ctx, q, string(session), string(operator), at, string(domain.InviteStatusActive), string(domain.LoginMethodTOTP)).Scan(&current); err != nil {
		return false, mapErr(err, "AccountSuspensionFactorCurrent", "")
	}
	return current, nil
}
