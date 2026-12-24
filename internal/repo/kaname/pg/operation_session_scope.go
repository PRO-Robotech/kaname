// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"

	"github.com/PRO-Robotech/kaname/internal/domain"
)

// OperationSession checks the binding on primary for every decision. The
// caller supplies only verified identifiers, never a requested tenant. If a
// credential and session were both presented they must lead to the same row.
func (r *HumanSessionRepo) OperationSession(ctx context.Context, user domain.UserID, session domain.HumanSessionID, credential string) (domain.HumanSessionID, domain.OperationScope, bool, error) {
	return operationSessionQ(ctx, r.pool, user, session, credential)
}

// ActiveReadSessions is for shared, authenticated reads that have no
// tenant target of their own. Account recovery must keep its separate
// session reader so that suspension cannot lock out the recovery path.
type ActiveReadSessions struct{ sessions *HumanSessionRepo }

func (r *HumanSessionRepo) ActiveReadSessions() ActiveReadSessions {
	return ActiveReadSessions{sessions: r}
}

func (r ActiveReadSessions) PersonalTokenLogin(ctx context.Context, user domain.UserID, jti string) (bool, bool, error) {
	return r.sessions.PersonalTokenLogin(ctx, user, jti)
}

func (r ActiveReadSessions) OperationSession(ctx context.Context, user domain.UserID, session domain.HumanSessionID, credential string) (domain.HumanSessionID, domain.OperationScope, bool, error) {
	if r.sessions == nil || r.sessions.pool == nil {
		return "", domain.OperationScope{}, false, nil
	}
	return scopedOperationSession(ctx, r.sessions.pool, user, session, credential, true)
}

// OperationSession reads the binding on the same snapshot as the public rows.
func (r *publicReader) OperationSession(ctx context.Context, user domain.UserID, session domain.HumanSessionID, credential string) (domain.HumanSessionID, domain.OperationScope, bool, error) {
	return operationSessionQ(ctx, r.tx, user, session, credential)
}

func operationSessionQ(ctx context.Context, q rowQuerier, user domain.UserID, session domain.HumanSessionID, credential string) (domain.HumanSessionID, domain.OperationScope, bool, error) {
	return scopedOperationSession(ctx, q, user, session, credential, false)
}

func scopedOperationSession(ctx context.Context, q rowQuerier, user domain.UserID, session domain.HumanSessionID, credential string, requireActive bool) (domain.HumanSessionID, domain.OperationScope, bool, error) {
	var empty domain.OperationScope
	if user == "" || (session == "" && credential == "") {
		return "", empty, false, nil
	}
	var family string
	if credential != "" {
		issued, found, err := issuanceOf(ctx, q, credential)
		if err != nil || !found || !issued.current || issued.familyRevoked || issued.familyID == "" {
			return "", empty, false, err
		}
		family = issued.familyID
	}
	var id, kind, account string
	const sessionSQL = `SELECT session_id,scope_mode,coalesce(account_id,'')
 FROM kaname.operation_live_session($1,nullif($2,''),nullif($3,'')) s`
	query := sessionSQL
	if requireActive {
		query += ` WHERE s.scope_mode='global' OR EXISTS (
    SELECT FROM kaname.active_account_ids a WHERE a.account_id=s.account_id)`
	}
	err := q.QueryRow(ctx, query, string(user), string(session), family).Scan(&id, &kind, &account)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", empty, false, nil
	}
	if err != nil {
		return "", empty, false, mapErr(err, "HumanSession.OperationSession", "")
	}
	scope := domain.OperationScope{Global: kind == "global", AccountID: domain.AccountID(account)}
	if id == "" || (kind != "account" && kind != "global") || !scope.Valid() {
		return "", empty, false, nil
	}
	return domain.HumanSessionID(id), scope, true, nil
}
