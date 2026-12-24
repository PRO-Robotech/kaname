// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"errors"

	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// These are verified references from admission. No bearer, public command
// field or new login can substitute for the original session at execution.
// Standing credentials have no human session and retain their own policy.
type operationExecutionLogin struct {
	session  string
	issuance string
	resource bool
	standing string
}

func (l operationExecutionLogin) hold(ctx context.Context, tx pgx.Tx, op, person, account string) error {
	if l.session == "" {
		return nil
	}
	var held bool
	err := tx.QueryRow(ctx, `SELECT kaname.operation_hold_login($1,$2,$3,$4,$5)`,
		op, person, l.session, l.issuance, account).Scan(&held)
	var pgerr *pgconn.PgError
	if errors.As(err, &pgerr) && pgerr.Code == "55P03" {
		return errors.Join(kaname.ErrAuthorityClassificationChanged, err)
	}
	if err != nil {
		return unavailableOperationProof()
	}
	if !held {
		return authzguard.PermissionDenied()
	}
	return l.check(ctx, tx, op, person, account)
}

// A new READ COMMITTED statement sees a revocation that finished before
// the locks were acquired. Completion checks expiration again. The target
// may already have been deleted in this transaction, its owner is held.
func (l operationExecutionLogin) check(ctx context.Context, tx pgx.Tx, op, person, account string) error {
	if l.session == "" {
		return nil
	}
	var live bool
	err := tx.QueryRow(ctx, `SELECT EXISTS (
    SELECT FROM ONLY kaname.operation_admissions a
    WHERE a.operation_id=$1 AND a.principal_type='user' AND a.principal_id=$2 AND a.account_id=$5
      AND a.execution_login=kaname.operation_session_stamp($1,$2,$3,$4,$5))`,
		op, person, l.session, l.issuance, account).Scan(&live)
	if err != nil {
		return unavailableOperationProof()
	}
	if !live {
		return authzguard.PermissionDenied()
	}
	return nil
}
