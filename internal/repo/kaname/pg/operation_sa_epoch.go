// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"errors"

	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/jackc/pgx/v5"
)

// checkServiceAccountEpoch requires the caller to hold the pending operation,
// service account row and its policy epoch until the operation commits.
func checkServiceAccountEpoch(ctx context.Context, tx pgx.Tx, operationID, saID string) error {
	key := "service_account:" + saID
	var current bool
	err := tx.QueryRow(ctx, `SELECT true FROM ONLY kaname.operation_admissions a
     WHERE a.operation_id=$1 AND a.target_type='iam.serviceAccount' AND a.target_id=$2
       AND a.expected_sa_epoch = (kaname.authority_policy_epoch_read(ARRAY['*',$3::text]) -> $3::text)`,
		operationID, saID, key).Scan(&current)
	if errors.Is(err, pgx.ErrNoRows) {
		return iamerr.ErrFailedPrecondition
	}
	return err
}
