// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"errors"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/jackc/pgx/v5"
)

// OperationCommitEvidence reads the durable create witness on primary.
// A pending project update/delete has no commit and no proposed target. The
// reconciler holds the operation lock for the whole decision. A worker
// cannot attach a late result while this operation is being recovered.
func (r *Repository) OperationCommitEvidence(ctx context.Context, op operations.Operation) (admitted, committed bool, err error) {
	err = r.master.QueryRow(ctx, `SELECT a.proposed AND NOT a.mirror AND a.write_proof IS NULL
    AND a.target_generation IS NOT NULL AND a.issued_at=o.created_at
    AND a.metadata_type=o.metadata_type AND a.metadata_type=$2
    AND o.metadata_data IS NOT DISTINCT FROM $3::bytea
    AND a.principal_type=o.principal_type AND a.principal_type=$4
    AND a.principal_id=o.principal_id AND a.principal_id=$5
    FROM ONLY kaname.operation_admissions a
    JOIN ONLY kaname.operations o ON a.operation_id=o.id
    WHERE a.operation_id=$1`, op.ID, op.Metadata.GetTypeUrl(), op.Metadata.GetValue(), op.Principal.Type, op.Principal.ID).Scan(&committed)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, false, nil
	}
	if err != nil {
		return false, false, mapErr(err, "Operation.CommitEvidence", op.ID)
	}
	return true, committed, nil
}
