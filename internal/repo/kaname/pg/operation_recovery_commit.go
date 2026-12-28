// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// ErrOperationRecoveryCommitUnconfirmed means the selected recovery
// transaction may have committed and its exact transition could not be read.
var ErrOperationRecoveryCommitUnconfirmed = errors.New("operation recovery commit unconfirmed")

// Capture the row version written by recovery, and the admission version
// if one exists. A row version binds the attempt, generations and result
// without copying payloads (or trusting a terminal with the same values).
// Only an approved physical handoff can continue the same tuple history.
// A resumed revocation can write its terminal in a savepoint, so its tuple's
// xmin can differ from the top-level transaction ID whose COMMIT we check.
const operationRecoveryCommitEvidence = `
SELECT coalesce($2::text,pg_catalog.pg_current_xact_id_if_assigned()::text,''),
       ROW(p.operation_instance,p.operation_epoch,p.operation_attachment)::text,
       ROW(o.tableoid,o.xmin,o.ctid,a.tableoid,a.xmin,a.ctid)::text,
       ROW(p.operation_timeline,EXTRACT(EPOCH FROM pg_catalog.pg_postmaster_start_time()))::text, p.generation::text,
       CASE WHEN $2::text IS NULL THEN '' ELSE coalesce(
         (SELECT previous_writer FROM kaname.operation_execution_instance),'') END
FROM ONLY kaname.operations o
LEFT JOIN ONLY kaname.operation_admissions a ON a.operation_id=o.id
CROSS JOIN ONLY kaname.delivery_protocol p
WHERE o.id=$1 AND p.singleton AND NOT p.response_review_pending
  AND p.operation_approved_epoch=p.operation_epoch
  AND (p.operation_instance,p.operation_timeline)=(SELECT instance_id,primary_timeline FROM kaname.operation_execution_instance)
  AND ($2::text IS NULL OR pg_catalog.pg_xact_status($2::text::xid8)='committed')
FOR SHARE OF p SKIP LOCKED`

func (r *OperationRepo) confirmOperationRecoveryCommit(ctx context.Context, conn *pgxpool.Conn, id string, expected operationCommitWitness, cause error) error {
	check, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	// Discard the original backend before acquiring another one, including
	// when the pool has just one slot or the driver left the backend idle.
	_ = conn.Hijack().Close(check)
	if expected.xid != "" {
		actual, err := scanOperationCommitWitness(r.pool.QueryRow(check, operationRecoveryCommitEvidence, id, expected.xid))
		if err == nil && actual.confirms(expected) {
			return nil
		}
	}
	return errors.Join(ErrOperationRecoveryCommitUnconfirmed, cause)
}
