// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const operationCancelCommitTimeout = time.Second

const operationCancellationTerminal = `
  o.done AND o.error_code=1 AND o.error_message='operation cancelled' AND o.error_details IS NULL
  AND o.response_type IS NULL AND o.response_data IS NULL
  AND o.execution_due_at IS NOT NULL AND o.execution_review IS NULL AND o.execution_effect IS NULL`

// The UPDATE holds the operation row while this captures its new tuple.
// The fresh read must see the same cancellation and admission versions with
// the original session and scope on an approved primary.
// The full transaction ID also proves that this writer committed.
const operationCancelCommitEvidence = `
SELECT coalesce(@commit_xid::text,pg_catalog.pg_current_xact_id_if_assigned()::text,''),
       ROW(p.operation_instance,p.operation_epoch,p.operation_attachment)::text,
       ROW(o.tableoid,o.xmin,o.ctid,a.tableoid,a.xmin,a.ctid)::text,
       ROW(p.operation_timeline,EXTRACT(EPOCH FROM pg_catalog.pg_postmaster_start_time()))::text, p.generation::text,
       CASE WHEN @commit_xid::text IS NULL THEN '' ELSE coalesce(
         (SELECT previous_writer FROM kaname.operation_execution_instance),'') END
FROM ONLY kaname.operations o JOIN ONLY kaname.operation_admissions a ON a.operation_id=o.id
CROSS JOIN ONLY kaname.delivery_protocol p
WHERE ` + operationOwnerPredicate + `
  AND ` + operationCancellationTerminal + `
  AND p.singleton AND NOT p.response_review_pending AND p.operation_approved_epoch=p.operation_epoch
  AND (p.operation_instance,p.operation_timeline)=(SELECT instance_id,primary_timeline FROM kaname.operation_execution_instance)
  AND (p.operation_instance,p.operation_epoch)=(o.execution_instance,o.execution_epoch)
  AND (@commit_xid::text IS NULL OR pg_catalog.pg_xact_status(@commit_xid::text::xid8)='committed')
FOR SHARE OF p SKIP LOCKED`

func (r *operationOwnerReads) confirmOperationCancelCommit(ctx context.Context, conn *pgxpool.Conn, args pgx.NamedArgs, expected operationCommitWitness) bool {
	check, cancel := context.WithTimeout(ctx, operationCancelCommitTimeout)
	defer cancel()
	// Discard the original backend before the read even in a single-slot pool.
	_ = conn.Hijack().Close(check)
	if expected.xid == "" {
		return false
	}
	args["commit_xid"] = expected.xid
	actual, err := scanOperationCommitWitness(r.pool.QueryRow(check, operationCancelCommitEvidence, args))
	return err == nil && actual.confirms(expected)
}
