// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"errors"
	"time"

	"github.com/PRO-Robotech/corelib/operations"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/jackc/pgx/v5"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/types/known/anypb"
)

// ConfirmCancellation settles the terminal race under the same operation
// and protocol locks as the execution result checks.
func (e *operationExecution) ConfirmCancellation(ctx context.Context, op operations.Operation) error {
	authority := e.authority.Load()
	if authority == nil || op.ID == "" || op.ID != e.id || op.Metadata.GetTypeUrl() == "" {
		return kaname.ErrSourceUnconfirmed
	}
	var meta anypb.Any
	err := e.owner.pool.QueryRow(ctx, `WITH locked AS MATERIALIZED (
		SELECT created_at,principal_type,principal_id,metadata_type,metadata_data,
		       done,error_code,error_message,error_details,response_type,response_data,
		       execution_token,execution_started_at,execution_due_at,execution_effect,
		       execution_review,execution_instance,execution_epoch
		FROM ONLY kaname.operations WHERE id=$1 FOR NO KEY UPDATE
	)
	SELECT o.metadata_type,o.metadata_data
	FROM locked o CROSS JOIN ONLY kaname.delivery_protocol p
	WHERE o.execution_token=$2 AND (o.execution_instance,o.execution_epoch)=($3::uuid,$4::uuid)
	  AND o.execution_started_at IS NOT NULL AND o.execution_due_at IS NOT NULL
	  AND o.execution_effect IS NULL AND o.execution_review IS NULL
	  AND o.created_at=$5 AND o.principal_type=$6 AND o.principal_id=$7 AND o.metadata_type=$8
	  AND o.done AND o.error_code=$9 AND o.error_message='operation cancelled' AND o.error_details IS NULL
	  AND o.response_type IS NULL AND o.response_data IS NULL
	  AND p.singleton AND NOT p.response_review_pending
	  AND (p.operation_instance,p.operation_timeline)=(SELECT instance_id,primary_timeline FROM kaname.operation_execution_instance)
	  AND (p.operation_instance,p.operation_epoch)=(o.execution_instance,o.execution_epoch)
	FOR SHARE OF p SKIP LOCKED`, op.ID, e.token, authority.instance, authority.epoch,
		op.CreatedAt.Truncate(time.Microsecond), op.Principal.Type, op.Principal.ID, op.Metadata.TypeUrl, int32(codes.Canceled)).
		Scan(&meta.TypeUrl, &meta.Value)
	if errors.Is(err, pgx.ErrNoRows) {
		return kaname.ErrSourceUnconfirmed
	}
	if err != nil {
		return err
	}
	if !sameOperationPayload(op.Metadata, &meta) {
		return kaname.ErrSourceUnconfirmed
	}
	return nil
}
