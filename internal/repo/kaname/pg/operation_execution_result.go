// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"bytes"
	"context"
	"errors"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/service"
	"github.com/jackc/pgx/v5"
	rpcstatus "google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
)

// RecordResult commits the public receipt with its effect. The typed
// signed commands keep their original terminal writers. The finite issue
// command can only finalize an admitted issue of the corresponding kind.
func (e *operationExecution) RecordResult(ctx context.Context, target service.Tx, metadata, reply *anypb.Any) error {
	tx := operationEffectTransaction(target)
	authority := e.authority.Load()
	if tx == nil || authority == nil || reply == nil || reply.TypeUrl == "" {
		return kaname.ErrSourceUnconfirmed
	}
	if tx.Conn().Config().User != e.owner.pool.Config().ConnConfig.User {
		if metadata == nil {
			return kaname.ErrSourceUnconfirmed
		}
		var recorded bool
		err := tx.QueryRow(ctx, `SELECT kaname.record_operation_issuance_v1($1,$2,$3,$4,$5,$6,$7)`,
			e.id, e.token, reply.TypeUrl, reply.Value, metadata.Value, authority.instance, authority.epoch).Scan(&recorded)
		if err != nil {
			return err
		}
		if !recorded {
			return kaname.ErrSourceUnconfirmed
		}
		return nil
	}
	if err := e.RecordEffect(ctx, tx); err != nil {
		return err
	}
	var kind *string
	var body []byte
	if metadata != nil {
		kind, body = &metadata.TypeUrl, metadata.Value
	}
	tag, err := tx.Exec(ctx, `UPDATE ONLY kaname.operations
		SET done=true,modified_at=clock_timestamp(),response_type=$3,response_data=$4,
		    metadata_data=CASE WHEN $5::text IS NULL THEN metadata_data ELSE $6::bytea END
		WHERE id=$1 AND execution_token=$2 AND NOT done
		 AND execution_effect='applied' AND execution_review IS NULL
		 AND (execution_instance,execution_epoch)=($7::uuid,$8::uuid)
		 AND ($5::text IS NULL OR metadata_type=$5)
		 AND execution_due_at>clock_timestamp()`, e.id, e.token, reply.TypeUrl, reply.Value, kind, body, authority.instance, authority.epoch)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return kaname.ErrSourceUnconfirmed
	}
	return nil
}

// A successful return is evidence of the exact committed receipt. This
// primary read deliberately takes the operation lock. A lost COMMIT reply
// must be resolved before a caller can return any one-time material.
func (e *operationExecution) ConfirmResult(ctx context.Context, metadata, reply *anypb.Any) error {
	authority := e.authority.Load()
	if authority == nil || reply == nil || reply.TypeUrl == "" {
		return kaname.ErrSourceUnconfirmed
	}
	var stored anypb.Any
	var meta anypb.Any
	err := e.owner.pool.QueryRow(ctx, `WITH locked AS MATERIALIZED (
		  SELECT metadata_type,metadata_data,response_type,response_data,execution_token,done,error_code,
		         execution_effect,execution_review,execution_instance,execution_epoch
		  FROM ONLY kaname.operations WHERE id=$1 FOR NO KEY UPDATE
		)
		SELECT coalesce(o.metadata_type,''),o.metadata_data,o.response_type,o.response_data
		FROM locked o CROSS JOIN ONLY kaname.delivery_protocol p
		WHERE o.execution_token=$2 AND o.done AND o.error_code IS NULL
		  AND o.execution_effect='applied' AND o.execution_review IS NULL
		  AND (o.execution_instance,o.execution_epoch)=($4::uuid,$5::uuid)
		  AND o.response_type=$3 AND p.singleton AND NOT p.response_review_pending
		  AND (p.operation_instance,p.operation_timeline)=(SELECT instance_id,primary_timeline FROM kaname.operation_execution_instance)
		  AND (p.operation_instance,p.operation_epoch)=(o.execution_instance,o.execution_epoch)
		FOR SHARE OF p SKIP LOCKED`, e.id, e.token, reply.TypeUrl, authority.instance, authority.epoch).
		Scan(&meta.TypeUrl, &meta.Value, &stored.TypeUrl, &stored.Value)
	if errors.Is(err, pgx.ErrNoRows) {
		return kaname.ErrSourceUnconfirmed
	}
	if err != nil {
		return err
	}
	if (metadata != nil && !sameOperationPayload(metadata, &meta)) || !sameOperationPayload(reply, &stored) {
		return kaname.ErrSourceUnconfirmed
	}
	return nil
}

func sameOperationPayload(a, b *anypb.Any) bool {
	if a.TypeUrl != b.TypeUrl {
		return false
	}
	if bytes.Equal(a.Value, b.Value) {
		return true
	}
	// protobuf maps need not have the same wire ordering.
	left, lerr := a.UnmarshalNew()
	right, rerr := b.UnmarshalNew()
	return lerr == nil && rerr == nil && proto.Equal(left, right)
}

func (r *OperationRepo) currentExecution(ctx context.Context, id string) (*operationExecution, error) {
	attempt, bound := shared.OperationExecutionFromContext(ctx)
	if !bound {
		return nil, nil
	}
	e, ok := attempt.(*operationExecution)
	if !ok || e.owner != r || e.id != id {
		return nil, kaname.ErrSourceUnconfirmed
	}
	return e, nil
}

func (r *OperationRepo) MarkDoneWithMetadata(ctx context.Context, id string, metadata, reply *anypb.Any) error {
	e, err := r.currentExecution(ctx, id)
	if err != nil {
		return err
	}
	if e != nil {
		return e.ConfirmResult(ctx, metadata, reply)
	}
	return r.FullRepo.MarkDoneWithMetadata(ctx, id, metadata, reply)
}

func (r *OperationRepo) MarkDone(ctx context.Context, id string, reply *anypb.Any) error {
	e, err := r.currentExecution(ctx, id)
	if err != nil {
		return err
	}
	if e != nil {
		return e.ConfirmResult(ctx, nil, reply)
	}
	return r.FullRepo.MarkDone(ctx, id, reply)
}

func (r *OperationRepo) MarkError(ctx context.Context, id string, failure *rpcstatus.Status) error {
	e, err := r.currentExecution(ctx, id)
	if err != nil {
		return err
	}
	if e != nil {
		err := e.MarkError(ctx, id, failure)
		if errors.Is(err, operations.ErrAlreadyDone) && e.ConfirmFailure(ctx, failure) == nil {
			return nil
		}
		return err
	}
	return r.FullRepo.MarkError(ctx, id, failure)
}

var _ operations.MetadataFinalizer = (*OperationRepo)(nil)

func (e *operationExecution) RecordFailure(ctx context.Context, target service.Tx, cause *rpcstatus.Status) error {
	tx := operationEffectTransaction(target)
	authority := e.authority.Load()
	if tx == nil || authority == nil || cause == nil || cause.Code == 0 || len(cause.Details) != 0 {
		return kaname.ErrSourceUnconfirmed
	}
	if err := e.RecordEffect(ctx, tx); err != nil {
		return err
	}
	tag, err := tx.Exec(ctx, `UPDATE ONLY kaname.operations SET done=true,modified_at=clock_timestamp(),
		error_code=$3,error_message=$4
		WHERE id=$1 AND execution_token=$2 AND NOT done AND execution_effect='applied'
		      AND execution_review IS NULL AND execution_due_at>clock_timestamp()
		      AND (execution_instance,execution_epoch)=($5::uuid,$6::uuid)`, e.id, e.token, cause.Code, cause.Message, authority.instance, authority.epoch)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return kaname.ErrSourceUnconfirmed
	}
	return nil
}

func (e *operationExecution) ConfirmFailure(ctx context.Context, cause *rpcstatus.Status) error {
	return e.confirmFailure(ctx, cause, "applied")
}

// ConfirmRevocationFailure checks the terminal receipt of a combined Revoke
// whose cutoff committed and whose JTI was rolled back.
func (e *operationExecution) ConfirmRevocationFailure(ctx context.Context, cause *rpcstatus.Status) error {
	if cause.GetMessage() != partialRevocationMessage {
		return kaname.ErrSourceUnconfirmed
	}
	return e.confirmFailure(ctx, cause, "cutoff")
}

func (e *operationExecution) confirmFailure(ctx context.Context, cause *rpcstatus.Status, effect string) error {
	authority := e.authority.Load()
	if authority == nil || cause == nil || cause.Code == 0 || len(cause.Details) != 0 {
		return kaname.ErrSourceUnconfirmed
	}
	var ok bool
	err := e.owner.pool.QueryRow(ctx, `WITH locked AS MATERIALIZED (
		SELECT done,error_code,error_message,error_details,response_type,response_data,
		       execution_effect,execution_token,execution_review,execution_instance,execution_epoch
		FROM ONLY kaname.operations WHERE id=$1 FOR NO KEY UPDATE
	)
	SELECT EXISTS (SELECT FROM locked o CROSS JOIN ONLY kaname.delivery_protocol p
		WHERE o.done AND o.error_code=$3 AND o.error_message=$4 AND o.error_details IS NULL
		  AND o.response_type IS NULL AND o.response_data IS NULL AND o.execution_effect=$7
		  AND o.execution_token=$2 AND o.execution_review IS NULL
		  AND (o.execution_instance,o.execution_epoch)=($5::uuid,$6::uuid)
		  AND p.singleton AND NOT p.response_review_pending
		  AND (p.operation_instance,p.operation_timeline)=(SELECT instance_id,primary_timeline FROM kaname.operation_execution_instance)
		  AND (p.operation_instance,p.operation_epoch)=(o.execution_instance,o.execution_epoch)
		FOR SHARE OF p SKIP LOCKED)`,
		e.id, e.token, cause.Code, cause.Message, authority.instance, authority.epoch, effect).Scan(&ok)
	if err != nil {
		return err
	}
	if !ok {
		return kaname.ErrSourceUnconfirmed
	}
	return nil
}
