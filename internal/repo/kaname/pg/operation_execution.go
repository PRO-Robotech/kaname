// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"crypto/rand"
	"errors"
	"sync/atomic"
	"time"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/service"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	rpcstatus "google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
)

type operationExecutionAuthority struct {
	instance pgtype.UUID
	epoch    pgtype.UUID
}

// Each invocation has its own token and retains the authority that issued
// it, including across an ambiguous claim COMMIT and a reconnect.
type operationExecution struct {
	operations.Repo
	owner     *OperationRepo
	id        string
	token     pgtype.UUID
	authority atomic.Pointer[operationExecutionAuthority]
	timing    *kaname.BindingTiming
}

// ObserveBindingClaim attaches once before dispatch. A failed or lost
// claim response is not a confirmed starting time for this worker.
func (e *operationExecution) ObserveBindingClaim(t *kaname.BindingTiming) {
	e.timing = t
}

func (e *operationExecution) claimed() {
	if e.timing != nil {
		e.timing.ClaimNS = kaname.BindingClockNS()
	}
}

var _ shared.OperationExecutor = (*OperationRepo)(nil)

// Cancel is the internal port. Public calls also require the owner and
// scope checks in CancelOwned. Re-read creation evidence in a fresh
// snapshot after any wait for the creation trigger's operation lock.
func (r *OperationRepo) Cancel(ctx context.Context, id string) error {
	tx, err := r.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	var found bool
	err = tx.QueryRow(ctx, `SELECT true FROM ONLY kaname.operations WHERE id=$1 FOR NO KEY UPDATE`, id).Scan(&found)
	if errors.Is(err, pgx.ErrNoRows) {
		return operations.ErrNotFound
	}
	if err != nil {
		return err
	}
	tag, err := tx.Exec(ctx, `
    UPDATE ONLY kaname.operations o
    SET done=true,modified_at=clock_timestamp(),error_code=1,error_message='operation cancelled'
    WHERE o.id=$1 AND NOT done AND execution_due_at IS NOT NULL
      AND execution_review IS NULL AND execution_effect IS NULL
      AND EXISTS (SELECT FROM ONLY kaname.delivery_protocol p
                  WHERE p.singleton AND NOT p.response_review_pending
                    AND (p.operation_instance,p.operation_timeline)=(SELECT instance_id,primary_timeline FROM kaname.operation_execution_instance)
                    AND (p.operation_instance,p.operation_epoch)=(o.execution_instance,o.execution_epoch)
                  FOR SHARE OF p SKIP LOCKED)
      AND NOT EXISTS (SELECT FROM ONLY kaname.operation_admissions a
                      WHERE a.operation_id=o.id AND a.proposed AND a.target_generation IS NOT NULL)`, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return operations.ErrAlreadyDone
	}
	return tx.Commit(ctx)
}

func (r *OperationRepo) NewOperationExecution(id string) shared.OperationExecution {
	token := pgtype.UUID{Valid: true}
	rand.Read(token.Bytes[:])
	token.Bytes[6] = (token.Bytes[6] & 0x0f) | 0x40
	token.Bytes[8] = (token.Bytes[8] & 0x3f) | 0x80
	return &operationExecution{Repo: r, owner: r, id: id, token: token}
}

// Lock the single operation before reading the DB clock. During a version
// handoff the previous reconcilers must have exited before new work begins.
// A share lock on the protocol row protects the transition through COMMIT.
const executingOperation = `
WITH locked AS MATERIALIZED (
    SELECT id,done,execution_token,execution_due_at,execution_started_at,execution_effect,execution_instance,execution_epoch
    FROM ONLY kaname.operations
    WHERE id=$1 AND execution_review IS NULL AND execution_due_at IS NOT NULL
    FOR NO KEY UPDATE
), ready AS MATERIALIZED (
    SELECT l.* FROM locked l CROSS JOIN ONLY kaname.delivery_protocol p
    WHERE p.singleton AND NOT p.response_review_pending
      AND (p.operation_instance,p.operation_timeline)=(SELECT instance_id,primary_timeline FROM kaname.operation_execution_instance)
      AND (p.operation_instance,p.operation_epoch)=(l.execution_instance,l.execution_epoch)
    FOR SHARE OF p SKIP LOCKED
), current_attempt AS MATERIALIZED (
    SELECT r.*,clock_timestamp() AS observed FROM ready r
)
`

func (e *operationExecution) ClaimForExecution(ctx context.Context, id string) (bool, error) {
	if id == "" || id != e.id {
		return false, kaname.ErrSourceUnconfirmed
	}
	const claim = executingOperation + `
    UPDATE ONLY kaname.operations o
    SET execution_token=$2, execution_started_at=coalesce(a.execution_started_at,a.observed),
        execution_due_at=CASE WHEN a.execution_token IS NULL THEN a.observed + interval '30 seconds' ELSE a.execution_due_at END,
        modified_at=a.observed
    FROM current_attempt a
    WHERE o.id=a.id AND NOT a.done AND (a.execution_token IS NULL OR a.execution_token=$2)
      AND a.execution_due_at>a.observed AND a.execution_effect IS NULL
      AND CASE WHEN a.execution_token IS NULL THEN $3::uuid IS NULL AND $4::uuid IS NULL
               ELSE (a.execution_instance,a.execution_epoch)=($3::uuid,$4::uuid)
                    AND a.execution_started_at<=a.observed END
    RETURNING a.execution_instance,a.execution_epoch`
	if authority := e.authority.Load(); authority != nil {
		tag, err := e.owner.pool.Exec(ctx, claim, id, e.token, authority.instance, authority.epoch)
		if err == nil && tag.RowsAffected() == 1 {
			e.claimed()
		}
		return tag.RowsAffected() == 1, err
	}

	// Retain the locked row's pair before sending COMMIT. If the UPDATE
	// reply is lost, a lease cannot have committed. If COMMIT's reply is
	// lost, only the exact existing token under this pair may be retried.
	tx, err := e.owner.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return false, err
	}
	defer func() {
		cleanup, release := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
		defer release()
		_ = tx.Rollback(cleanup)
	}()
	var authority operationExecutionAuthority
	err = tx.QueryRow(ctx, claim, id, e.token, nil, nil).Scan(&authority.instance, &authority.epoch)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !e.authority.CompareAndSwap(nil, &authority) {
		return false, kaname.ErrSourceUnconfirmed
	}
	if err = tx.Commit(ctx); err != nil {
		return false, err
	}
	e.claimed()
	return true, nil
}

func (e *operationExecution) RenewExecution(ctx context.Context) (bool, error) {
	authority := e.authority.Load()
	if authority == nil {
		return false, nil
	}
	tag, err := e.owner.pool.Exec(ctx, executingOperation+renewingOperation, e.id, e.token, authority.instance, authority.epoch)
	return tag.RowsAffected() == 1, err
}

const renewingOperation = `
    UPDATE ONLY kaname.operations o
    SET execution_due_at=least(a.execution_started_at+interval '270 seconds',a.observed+interval '30 seconds')
    FROM current_attempt a
    WHERE o.id=a.id AND NOT a.done AND a.execution_token=$2 AND a.execution_due_at>a.observed
      AND (a.execution_instance,a.execution_epoch)=($3::uuid,$4::uuid)
      AND a.observed>=a.execution_started_at AND (a.execution_effect IS NULL OR a.execution_effect='cutoff')`

// This method is promoted through the concrete PostgreSQL writer wrappers.
// It intentionally stays outside the general repository Writer contract.
func (w *writeTx) operationEffectTx() pgx.Tx { return w.tx }

func operationEffectTransaction(target service.Tx) pgx.Tx {
	var tx pgx.Tx
	switch w := target.(type) {
	case interface{ operationEffectTx() pgx.Tx }:
		tx = w.operationEffectTx()
	case pgx.Tx:
		tx = w
	}
	return tx
}

func (e *operationExecution) RecordEffect(ctx context.Context, target service.Tx) error {
	tx := operationEffectTransaction(target)
	if tx == nil {
		return kaname.ErrSourceUnconfirmed
	}
	authority := e.authority.Load()
	if authority == nil {
		return kaname.ErrSourceUnconfirmed
	}
	// CancelOwned can already hold the operation while checking the
	// account. Do not wait for that row while holding business keys.
	// This is the last command of the effect transaction, before COMMIT.
	var recorded bool
	if tx.Conn().Config().User != e.owner.pool.Config().ConnConfig.User {
		// Isolated commands have neither SELECT nor general UPDATE on
		// operations. The routine checks the enrolled LOGIN and attempt.
		if err := tx.QueryRow(ctx, `SELECT kaname.record_operation_effect_v1($1,$2,$3,$4)`,
			e.id, e.token, authority.instance, authority.epoch).Scan(&recorded); err != nil {
			return err
		}
		if !recorded {
			return kaname.ErrSourceUnconfirmed
		}
		return nil
	}
	err := tx.QueryRow(ctx, `
    WITH held AS MATERIALIZED (
        SELECT id,execution_due_at,execution_started_at,done,execution_instance,execution_epoch,
            error_code IS NULL AND response_type IS NOT NULL AND
            xmin::text::bigint=(pg_current_xact_id_if_assigned()::text::numeric % 4294967296) AS own_success
        FROM ONLY kaname.operations
        WHERE id=$1 AND execution_token=$2 AND execution_review IS NULL AND execution_effect IS NULL
          AND (execution_instance,execution_epoch)=($3::uuid,$4::uuid)
        FOR NO KEY UPDATE NOWAIT
    ), allowed AS MATERIALIZED (
        SELECT h.* FROM held h CROSS JOIN ONLY kaname.delivery_protocol p
        WHERE p.singleton AND NOT p.response_review_pending
          AND (p.operation_instance,p.operation_timeline)=(SELECT instance_id,primary_timeline FROM kaname.operation_execution_instance)
          AND (p.operation_instance,p.operation_epoch)=(h.execution_instance,h.execution_epoch)
        FOR SHARE OF p SKIP LOCKED
    ), current_attempt AS MATERIALIZED (
        SELECT * FROM allowed WHERE execution_started_at<=clock_timestamp() AND execution_due_at>clock_timestamp()
    ), recorded AS (
        UPDATE ONLY kaname.operations o SET execution_effect='applied'
        FROM current_attempt a WHERE o.id=a.id AND NOT a.done RETURNING 1
    )
    SELECT EXISTS (SELECT FROM recorded) OR
           EXISTS (SELECT FROM current_attempt WHERE done AND own_success)`, e.id, e.token, authority.instance, authority.epoch).Scan(&recorded)
	if err != nil {
		return err
	}
	if !recorded {
		return kaname.ErrSourceUnconfirmed
	}
	return nil
}

func (e *operationExecution) MarkDone(ctx context.Context, id string, response *anypb.Any) error {
	return e.finish(ctx, id, response, nil)
}

func (e *operationExecution) MarkError(ctx context.Context, id string, st *rpcstatus.Status) error {
	if st == nil || st.Code == 0 {
		return kaname.ErrSourceUnconfirmed
	}
	return e.finish(ctx, id, nil, shared.OperationTerminalStatus(st))
}

// A worker that lost its COMMIT reply may call MarkError. Taking the
// operation lock on the primary waits for that transaction to settle.
// Its witness wins over an error in a later marshal, hook or network reply.
// The effect must already exist for success, even if the callback returned nil.
func (e *operationExecution) finish(ctx context.Context, id string, reply *anypb.Any, failure *rpcstatus.Status) error {
	authority := e.authority.Load()
	if id != e.id || authority == nil {
		return kaname.ErrSourceUnconfirmed
	}
	var kind, message *string
	var data, details []byte
	var code *int32
	if reply != nil {
		kind = &reply.TypeUrl
		data = reply.Value
	}
	if failure != nil {
		message = &failure.Message
		code = &failure.Code
		if len(failure.Details) > 0 {
			var err error
			details, err = proto.Marshal(failure)
			if err != nil {
				return err
			}
		}
	}
	var written, terminal bool
	err := e.owner.pool.QueryRow(ctx, executingOperation+`
    , changed AS (
        UPDATE ONLY kaname.operations o
        SET done=true, modified_at=a.observed,
          response_type=$3::text,response_data=$4::bytea,
          error_code=CASE WHEN a.execution_effect IS DISTINCT FROM 'applied' THEN $5::integer END,
          error_message=CASE WHEN a.execution_effect='cutoff' THEN $8::text
                             WHEN a.execution_effect IS NULL THEN $6::text END,
          error_details=CASE WHEN a.execution_effect IS NULL THEN $7::bytea END
        FROM current_attempt a
        WHERE o.id=a.id AND NOT a.done AND a.execution_token=$2 AND a.execution_due_at>a.observed
          AND (a.execution_instance,a.execution_epoch)=($9::uuid,$10::uuid)
          AND a.observed>=a.execution_started_at
          AND (a.execution_effect='applied' OR $5::integer IS NOT NULL)
        RETURNING 1
    )
    SELECT EXISTS (SELECT FROM changed),
           EXISTS (SELECT FROM current_attempt WHERE done AND (execution_instance,execution_epoch)=($9::uuid,$10::uuid))`,
		id, e.token, kind, data, code, message, details, partialRevocationMessage, authority.instance, authority.epoch).Scan(&written, &terminal)
	switch {
	case err != nil:
		return err
	case written:
		return nil
	case terminal:
		return operations.ErrAlreadyDone
	default:
		return kaname.ErrSourceUnconfirmed
	}
}
