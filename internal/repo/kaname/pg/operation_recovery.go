// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
)

type OperationRecoveryOutcome uint8

const (
	OperationRecoveryNone OperationRecoveryOutcome = iota
	OperationRecoveryInterrupted
	OperationRecoveryApplied
	OperationRecoveryPartial
	OperationRecoveryReview
	OperationRecoveryDeferred
	OperationRecoveryProtocolUnavailable
)

// OperationRecoveryResult describes one poll. Only committed transitions
// contribute to completion and review counts. ReviewReason is a fixed label.
type OperationRecoveryResult struct {
	Outcome      OperationRecoveryOutcome
	ReviewReason string
}

// ErrOperationRecoveryRow means the selected row was rejected and its
// transaction is known to have aborted. The poll may try a different key.
var ErrOperationRecoveryRow = errors.New("operation recovery row rejected")

// A process-local hint only. There is no acknowledgement or change to a
// failed operation. Other processes and restarted pollers can still pick it.
// Bound the walk by the original database time so new expirations cannot
// keep it from returning to earlier keys.
type operationRecoveryCursor struct {
	due     *time.Time
	id      string
	through time.Time
}

func (c *operationRecoveryCursor) args() (any, any, any) {
	if c == nil {
		return nil, nil, nil
	}
	return c.due, c.id, c.through
}

// PostgreSQL supplies the stable severity in protocol field V. The older
// S field follows lc_messages and can differ across primary servers.
func operationStatementError(err error) (*pgconn.PgError, bool) {
	var db *pgconn.PgError
	if !errors.As(err, &db) || db == nil {
		return nil, false
	}
	severity := db.SeverityUnlocalized
	if severity == "" {
		severity = db.Severity
	}
	return db, severity == "ERROR"
}

func rejectedRecoveryRow(err error, committing bool, rollback error) bool {
	db, rejected := operationStatementError(err)
	if !rejected {
		return false
	}
	// A deferred constraint can reject COMMIT itself. Only the actual
	// server error establishes that result, never a network failure.
	if rollback != nil && !(committing && errors.Is(rollback, pgx.ErrTxClosed)) {
		return false
	}
	return strings.HasPrefix(db.Code, "22") || strings.HasPrefix(db.Code, "23") || db.Code == "P0001"
}

// Select the two deadline ranges separately so the deadline index can stop
// at the time bound even if many live admissions remain in the queue. The
// protocol lock is acquired only after locking the chosen operation. Retain
// that candidate if the protocol is locked or has changed in the meantime.
const lockOperationRecovery = `
WITH authority AS MATERIALIZED (
    SELECT operation_instance,operation_epoch FROM ONLY kaname.delivery_protocol
    WHERE singleton AND NOT response_review_pending
      AND (operation_instance,operation_timeline)=(SELECT instance_id,primary_timeline FROM kaname.operation_execution_instance)
), legacy AS MATERIALIZED (
    SELECT id,execution_due_at FROM ONLY kaname.operations
    WHERE NOT done AND execution_review IS NULL AND execution_due_at IS NULL
      AND EXISTS (SELECT FROM authority)
      AND $1::timestamptz IS NULL AND ($2::text IS NULL OR id>$2)
    ORDER BY execution_due_at NULLS FIRST,id LIMIT 1 FOR NO KEY UPDATE SKIP LOCKED
), expired AS MATERIALIZED (
    SELECT id,execution_due_at FROM ONLY kaname.operations
    WHERE NOT done AND execution_review IS NULL AND execution_due_at<=statement_timestamp()
      AND (execution_instance,execution_epoch)=(SELECT operation_instance,operation_epoch FROM authority)
      AND execution_due_at<=coalesce($3::timestamptz,statement_timestamp())
      AND ($1::timestamptz IS NULL OR (execution_due_at,id)>($1,$2))
      AND NOT EXISTS (SELECT FROM legacy)
    ORDER BY execution_due_at NULLS FIRST,id LIMIT 1 FOR NO KEY UPDATE SKIP LOCKED
), candidate AS MATERIALIZED (
    SELECT id,execution_due_at FROM legacy UNION ALL SELECT id,execution_due_at FROM expired
), ready AS MATERIALIZED (
    SELECT c.id,c.execution_due_at FROM candidate c CROSS JOIN ONLY kaname.delivery_protocol p
    WHERE p.singleton AND NOT p.response_review_pending
      AND (p.operation_instance,p.operation_timeline)=(SELECT instance_id,primary_timeline FROM kaname.operation_execution_instance)
      AND (p.operation_instance,p.operation_epoch)=(SELECT operation_instance,operation_epoch FROM authority)
    FOR SHARE OF p SKIP LOCKED
)
SELECT c.id,c.execution_due_at,coalesce($3::timestamptz,statement_timestamp()),
       clock_timestamp(),r.id IS NOT NULL
FROM candidate c LEFT JOIN ready r ON r.id=c.id`

// Re-read the locked row in a fresh READ COMMITTED snapshot. A concurrent
// executor may have committed between the initial scan and the row lock.
const readOperationRecovery = `
SELECT coalesce(metadata_type,''),metadata_data,execution_due_at,coalesce(execution_effect,''),
       response_type IS NOT NULL OR response_data IS NOT NULL OR error_code IS NOT NULL
        OR error_message IS NOT NULL OR error_details IS NOT NULL
FROM ONLY kaname.operations WHERE id=$1 AND NOT done AND execution_review IS NULL`

// This is the old create witness, read while holding the same operation lock
// that the creation trigger takes. Only the matching proposal's durable
// confirmation can establish success, even if its target now has another
// generation. The bound target must also agree with the decoded metadata.
const readOperationRecoveryCreation = `
SELECT coalesce(a.proposed AND NOT a.mirror AND a.write_proof IS NULL
    AND a.target_generation IS NOT NULL AND a.issued_at=o.created_at
    AND a.metadata_type=o.metadata_type AND a.metadata_type=$2
    AND o.metadata_data IS NOT DISTINCT FROM $3::bytea
    AND a.principal_type=o.principal_type AND a.principal_id=o.principal_id
    AND a.target_type=$4 AND a.target_id=$5,false),
    a.proposed AND a.target_generation IS NOT NULL
FROM ONLY kaname.operation_admissions a
JOIN ONLY kaname.operations o ON a.operation_id=o.id
WHERE a.operation_id=$1`

const markOperationRecoveryReview = `
UPDATE ONLY kaname.operations SET execution_review=$2
WHERE id=$1 AND NOT done AND execution_review IS NULL`

const finishOperationRecovery = `
UPDATE ONLY kaname.operations
SET done=true,modified_at=clock_timestamp(),error_code=$2,error_message=$3
WHERE id=$1 AND NOT done AND execution_review IS NULL`

// RecoverOperation recovers or isolates one eligible operation on primary.
// The caller bounds and repeats the poll. A lost COMMIT reply is checked on
// another connection before returning a transition. An unresolved COMMIT
// returns no result. A later poll reads the durable queue again.
func (r *OperationRepo) RecoverOperation(ctx context.Context) (out OperationRecoveryResult, err error) {
	conn, err := r.pool.Acquire(ctx)
	if err != nil {
		return OperationRecoveryResult{}, err
	}
	defer conn.Release()
	tx, err := conn.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return OperationRecoveryResult{}, err
	}
	start := r.recovery.Load()
	var next operationRecoveryCursor
	var selected, committing bool
	defer func() {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
		defer cancel()
		rollback := tx.Rollback(cleanup)
		if selected && rejectedRecoveryRow(err, committing, rollback) {
			r.recovery.CompareAndSwap(start, &next)
			err = errors.Join(ErrOperationRecoveryRow, err)
		}
	}()

	var observed time.Time
	var protocolReady bool
	afterDue, afterID, horizon := start.args()
	err = tx.QueryRow(ctx, lockOperationRecovery, afterDue, afterID, horizon).
		Scan(&next.id, &next.due, &next.through, &observed, &protocolReady)
	if errors.Is(err, pgx.ErrNoRows) {
		r.recovery.CompareAndSwap(start, nil)
		return OperationRecoveryResult{}, nil
	}
	if err != nil {
		return OperationRecoveryResult{}, err
	}
	if !protocolReady {
		// No row was evaluated. Release its lock on rollback, retaining the
		// current cursor so the next scheduled pass can retry the same key.
		return OperationRecoveryResult{Outcome: OperationRecoveryProtocolUnavailable}, nil
	}
	selected = true
	id := next.id
	var metadata anypb.Any
	var due *time.Time
	var effect string
	var hasResult bool
	if err = tx.QueryRow(ctx, readOperationRecovery, id).Scan(&metadata.TypeUrl, &metadata.Value, &due, &effect, &hasResult); err != nil {
		return OperationRecoveryResult{}, err
	}
	if due != nil && due.After(observed) {
		return OperationRecoveryResult{}, nil
	}
	result, err := decideOperationRecovery(ctx, tx, id, &metadata, due == nil, effect, hasResult)
	if err != nil {
		return OperationRecoveryResult{}, err
	}
	if result.Outcome == OperationRecoveryPartial {
		result.Outcome, err = r.resumeRevocation(ctx, tx, id, &metadata)
	} else {
		err = persistOperationRecovery(ctx, tx, id, result)
	}
	if err != nil {
		return OperationRecoveryResult{}, err
	}
	var witness operationCommitWitness
	if result.Outcome != OperationRecoveryDeferred {
		witness, err = scanOperationCommitWitness(tx.QueryRow(ctx, operationRecoveryCommitEvidence, id, nil))
		if err != nil {
			return OperationRecoveryResult{}, err
		}
		if witness.xid == "" {
			return OperationRecoveryResult{}, kaname.ErrSourceUnconfirmed
		}
	}
	committing = true
	if err := tx.Commit(ctx); err != nil {
		if revocationCommitRolledBack(err) {
			return OperationRecoveryResult{}, err
		}
		if err := r.confirmOperationRecoveryCommit(ctx, conn, id, witness, err); err != nil {
			return OperationRecoveryResult{}, err
		}
	}
	return result, nil
}

func decideOperationRecovery(ctx context.Context, tx pgx.Tx, id string, metadata *anypb.Any, legacy bool, effect string, hasResult bool) (OperationRecoveryResult, error) {
	review := func(reason string) OperationRecoveryResult {
		return OperationRecoveryResult{Outcome: OperationRecoveryReview, ReviewReason: reason}
	}
	if hasResult {
		return review("conflict"), nil
	}
	if !shared.OperationMetadataKnown(metadata) {
		return review("unknown"), nil
	}
	command, err := metadata.UnmarshalNew()
	// A JTI-only revoke can legitimately have no user ID or other metadata.
	if err != nil || len(command.ProtoReflect().GetUnknown()) != 0 ||
		(proto.Size(command) == 0 && !metadata.MessageIs(&iamv1.RevokeMetadata{})) {
		return review("unreadable"), nil
	}
	if legacy {
		kind, target := recoveryCreationTarget(command)
		if kind != "" && target != "" {
			var confirmed, claimed bool
			err = tx.QueryRow(ctx, readOperationRecoveryCreation, id, metadata.TypeUrl, metadata.Value, kind, target).Scan(&confirmed, &claimed)
			if err != nil && !errors.Is(err, pgx.ErrNoRows) {
				return OperationRecoveryResult{}, err
			}
			if confirmed {
				return OperationRecoveryResult{Outcome: OperationRecoveryApplied}, nil
			}
			if claimed {
				return review("conflict"), nil
			}
		}
		return review("legacy"), nil
	}
	switch effect {
	case "":
		return OperationRecoveryResult{Outcome: OperationRecoveryInterrupted}, nil
	case "applied":
		return OperationRecoveryResult{Outcome: OperationRecoveryApplied}, nil
	case "cutoff":
		if command, ok := command.(*iamv1.RevokeMetadata); ok && command.UserId != "" {
			return OperationRecoveryResult{Outcome: OperationRecoveryPartial}, nil
		}
	}
	return review("conflict"), nil
}

func recoveryCreationTarget(command proto.Message) (kind, id string) {
	switch command := command.(type) {
	case *iamv1.CreateAccountMetadata:
		return "iam.account", command.AccountId
	case *iamv1.CreateProjectMetadata:
		return "iam.project", command.ProjectId
	case *iamv1.CreateGroupMetadata:
		return "iam.group", command.GroupId
	case *iamv1.CreateServiceAccountMetadata:
		return "iam.serviceAccount", command.ServiceAccountId
	case *iamv1.CreateRoleMetadata:
		return "iam.role", command.RoleId
	case *iamv1.CreateAccessBindingMetadata:
		return "iam.accessBinding", command.AccessBindingId
	default:
		return "", ""
	}
}

func persistOperationRecovery(ctx context.Context, tx pgx.Tx, id string, result OperationRecoveryResult) error {
	query := finishOperationRecovery
	var args []any
	// A success with no response preserves the minimal owner receipt. It
	// cannot attach a later view of the target or a private response.
	switch result.Outcome {
	case OperationRecoveryReview:
		query = markOperationRecoveryReview
		args = []any{id, result.ReviewReason}
	case OperationRecoveryApplied:
		args = []any{id, nil, nil}
	case OperationRecoveryInterrupted:
		args = []any{id, int32(codes.Internal), "operation interrupted before completion"}
	default:
		return kaname.ErrSourceUnconfirmed
	}
	tag, err := tx.Exec(ctx, query, args...)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return kaname.ErrSourceUnconfirmed
	}
	return nil
}
