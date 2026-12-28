// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"crypto/sha256"
	"errors"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/jackc/pgx/v5"
	rpcstatus "google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/types/known/anypb"
)

// RequireOperationAccountGate runs with the actual application connection.
// An installation which has not enabled the new guard cannot serve traffic.
func (r *OperationRepo) RequireOperationAccountGate(ctx context.Context) error {
	var ready bool
	err := r.pool.QueryRow(ctx, `SELECT
  has_function_privilege(current_user,'kaname.operation_hold_active_account(text,uuid)','EXECUTE') AND
  has_table_privilege(current_user,'kaname.active_account_ids','SELECT')`).Scan(&ready)
	if err != nil || !ready {
		return unavailableOperationProof()
	}
	return nil
}

// Separate the wire port from the original repository. In particular,
// verification of an already committed write in a recovery path still
// needs its internal, typed payload.
type operationOwnerReads struct {
	*OperationRepo
	read           OperationResultReader
	readFederation FederationOperationResultReader
}

func (r *OperationRepo) PublicReads() operations.Repo { return r.PublicResultReads(nil) }
func (r *OperationRepo) PublicResultReads(read OperationResultReader) operations.Repo {
	return r.PublicFederationResultReads(read, nil)
}

func (r *OperationRepo) PublicFederationResultReads(read OperationResultReader, federation FederationOperationResultReader) operations.Repo {
	return &operationOwnerReads{OperationRepo: r, read: read, readFederation: federation}
}

var _ operations.OwnedOperationRepo = (*operationOwnerReads)(nil)

func (r *operationOwnerReads) owner(ctx context.Context, id string, owner operations.Owner) (pgx.NamedArgs, error) {
	login, ok, err := authzguard.ResolveOperationLogin(ctx, r.sessions)
	if err != nil {
		return nil, unavailableOperationProof()
	}
	if !ok || id == "" || owner.IsAnonymous() || owner != operations.OwnerFromPrincipal(login.Principal) {
		return nil, operations.ErrNotFound
	}
	return pgx.NamedArgs{"id": id, "person": login.Principal.ID, "kind": login.Principal.Type,
		"global": login.Scope.Global, "session": string(login.Session), "account": string(login.Scope.AccountID)}, nil
}

// The trusted admission carries the account and generation. A user's
// historical home or the caller-supplied operation index is never a scope.
// A committed deletion leaves its author a receipt even after the account
// disappears. The detail query independently requires a live generation.
const operationAccountVisible = `(
 (a.account_id IS NULL AND a.account_generation IS NULL AND NOT a.mirror AND
    (a.target_type IN ('iam.user','iam.cluster','iam.role','iam.accessBinding')
     OR (a.proposed AND a.target_type='iam.account' AND a.target_generation IS NULL)))
 OR (a.account_id IS NOT NULL AND a.account_generation IS NOT NULL AND (
   (EXISTS (SELECT FROM kaname.active_account_ids active WHERE active.account_id=a.account_id)
    AND kaname.operation_instance_matches('iam.account',a.account_id,a.account_generation))
   OR (o.done AND NOT EXISTS (SELECT FROM ONLY kaname.accounts live WHERE live.id=a.account_id))
 )))`

// Ownership, original admission and scope are all predicates of both
// statements. An account login never acquires the legacy account-wide OR.
// No authority to view the live resource is necessary for a receipt.
const operationOwnerAdmission = `
 o.id=@id AND a.operation_id=o.id
 AND o.metadata_type NOT IN ('type.googleapis.com/kaname.cloud.iam.v1.SuspendAccountMetadata',
                             'type.googleapis.com/kaname.cloud.iam.v1.ResumeAccountMetadata')
 AND a.issued_at=o.created_at AND a.metadata_type=o.metadata_type
 AND o.principal_type=@kind AND o.principal_id=@person
 AND a.principal_type=@kind AND a.principal_id=@person
 AND ((@session='' AND @global) OR EXISTS (
     SELECT FROM kaname.operation_live_session(@person,@session,NULL) l
      WHERE (@global AND l.scope_mode='global') OR
            (NOT @global AND l.scope_mode='account' AND l.account_id=@account
             AND l.account_id=a.account_id AND l.generation=a.account_generation)))`

const operationOwnerPredicate = operationOwnerAdmission + ` AND ` + operationAccountVisible

// Match the deleted account instance of the original admission.
const removedAccountDeletion = `(
 @global AND NOT a.proposed AND NOT a.mirror
 AND a.metadata_type='type.googleapis.com/kaname.cloud.iam.v1.DeleteAccountMetadata'
 AND a.target_type='iam.account' AND a.target_id=a.account_id
 AND a.target_generation=a.account_generation
 AND NOT EXISTS (SELECT FROM ONLY kaname.accounts live WHERE live.id=a.account_id)
)`

// A global login can poll its minimal receipt between the delete commit and
// the terminal write. The mutation and detailed result still require the
// ordinary scope predicates.
const pendingAccountDeletionReceipt = `(NOT o.done AND ` + removedAccountDeletion + `)`

// Compare the single retryable outcome in storage. Neither the stored
// free text nor details are read into this receipt.
const readOwnerReceiptSQL = `SELECT o.done,o.error_code,
 coalesce(o.error_code=10 AND o.error_message=@unapplied AND o.error_details IS NULL
          AND o.response_type IS NULL AND o.response_data IS NULL,false)
 FROM ONLY kaname.operations o JOIN ONLY kaname.operation_admissions a ON a.operation_id=o.id
 WHERE ` + operationOwnerAdmission + ` AND (` + operationAccountVisible + ` OR ` + pendingAccountDeletionReceipt + `)`

func (r *operationOwnerReads) GetOwned(ctx context.Context, id string, owner operations.Owner) (*operations.Operation, error) {
	args, err := r.owner(ctx, id, owner)
	if err != nil {
		return nil, err
	}
	receipt, err := r.receipt(ctx, id, args)
	if errors.Is(err, operations.ErrNotFound) && r.suspension != nil && args["kind"] == "user" && args["session"] != "" {
		return r.suspension.receipt(ctx, id, owner.PrincipalID)
	}
	if err != nil {
		return nil, err
	}
	return r.withResult(ctx, args, receipt), nil
}

func (r *operationOwnerReads) receipt(ctx context.Context, id string, args pgx.NamedArgs) (*operations.Operation, error) {
	op := &operations.Operation{ID: id}
	var code *int32
	var unapplied bool
	args["unapplied"] = iamerr.SerializationConflictTerminalText
	err := r.pool.QueryRow(ctx, readOwnerReceiptSQL, args).Scan(&op.Done, &code, &unapplied)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, operations.ErrNotFound
	}
	if err != nil {
		return nil, unavailableOperationProof()
	}
	return minimalOperationReceipt(id, op.Done, code, unapplied), nil
}

func minimalOperationReceipt(id string, done bool, code *int32, unapplied bool) *operations.Operation {
	op := &operations.Operation{ID: id, Done: done}
	if op.Done {
		if code != nil {
			op.Error = &rpcstatus.Status{Code: *code}
			if unapplied {
				op.Error.Message = iamerr.SerializationConflictTerminalText
			}
		} else {
			op.Response = &anypb.Any{TypeUrl: "type.googleapis.com/google.protobuf.Empty"}
		}
	}
	return op
}

// The creation trigger takes this same lock before recording a commit.
// The next command must get a fresh snapshot after any wait, otherwise a
// creation committed just before cancellation could be labelled canceled.
const lockOwnerSQL = `SELECT true FROM ONLY kaname.operations o
 JOIN ONLY kaname.operation_admissions a ON a.operation_id=o.id
 WHERE ` + operationOwnerPredicate + ` FOR UPDATE OF o`

// Wait after locking the operation but before the final authorization
// statement. The transition may have committed while Cancel was waiting.
const holdOperationScopeSQL = `SELECT o.done OR a.account_id IS NULL
 OR kaname.operation_hold_active_account(a.account_id,a.account_generation)
 FROM ONLY kaname.operations o JOIN ONLY kaname.operation_admissions a ON a.operation_id=o.id
 WHERE ` + operationOwnerPredicate

const cancelableOwnerState = `
 @kind='user' AND NOT o.done AND NOT (a.proposed AND a.target_generation IS NOT NULL)
 AND o.execution_due_at IS NOT NULL AND o.execution_review IS NULL AND o.execution_effect IS NULL`

const cancelOwnerEligibility = cancelableOwnerState + ` AND ` + operationOwnerPredicate

const cancelOwnerProtocol = `SELECT FROM ONLY kaname.delivery_protocol p
 WHERE p.singleton AND NOT p.response_review_pending
 AND p.operation_approved_epoch=p.operation_epoch
 AND (p.operation_instance,p.operation_timeline)=(SELECT instance_id,primary_timeline FROM kaname.operation_execution_instance)
 AND (p.operation_instance,p.operation_epoch)=(o.execution_instance,o.execution_epoch)`

// The UPDATE checks scope and admission and pins the current protocol through
// COMMIT. A preliminary read cannot authorize cancellation.
const cancelOwnerSQL = `UPDATE ONLY kaname.operations AS o
 SET done=true,modified_at=statement_timestamp(),error_code=1,error_message='operation cancelled'
 FROM ONLY kaname.operation_admissions a
 WHERE ` + cancelOwnerEligibility + `
 AND EXISTS (` + cancelOwnerProtocol + ` FOR SHARE OF p SKIP LOCKED)`

// A skipped protocol row and a change of primary can both yield zero
// updates. Neither proves an effect. If the locked operation is still
// eligible, return a transient failure without waiting on the protocol.
// The code Canceled alone is also a legitimate terminal worker error.
// A replay must observe exactly the terminal record written by Cancel.
// An existing terminal is read-only. Its visibility depends on an approved
// primary at the snapshot, without waiting for a lock on the protocol or
// requiring a historical receipt to belong to the current lease epoch.
const retryOwnerCancelSQL = `SELECT (` + cancelableOwnerState + `) IS TRUE,
 (` + operationCancellationTerminal + `) IS TRUE,
 EXISTS (SELECT FROM ONLY kaname.delivery_protocol p
         WHERE p.singleton AND NOT p.response_review_pending
         AND p.operation_approved_epoch=p.operation_epoch
         AND (p.operation_instance,p.operation_timeline)=(SELECT instance_id,primary_timeline FROM kaname.operation_execution_instance))
 FROM ONLY kaname.operations o JOIN ONLY kaname.operation_admissions a ON a.operation_id=o.id
 WHERE ` + operationOwnerPredicate

// The account can disappear while Cancel waits for the operation lock.
// Read the exact admission and its committed effect in a fresh statement.
// A concurrent terminal write can leave the same applied witness.
func removedAccountDeletionCancelError(ctx context.Context, tx pgx.Tx, args pgx.NamedArgs) error {
	if args["global"] != true {
		return operations.ErrNotFound
	}
	const proof = `SELECT true FROM ONLY kaname.operations o
 JOIN ONLY kaname.operation_admissions a ON a.operation_id=o.id
 WHERE ` + operationOwnerAdmission + ` AND ` + removedAccountDeletion + ` AND o.execution_effect='applied'`
	var applied bool
	err := tx.QueryRow(ctx, proof, args).Scan(&applied)
	if errors.Is(err, pgx.ErrNoRows) {
		return operations.ErrNotFound
	}
	if err != nil {
		return unavailableOperationProof()
	}
	return operations.ErrAlreadyDone
}

func (r *operationOwnerReads) CancelOwned(ctx context.Context, id string, owner operations.Owner) (*operations.Operation, error) {
	// Session resolution also uses the pool. Queue local contenders for the
	// same operation before that checkout and let PostgreSQL order replicas.
	release, err := r.cancelWriters.Acquire(ctx, sha256.Sum256([]byte(id)))
	if err != nil {
		return nil, unavailableOperationProof()
	}
	defer release()
	if ctx.Err() != nil {
		return nil, unavailableOperationProof()
	}

	args, err := r.owner(ctx, id, owner)
	if err != nil {
		return nil, err
	}
	// A shared service credential proves no end-user identity. Its common
	// receipt does not authorize either operator to cancel another's work.
	if args["kind"] != "user" {
		return nil, operations.ErrNotFound
	}
	conn, err := r.pool.Acquire(ctx)
	if err != nil {
		return nil, unavailableOperationProof()
	}
	defer conn.Release()
	tx, err := conn.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return nil, unavailableOperationProof()
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), operationCancelCommitTimeout)
		defer cancel()
		_ = tx.Rollback(cleanup)
	}()
	if err := limitOperationCancelLockWait(ctx, tx); err != nil {
		return nil, unavailableOperationProof()
	}
	var found bool
	err = tx.QueryRow(ctx, lockOwnerSQL, args).Scan(&found)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, removedAccountDeletionCancelError(ctx, tx, args)
	}
	if err != nil || !found {
		return nil, unavailableOperationProof()
	}
	err = tx.QueryRow(ctx, holdOperationScopeSQL, args).Scan(&found)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && !found) {
		return nil, removedAccountDeletionCancelError(ctx, tx, args)
	}
	if err != nil {
		return nil, unavailableOperationProof()
	}
	tag, err := tx.Exec(ctx, cancelOwnerSQL, args)
	if err != nil {
		return nil, unavailableOperationProof()
	}
	changed := tag.RowsAffected() == 1
	var replay bool
	var witness operationCommitWitness
	if changed {
		args["commit_xid"] = nil
		witness, err = scanOperationCommitWitness(tx.QueryRow(ctx, operationCancelCommitEvidence, args))
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return nil, unavailableOperationProof()
		}
	} else {
		var retryable, approved bool
		err := tx.QueryRow(ctx, retryOwnerCancelSQL, args).Scan(&retryable, &replay, &approved)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, operations.ErrNotFound
		}
		if err != nil || retryable || (replay && !approved) {
			return nil, unavailableOperationProof()
		}
	}
	if err := tx.Commit(ctx); err != nil {
		if !changed || revocationCommitRolledBack(err) || !r.confirmOperationCancelCommit(ctx, conn, args, witness) {
			return nil, unavailableOperationProof()
		}
	}
	if changed || replay {
		return &operations.Operation{ID: id, Done: true, Error: &rpcstatus.Status{Code: int32(codes.Canceled)}}, nil
	}
	return nil, operations.ErrAlreadyDone
}
