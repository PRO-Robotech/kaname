// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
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
  has_function_privilege(current_user,'kaname.operation_hold_login(text,text,text,text,text)','EXECUTE') AND
  has_function_privilege(current_user,'kaname.operation_session_stamp(text,text,text,text,text)','EXECUTE') AND
  has_column_privilege(current_user,'kaname.operation_admissions','sa_window','UPDATE') AND
  has_function_privilege(current_user,'kaname.authority_policy_epoch_read(text[])','EXECUTE') AND
  has_function_privilege(current_user,
    'kaname.operation_standing_stamp(text,text,text,text,text,text,text,bytea,jsonb,timestamptz)','EXECUTE') AND
  EXISTS (SELECT FROM pg_catalog.pg_trigger
           WHERE tgrelid='kaname.operation_live_instances'::regclass
             AND tgname='operation_creation_commit' AND tgenabled='A' AND tgtype=5
             AND tgfoid='kaname.operation_confirm_creation()'::regprocedure) AND
  EXISTS (SELECT FROM pg_catalog.pg_trigger g
           JOIN pg_catalog.pg_attribute a ON a.attrelid=g.tgrelid AND NOT a.attisdropped
           WHERE g.tgrelid='kaname.operation_admissions'::regclass
             AND g.tgname='operation_sa_hold' AND g.tgenabled='A' AND g.tgtype=23
             AND g.tgfoid='kaname.operation_sa_hold()'::regprocedure
             AND a.attname='sa_window' AND cardinality(g.tgattr)=1 AND g.tgattr[0]=a.attnum) AND
  (SELECT count(*)=9 FROM pg_catalog.pg_trigger g
     JOIN pg_catalog.pg_attribute a ON a.attrelid=g.tgrelid AND NOT a.attisdropped
     JOIN (VALUES
       ('operation_creation_hold','operation_admissions','target_generation','operation_creation_login',false),
       ('operation_creation_finish','operation_admissions','target_generation','operation_creation_login',true),
       ('operation_standing_birth','operation_admissions','target_generation','operation_standing_guard',false),
       ('operation_standing_birth_finish','operation_admissions','target_generation','operation_standing_guard',true),
       ('operation_standing_change','operations','done','operation_standing_guard',false),
       ('operation_standing_change_finish','operations','done','operation_standing_guard',true),
       ('operation_sa_receipt_finish','operation_admissions','sa_window','operation_sa_finish',true),
       ('operation_member_result_finish','operations','done','operation_sa_finish',true),
       ('operation_sa_result_finish','operations','done','operation_sa_finish',true)
     ) AS t(guard,relation,attr,fn,deferred)
       ON g.tgname=t.guard AND g.tgrelid=('kaname.'||t.relation)::regclass AND a.attname=t.attr
          AND g.tgfoid=('kaname.'||t.fn||'()')::regprocedure
    WHERE g.tgdeferrable=t.deferred AND g.tginitdeferred=t.deferred
      AND g.tgenabled='A' AND g.tgtype=17 AND g.tgqual IS NOT NULL
      AND cardinality(g.tgattr)=1 AND g.tgattr[0]=a.attnum) AND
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
	read OperationResultReader
}

func (r *OperationRepo) PublicReads() operations.Repo { return r.PublicResultReads(nil) }
func (r *OperationRepo) PublicResultReads(read OperationResultReader) operations.Repo {
	return &operationOwnerReads{OperationRepo: r, read: read}
}

var _ operations.OwnedOperationRepo = (*operationOwnerReads)(nil)

func operationOwnerArgs(ctx context.Context, sessions authzguard.OperationSessions, id string, owner operations.Owner) (pgx.NamedArgs, error) {
	login, ok, err := authzguard.ResolveOperationLogin(ctx, sessions)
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

// Account.Delete commits before the worker records its terminal result.
// In that interval a global login can still poll its own minimal receipt.
// Keep this case out of cancellation, history and typed result queries.
const pendingAccountDeletionReceipt = `(
 @global AND NOT o.done AND NOT a.proposed AND NOT a.mirror
 AND a.metadata_type='type.googleapis.com/kaname.cloud.iam.v1.DeleteAccountMetadata'
 AND a.target_type='iam.account' AND a.target_id=a.account_id
 AND a.target_generation=a.account_generation
 AND NOT EXISTS (SELECT FROM ONLY kaname.accounts live WHERE live.id=a.account_id)
)`

// Compare the single retryable outcome in storage. Neither the stored
// free text nor details are read into this receipt.
const readOwnerReceiptSQL = `SELECT o.done,o.error_code,
 coalesce(o.error_code=10 AND o.error_message=@unapplied AND o.error_details IS NULL
          AND o.response_type IS NULL AND o.response_data IS NULL,false)
 FROM ONLY kaname.operations o JOIN ONLY kaname.operation_admissions a ON a.operation_id=o.id
 WHERE ` + operationOwnerAdmission + ` AND (` + operationAccountVisible + ` OR ` + pendingAccountDeletionReceipt + `)`

func (r *operationOwnerReads) GetOwned(ctx context.Context, id string, owner operations.Owner) (*operations.Operation, error) {
	args, receipt, err := r.ownerReceipt(ctx, id, owner)
	if errors.Is(err, operations.ErrNotFound) && r.suspension != nil && args["kind"] == "user" && args["session"] != "" {
		return r.suspension.receipt(ctx, id, owner.PrincipalID)
	}
	if err != nil {
		return nil, err
	}
	return r.withResult(ctx, args, receipt), nil
}

// A minimal receipt needs a live login and the original admission, but
// no current model grant. Release this transaction before asking for the
// independently authorized live Get, which rechecks the owner afterwards.
func (r *operationOwnerReads) ownerReceipt(ctx context.Context, id string, owner operations.Owner) (pgx.NamedArgs, *operations.Operation, error) {
	tx, err := r.pool.BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly, IsoLevel: pgx.RepeatableRead})
	if err != nil {
		return nil, nil, unavailableOperationProof()
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	var primary bool
	if err = tx.QueryRow(ctx, "SELECT NOT pg_is_in_recovery()").Scan(&primary); err != nil || !primary {
		return nil, nil, unavailableOperationProof()
	}
	args, err := operationOwnerArgs(ctx, primaryDecisionReader{tx: tx}, id, owner)
	if err != nil {
		return nil, nil, err
	}
	receipt, err := operationReceipt(ctx, tx, id, args)
	return args, receipt, err
}

func operationReceipt(ctx context.Context, q rowQuerier, id string, args pgx.NamedArgs) (*operations.Operation, error) {
	op := &operations.Operation{ID: id}
	var code *int32
	var unapplied bool
	args["unapplied"] = iamerr.SerializationConflictTerminalText
	err := q.QueryRow(ctx, readOwnerReceiptSQL, args).Scan(&op.Done, &code, &unapplied)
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

// Match the Corelib terminal CAS, including idempotence, with admission
// and scope in the UPDATE itself. A preliminary Get cannot authorize it.
const cancelOwnerSQL = `UPDATE ONLY kaname.operations AS o
 SET done=true,modified_at=statement_timestamp(),error_code=1,error_message='operation cancelled'
 FROM ONLY kaname.operation_admissions a
 WHERE @kind = 'user' AND NOT o.done AND NOT (a.proposed AND a.target_generation IS NOT NULL)
 AND ` + operationOwnerPredicate

func (r *operationOwnerReads) CancelOwned(ctx context.Context, id string, owner operations.Owner) (*operations.Operation, error) {
	args, err := operationOwnerArgs(ctx, r.sessions, id, owner)
	if err != nil {
		return nil, err
	}
	// A shared service credential proves no end-user identity. Its common
	// receipt does not authorize either operator to cancel another's work.
	if args["kind"] != "user" {
		return nil, operations.ErrNotFound
	}
	tx, err := r.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return nil, unavailableOperationProof()
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	var found bool
	err = tx.QueryRow(ctx, lockOwnerSQL, args).Scan(&found)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, operations.ErrNotFound
	}
	if err != nil || !found {
		return nil, unavailableOperationProof()
	}
	err = tx.QueryRow(ctx, holdOperationScopeSQL, args).Scan(&found)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && !found) {
		return nil, operations.ErrNotFound
	}
	if err != nil {
		return nil, unavailableOperationProof()
	}
	tag, err := tx.Exec(ctx, cancelOwnerSQL, args)
	if err != nil {
		return nil, unavailableOperationProof()
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, unavailableOperationProof()
	}
	if tag.RowsAffected() == 1 {
		return &operations.Operation{ID: id, Done: true, Error: &rpcstatus.Status{Code: int32(codes.Canceled)}}, nil
	}
	existing, err := operationReceipt(ctx, r.pool, id, args)
	if err != nil {
		return nil, err
	}
	if existing.Done && existing.Error.GetCode() == int32(codes.Canceled) {
		return existing, nil
	}
	return nil, operations.ErrAlreadyDone
}
