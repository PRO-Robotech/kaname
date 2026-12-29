// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/callerorigin"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/localadmission"
	kanamerepo "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/anypb"
)

// OperationRepo owns the two-row admission. The ordinary Corelib worker,
// owner, terminal, recovery and retention ports remain on the same pool.
type OperationRepo struct {
	operations.FullRepo
	pool          *pgxpool.Pool
	sessions      *HumanSessionRepo
	suspension    *AccountSuspensionControl
	gateway       revocationAuthority
	recovery      *atomic.Pointer[operationRecoveryCursor]
	cancelWriters *localadmission.Writers
	claimer       interface {
		ClaimForExecution(context.Context, string) (bool, error)
	}
}

var _ operations.FullRepo = (*OperationRepo)(nil)

func NewOperationRepo(pool *pgxpool.Pool, inner operations.FullRepo) (*OperationRepo, error) {
	claimer, ok := inner.(interface {
		ClaimForExecution(context.Context, string) (bool, error)
	})
	if pool == nil || !ok {
		return nil, errors.New("operation admission requires primary and worker claim")
	}
	return &OperationRepo{
		FullRepo: inner, pool: pool, sessions: NewHumanSessionRepo(pool), claimer: claimer,
		recovery: new(atomic.Pointer[operationRecoveryCursor]), cancelWriters: new(localadmission.Writers),
	}, nil
}

func (r *OperationRepo) ClaimForExecution(ctx context.Context, id string) (bool, error) {
	return r.claimer.ClaimForExecution(ctx, id)
}

func (r *OperationRepo) Create(ctx context.Context, op operations.Operation) error {
	p := op.Principal
	if p == (operations.Principal{}) {
		p = operations.PrincipalFromContext(ctx)
	}
	return r.create(ctx, op, p, false, nil)
}
func (r *OperationRepo) CreateWithPrincipal(ctx context.Context, op operations.Operation, p operations.Principal) error {
	return r.create(ctx, op, p, true, nil)
}

type federationAdmissionTransaction struct{}

func (r *OperationRepo) AdmitFederationOperation(ctx context.Context, op operations.Operation) error {
	tx, ok := ctx.Value(federationAdmissionTransaction{}).(pgx.Tx)
	if !ok || tx == nil {
		return unavailableOperationProof()
	}
	return r.create(ctx, op, op.Principal, false, tx)
}

type operationAdmissionSessions struct{ tx pgx.Tx }

func (r operationAdmissionSessions) OperationSession(ctx context.Context, user domain.UserID, session domain.HumanSessionID, credential string) (domain.HumanSessionID, domain.OperationScope, bool, error) {
	return operationSessionQ(ctx, r.tx, user, session, credential)
}

// A trusted internal task without a public login can still record its work.
// It cannot mint a readable public receipt just by naming a principal.
func (r *OperationRepo) create(ctx context.Context, op operations.Operation, p operations.Principal, explicit bool, externalTx pgx.Tx) error {
	// Only the dedicated operator path may create a transition. A generic
	// admission has no session, revision or idempotency proof for the worker.
	if op.Metadata.MessageIs(&iamv1.SuspendAccountMetadata{}) || op.Metadata.MessageIs(&iamv1.ResumeAccountMetadata{}) {
		return authzguard.PermissionDenied()
	}
	caller, verified := authzguard.VerifiedPublicPrincipal(ctx)
	if !verified {
		if externalTx != nil || callerorigin.IsPresentedCredential(ctx) {
			return authzguard.PermissionDenied()
		}
		if explicit {
			return mapOperationAdmissionErr(r.FullRepo.CreateWithPrincipal(ctx, op, p))
		}
		return mapOperationAdmissionErr(r.FullRepo.Create(ctx, op))
	}
	if p.ID != caller.ID || p.Type != caller.Type || op.ID == "" || op.Done {
		return authzguard.PermissionDenied()
	}
	if caller.Type == "service_account" && privateMachineCommand(ctx, op.Metadata) {
		return mapOperationAdmissionErr(r.FullRepo.CreateWithPrincipal(ctx, op, p))
	}
	var sessions authzguard.OperationSessions = r.sessions
	if externalTx != nil {
		sessions = operationAdmissionSessions{tx: externalTx}
	}
	login, ok, err := authzguard.ResolveOperationLogin(ctx, sessions)
	if err != nil {
		return unavailableOperationProof()
	}
	if !ok {
		return authzguard.PermissionDenied()
	}
	command, ok := shared.OperationCommandAtAdmission(ctx, op.Metadata)
	if !ok {
		return authzguard.PermissionDenied()
	}
	if command.Mirror {
		key, valid := kanamerepo.MirrorMetadataOperationKey(command.Object)
		if !valid || op.ResourceID != key {
			return authzguard.PermissionDenied()
		}
	}
	ref := command.Object
	proposed := command.Parent != (domain.ResourceRef{})
	if proposed {
		ref = command.Parent
	}
	resourceIndex, accountIndex := operationIndexes(op)
	by := op.CreatedBy
	if by == "" || by == "anonymous" {
		by = p.ID
	}
	args := pgx.NamedArgs{
		"id": op.ID, "description": op.Description, "created": op.CreatedAt, "modified": op.ModifiedAt, "by": by,
		"subject_type": p.Type, "subject_id": p.ID, "display": p.DisplayName,
		"metadata_type": op.Metadata.TypeUrl, "metadata_data": op.Metadata.Value,
		"resource_index": resourceIndex, "account_index": accountIndex,
		"source_type": ref.Type, "source_id": ref.ID,
		"object_type": command.Object.Type, "object_id": command.Object.ID,
		"write_proof": operationCreationDigest(ctx, op.ID), "proposed": proposed, "mirror": command.Mirror, "session": string(login.Session),
		"global": login.Scope.Global, "account": string(login.Scope.AccountID),
	}
	if externalTx != nil {
		return admitOperation(ctx, externalTx, args, op.ID)
	}
	tx, err := r.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return unavailableOperationProof()
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	if err := admitOperation(ctx, tx, args, op.ID); err != nil {
		return err
	}
	timing := kanamerepo.BindingTimingFromContext(ctx)
	if timing != nil {
		timing.AdmissionSendNS = kanamerepo.BindingClockNS()
	}
	if err = tx.Commit(ctx); err != nil {
		return mapErr(err, "Operation.Commit", op.ID)
	}
	if timing != nil {
		timing.AdmissionEndNS = kanamerepo.BindingClockNS()
	}
	return nil
}

func admitOperation(ctx context.Context, tx pgx.Tx, args pgx.NamedArgs, operationID string) error {
	// Keep the exact coordinate, including both ancestors, across any wait.
	// The second statement obtains a fresh snapshot of the session and source.
	var held []byte
	err := tx.QueryRow(ctx, lockAdmissionScopeSQL, args).Scan(&held)
	if errors.Is(err, pgx.ErrNoRows) {
		return authzguard.PermissionDenied()
	}
	if err != nil {
		return unavailableOperationProof()
	}
	args["held"] = held
	tag, err := tx.Exec(ctx, admitOperationSQL, args)
	if err != nil {
		return mapErr(mapOperationAdmissionErr(err), "Operation.Admit", operationID)
	}
	if tag.RowsAffected() != 1 {
		return authzguard.PermissionDenied()
	}
	return nil
}

// Operations RPCs can return Create errors directly. Translate the admission
// trigger's named refusal at this boundary without retaining SQL diagnostics.
func mapOperationAdmissionErr(err error) error {
	var cause *pgconn.PgError
	if errors.As(err, &cause) && cause.Code == "55000" && cause.ConstraintName == "operation_admission_closed" {
		return status.Error(codes.Unavailable, shared.UnavailableMessage)
	}
	return err
}

// Private administrative calls can carry a trusted machine principal
// without a public login. Match the method from the gRPC server stream,
// never request headers. In particular the public cluster twin calls the
// same handler, but cannot take this path. These rows have no admission.
func privateMachineCommand(ctx context.Context, data *anypb.Any) bool {
	if data == nil || callerorigin.IsPresentedCredential(ctx) {
		return false
	}
	method, ok := grpc.Method(ctx)
	if !ok {
		return false
	}
	switch method {
	case iamv1.InternalInteractiveClientService_Create_FullMethodName:
		return data.MessageIs(&iamv1.CreateInteractiveClientMetadata{})
	case iamv1.InternalInteractiveClientService_Update_FullMethodName:
		return data.MessageIs(&iamv1.UpdateInteractiveClientMetadata{})
	case iamv1.InternalInteractiveClientService_Delete_FullMethodName:
		return data.MessageIs(&iamv1.DeleteInteractiveClientMetadata{})
	case iamv1.InternalClusterService_GrantAdmin_FullMethodName:
		return data.MessageIs(&iamv1.GrantClusterAdminMetadata{})
	case iamv1.InternalClusterService_RevokeAdmin_FullMethodName:
		return data.MessageIs(&iamv1.RevokeClusterAdminMetadata{})
	default:
		return false
	}
}

func unavailableOperationProof() error {
	return status.Error(codes.Unavailable, "operation authority unavailable")
}

// Preserve Corelib's denormalized search columns for existing writers (in
// particular installation CAS). These columns are never authority inputs.
func operationIndexes(op operations.Operation) (resource, account string) {
	resource = op.ResourceID
	message, err := op.Metadata.UnmarshalNew()
	if err != nil {
		return resource, ""
	}
	m := message.ProtoReflect()
	fields := m.Descriptor().Fields()
	if f := fields.ByName("account_id"); f != nil {
		account = m.Get(f).String()
	}
	if resource == "" {
		if f := fields.ByName("resource_id"); f != nil {
			resource = m.Get(f).String()
		}
	}
	for i := 0; resource == "" && i < fields.Len(); i++ {
		f := fields.Get(i)
		if strings.HasSuffix(string(f.Name()), "_id") {
			resource = m.Get(f).String()
		}
	}
	return resource, account
}

// The two inserts share a statement and snapshot. An unconfirmed scope
// inserts neither row. A proposed ID never adopts a pre-existing object's
// generation, even if it already exists at the instant of admission.
const operationSourceSQL = `
WITH source AS (
 SELECT generation,account_id,account_generation,project_id,project_generation
   FROM kaname.operation_live_target(@source_type,@source_id)
  WHERE NOT @mirror
 UNION ALL
 SELECT NULL::uuid,NULL::text,NULL::uuid,NULL::text,NULL::uuid
  WHERE NOT @mirror AND @source_type='iam.cluster' AND @source_id='cluster_root'
 UNION ALL
 SELECT g.generation,t.account_id,t.account_generation,t.project_id,t.project_generation
   FROM ONLY kaname.resource_mirror m
   JOIN ONLY kaname.operation_live_instances g
     ON (g.object_type,g.object_id)=(m.object_type,m.object_id)
   JOIN LATERAL kaname.operation_live_target(
      CASE WHEN m.parent_project_id='' THEN 'iam.account' ELSE 'iam.project' END,
      coalesce(nullif(m.parent_project_id,''),m.parent_account_id)) t
     ON t.account_id=m.parent_account_id
  WHERE @mirror AND m.object_type=@source_type AND m.object_id=@source_id
), candidate AS (
 SELECT s.* FROM source s
  WHERE (@global OR s.account_id=@account)
    AND ((@session='' AND @global) OR EXISTS (
      SELECT FROM kaname.operation_live_session(@subject_id,@session,NULL) l
       WHERE (l.scope_mode='global' AND @global) OR
             (NOT @global AND l.scope_mode='account' AND l.account_id=s.account_id AND l.generation=s.account_generation)))
)`

const lockAdmissionScopeSQL = operationSourceSQL + `
 SELECT to_jsonb(s) FROM candidate s
 WHERE s.account_id IS NULL OR kaname.operation_hold_active_account(s.account_id,s.account_generation)`

const admitOperationSQL = operationSourceSQL + `, allowed AS (
 SELECT s.* FROM candidate s WHERE to_jsonb(s)=@held::jsonb
), pending AS (
 INSERT INTO kaname.operations
  (id,description,created_at,created_by,modified_at,done,metadata_type,metadata_data,resource_id,account_id,
   principal_type,principal_id,principal_display_name)
 SELECT @id,@description,@created,@by,@modified,false,@metadata_type,@metadata_data,nullif(@resource_index,''),nullif(@account_index,''),
        @subject_type,@subject_id,@display
   FROM allowed
 RETURNING id,created_at,principal_type,principal_id,metadata_type
)
INSERT INTO kaname.operation_admissions
 (operation_id,issued_at,principal_type,principal_id,metadata_type,target_type,target_id,
  target_generation,account_id,account_generation,project_id,project_generation,proposed,mirror,write_proof,mirror_generation)
SELECT p.id,p.created_at,p.principal_type,p.principal_id,p.metadata_type,@object_type,@object_id,
       CASE WHEN NOT @proposed AND NOT @mirror THEN a.generation END,a.account_id,a.account_generation,
       a.project_id,a.project_generation,@proposed,@mirror,@write_proof,CASE WHEN @mirror THEN a.generation END
  FROM pending p CROSS JOIN allowed a`
