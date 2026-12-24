// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"errors"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/emptypb"
)

// AdmitProjectChange keeps the typed project port used by project executors.
func (r *OperationRepo) AdmitProjectChange(ctx context.Context, op operations.Operation) (kaname.ProjectChange, error) {
	if op.Metadata == nil || (!op.Metadata.MessageIs(&iamv1.UpdateProjectMetadata{}) && !op.Metadata.MessageIs(&iamv1.DeleteProjectMetadata{})) {
		return nil, kaname.ErrSourceUnconfirmed
	}
	change, err := r.AdmitResourceChange(ctx, op)
	if err != nil {
		return nil, err
	}
	return func(work context.Context, w kaname.Writer, pid domain.ProjectID, aid domain.AccountID) (kaname.FinishProjectChange, error) {
		return change(work, w, domain.ResourceRef{Type: "iam.project", ID: string(pid)}, aid)
	}, nil
}

// AdmitResourceChange captures the accepted command for a detached worker.
// It carries neither the caller's context nor a reusable database handle.
func (r *OperationRepo) AdmitResourceChange(ctx context.Context, op operations.Operation) (kaname.ResourceChange, error) {
	p, verified := authzguard.VerifiedPublicPrincipal(ctx)
	if !verified {
		return nil, authzguard.PermissionDenied()
	}
	if op.Metadata == nil {
		return nil, kaname.ErrSourceUnconfirmed
	}
	m, err := op.Metadata.UnmarshalNew()
	if err != nil {
		return nil, kaname.ErrSourceUnconfirmed
	}
	var target domain.ResourceRef
	var account string
	var deleting bool
	var state *serviceAccountStateCommand
	switch v := m.(type) {
	case *iamv1.UpdateProjectMetadata:
		target, account = domain.ResourceRef{Type: "iam.project", ID: v.ProjectId}, v.AccountId
	case *iamv1.DeleteProjectMetadata:
		target, account, deleting = domain.ResourceRef{Type: "iam.project", ID: v.ProjectId}, v.AccountId, true
	case *iamv1.UpdateGroupMetadata:
		target, account = domain.ResourceRef{Type: "iam.group", ID: v.GroupId}, v.AccountId
	case *iamv1.DeleteGroupMetadata:
		target, account, deleting = domain.ResourceRef{Type: "iam.group", ID: v.GroupId}, v.AccountId, true
	case *iamv1.UpdateServiceAccountMetadata:
		target, account = domain.ResourceRef{Type: "iam.serviceAccount", ID: v.ServiceAccountId}, v.AccountId
	case *iamv1.DeleteServiceAccountMetadata:
		target, account, deleting = domain.ResourceRef{Type: "iam.serviceAccount", ID: v.ServiceAccountId}, v.AccountId, true
	case *iamv1.DisableServiceAccountMetadata:
		target, account = domain.ResourceRef{Type: "iam.serviceAccount", ID: v.ServiceAccountId}, v.AccountId
		state = &serviceAccountStateCommand{}
	case *iamv1.EnableServiceAccountMetadata:
		target, account = domain.ResourceRef{Type: "iam.serviceAccount", ID: v.ServiceAccountId}, v.AccountId
		state = &serviceAccountStateCommand{enabled: true}
	default:
		return nil, kaname.ErrSourceUnconfirmed
	}
	if target.ID == "" || account == "" {
		return nil, kaname.ErrSourceUnconfirmed
	}
	if op.Principal != (operations.Principal{}) && (op.Principal.Type != p.Type || op.Principal.ID != p.ID) {
		return nil, authzguard.PermissionDenied()
	}
	login := operationExecutionLogin{resource: true}
	if state != nil {
		err = state.admit(ctx, r, op, p, &login)
	} else {
		err = r.create(ctx, op, p, false, &login)
	}
	if err != nil {
		return nil, err
	}
	id, kind, raw := op.ID, op.Metadata.TypeUrl, append([]byte(nil), op.Metadata.Value...)
	return func(work context.Context, w kaname.Writer, ref domain.ResourceRef, aid domain.AccountID) (kaname.FinishResourceChange, error) {
		actor, ok := operations.PrincipalFromContextOK(work)
		if !ok || actor.ID != p.ID || actor.Type != p.Type || ref != target || string(aid) != account {
			return nil, kaname.ErrSourceUnconfirmed
		}
		if enrolled, ok := w.(*enrolledGroupOperationWriter); ok {
			if target.Type != "iam.group" || deleting {
				return nil, kaname.ErrSourceUnconfirmed
			}
			return enrolled.executeChange(work, id, p, login, target.ID, account)
		}
		if _, signedState := w.(*serviceAccountStateWriteTx); signedState && state == nil {
			return nil, kaname.ErrSourceUnconfirmed
		}
		tx, err := resourceChangeTx(work, w, login.session != "" || login.standing != "")
		if err != nil {
			return nil, err
		}
		err = lockResourceChange(work, tx, id, kind, raw, p, target, account)
		if err == nil {
			err = setOperationStanding(work, tx, login.standing)
		}
		if err == nil && state == nil {
			err = login.hold(work, tx, id, p.ID, account)
		}
		if err == nil && state != nil {
			// Reject an obsolete caller before exposing a stale target
			// revision. The state receipt itself acquires the login locks.
			if err = login.check(work, tx, id, p.ID, account); err == nil {
				err = state.hold(work, w, id, p, login, target.ID, account)
			}
		}
		if err != nil {
			// Prepared executors retry the complete attempt. A plain writer
			// rolls back once and reports a retryable conflict to its caller.
			if _, plain := w.(*writeTx); plain && errors.Is(err, kaname.ErrAuthorityClassificationChanged) {
				return nil, iamerr.Wrapf(iamerr.ErrAborted, "Resource decision changed, retry")
			}
			return nil, err
		}
		return func(c context.Context, reply *anypb.Any) error {
			if reply == nil {
				return kaname.ErrSourceUnconfirmed
			}
			if !matchesResourceReply(reply, target, account, deleting) {
				return kaname.ErrSourceUnconfirmed
			}
			if state != nil {
				var sa iamv1.ServiceAccount
				if reply.UnmarshalTo(&sa) != nil || sa.Enabled != state.enabled {
					return kaname.ErrSourceUnconfirmed
				}
			}
			if err := login.check(c, tx, id, p.ID, account); err != nil {
				return err
			}
			tag, err := tx.Exec(c, `UPDATE ONLY kaname.operations SET done=true,modified_at=clock_timestamp(),response_type=$2,response_data=$3
    WHERE id=$1 AND NOT done AND error_code IS NULL AND response_type IS NULL`, id, reply.TypeUrl, reply.Value)
			if err != nil {
				if _, plain := w.(*writeTx); plain && rawSerializationFailure(err) {
					return iamerr.ErrAborted
				}
				return resourceStandingError(err)
			}
			if tag.RowsAffected() != 1 {
				return kaname.ErrSourceUnconfirmed
			}
			return nil
		}, nil
	}, nil
}

func matchesResourceReply(reply *anypb.Any, target domain.ResourceRef, account string, deleting bool) bool {
	if deleting {
		return reply.MessageIs(&emptypb.Empty{}) && len(reply.Value) == 0
	}
	switch target.Type {
	case "iam.project":
		var updated iamv1.Project
		return reply.UnmarshalTo(&updated) == nil && updated.Id == target.ID && updated.AccountId == account
	case "iam.group":
		var updated iamv1.Group
		return reply.UnmarshalTo(&updated) == nil && updated.Id == target.ID && updated.AccountId == account
	case "iam.serviceAccount":
		var updated iamv1.ServiceAccount
		return reply.UnmarshalTo(&updated) == nil && updated.Id == target.ID && updated.AccountId == account
	default:
		return false
	}
}

func resourceChangeTx(ctx context.Context, writer kaname.Writer, session bool) (pgx.Tx, error) {
	var tx pgx.Tx
	var budget *relverdict.AdministrativeReadBudget
	switch w := writer.(type) {
	case *writeTx:
		return w.tx, nil
	case *authorityWriteTx:
		if w == nil || w.closed || w.writeTx == nil {
			return nil, kaname.ErrSourceUnconfirmed
		}
		tx, budget = w.tx, w.producerBudget
		if budget == nil {
			budget = preparedAdministrativeReadBudget(ctx)
		}
	case *metadataWriteTx:
		tx, budget = w.tx, w.producerBudget
	case *serviceAccountStateWriteTx:
		if w == nil || w.closed || w.used {
			return nil, kaname.ErrSourceUnconfirmed
		}
		tx, budget = w.tx, w.producerBudget
	case *preparedCRUDWriter:
		tx, budget = w.tx, w.producerBudget
	default:
		return nil, kaname.ErrSourceUnconfirmed
	}
	if budget == nil {
		return nil, kaname.ErrSourceUnconfirmed
	}
	// Point reads of the pending operation and its admission, the target,
	// its parent and both generations, including the final CAS.
	reads := 10
	if session {
		// Indexed login, family, owner, cutoff and generations at lock,
		// recheck and terminal write, including the admission itself.
		reads += 52
	}
	return tx, chargeNativePolicyBudget(budget, reads, reads)
}

// Serialize with cancellation and orphan recovery. A separate read after
// acquiring both locks is essential at READ COMMITTED. No stale snapshot
// can validate a replacement row with the old generation.
func lockResourceChange(ctx context.Context, tx pgx.Tx, id, kind string, raw []byte, p operations.Principal, target domain.ResourceRef, account string) error {
	var ok bool
	err := tx.QueryRow(ctx, `SELECT true FROM ONLY kaname.operations o
   WHERE o.id=$1 AND NOT o.done AND o.principal_type=$2 AND o.principal_id=$3
     AND o.metadata_type=$4 AND o.metadata_data=$5 AND o.error_code IS NULL
     AND o.response_type IS NULL FOR UPDATE NOWAIT`, id, p.Type, p.ID, kind, raw).Scan(&ok)
	if err == nil {
		var lock string
		switch target.Type {
		case "iam.project":
			lock = `SELECT true FROM ONLY kaname.projects WHERE id=$1 AND account_id=$2 FOR KEY SHARE NOWAIT`
		case "iam.group":
			lock = `SELECT true FROM ONLY kaname.groups WHERE id=$1 AND account_id=$2 FOR KEY SHARE NOWAIT`
		case "iam.serviceAccount":
			lock = `SELECT true FROM ONLY kaname.service_accounts WHERE id=$1 AND account_id=$2 FOR KEY SHARE NOWAIT`
		default:
			return kaname.ErrSourceUnconfirmed
		}
		err = tx.QueryRow(ctx, lock, target.ID, account).Scan(&ok)
	}
	if err == nil {
		err = tx.QueryRow(ctx, `SELECT true FROM ONLY kaname.operation_admissions a
    JOIN ONLY kaname.operations o ON a.operation_id=o.id AND a.issued_at=o.created_at
       AND a.metadata_type=o.metadata_type AND a.principal_type=o.principal_type AND a.principal_id=o.principal_id
    JOIN kaname.operation_live_target($4,$2) t
      ON t.generation=a.target_generation AND t.project_id IS NOT DISTINCT FROM a.project_id
     AND t.project_generation IS NOT DISTINCT FROM a.project_generation
     AND t.account_id=a.account_id AND t.account_generation=a.account_generation
   WHERE a.operation_id=$1 AND a.target_type=$4 AND a.target_id=$2 AND a.account_id=$3
    AND NOT a.proposed AND NOT a.mirror`, id, target.ID, account, target.Type).Scan(&ok)
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return iamerr.ErrFailedPrecondition
	}
	var pgerr *pgconn.PgError
	if errors.As(err, &pgerr) && pgerr.Code == "55P03" {
		return errors.Join(kaname.ErrAuthorityClassificationChanged, err)
	}
	return err
}
