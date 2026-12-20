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

// AdmitProjectChange captures the accepted command for a detached worker.
// It carries neither the caller's context nor a reusable database handle.
func (r *OperationRepo) AdmitProjectChange(ctx context.Context, op operations.Operation) (kaname.ProjectChange, error) {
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
	var project, account string
	var deleting bool
	switch v := m.(type) {
	case *iamv1.UpdateProjectMetadata:
		project, account = v.ProjectId, v.AccountId
	case *iamv1.DeleteProjectMetadata:
		project, account, deleting = v.ProjectId, v.AccountId, true
	default:
		return nil, kaname.ErrSourceUnconfirmed
	}
	if project == "" || account == "" {
		return nil, kaname.ErrSourceUnconfirmed
	}
	if err = r.Create(ctx, op); err != nil {
		return nil, err
	}
	id, kind, raw := op.ID, op.Metadata.TypeUrl, append([]byte(nil), op.Metadata.Value...)
	return func(work context.Context, w kaname.Writer, pid domain.ProjectID, aid domain.AccountID) (kaname.FinishProjectChange, error) {
		actor, ok := operations.PrincipalFromContextOK(work)
		if !ok || actor.ID != p.ID || actor.Type != p.Type || string(pid) != project || string(aid) != account {
			return nil, kaname.ErrSourceUnconfirmed
		}
		tx, err := projectChangeTx(w)
		if err != nil {
			return nil, err
		}
		if err = lockProjectChange(work, tx, id, kind, raw, p, project, account); err != nil {
			return nil, err
		}
		return func(c context.Context, reply *anypb.Any) error {
			if reply == nil {
				return kaname.ErrSourceUnconfirmed
			}
			if deleting {
				if !reply.MessageIs(&emptypb.Empty{}) || len(reply.Value) != 0 {
					return kaname.ErrSourceUnconfirmed
				}
			} else {
				var updated iamv1.Project
				if reply.UnmarshalTo(&updated) != nil || updated.Id != project || updated.AccountId != account {
					return kaname.ErrSourceUnconfirmed
				}
			}
			tag, err := tx.Exec(c, `UPDATE ONLY kaname.operations SET done=true,modified_at=clock_timestamp(),response_type=$2,response_data=$3
    WHERE id=$1 AND NOT done AND error_code IS NULL AND response_type IS NULL`, id, reply.TypeUrl, reply.Value)
			if err != nil {
				return err
			}
			if tag.RowsAffected() != 1 {
				return kaname.ErrSourceUnconfirmed
			}
			return nil
		}, nil
	}, nil
}

func projectChangeTx(writer kaname.Writer) (pgx.Tx, error) {
	var tx pgx.Tx
	var budget *relverdict.AdministrativeReadBudget
	switch w := writer.(type) {
	case *writeTx:
		return w.tx, nil
	case *metadataWriteTx:
		tx, budget = w.tx, w.producerBudget
	case *preparedCRUDWriter:
		tx, budget = w.tx, w.producerBudget
	default:
		return nil, kaname.ErrSourceUnconfirmed
	}
	if budget == nil {
		return nil, kaname.ErrSourceUnconfirmed
	}
	// Point reads of the pending operation and its admission, the project,
	// its parent and both generations, including the final CAS.
	return tx, chargeNativePolicyBudget(budget, 10, 10)
}

// Serialize with cancellation and orphan recovery. A separate read after
// acquiring both locks is essential at READ COMMITTED. No stale snapshot
// can validate a replacement row with the old generation.
func lockProjectChange(ctx context.Context, tx pgx.Tx, id, kind string, raw []byte, p operations.Principal, project, account string) error {
	var ok bool
	err := tx.QueryRow(ctx, `SELECT true FROM ONLY kaname.operations o
   WHERE o.id=$1 AND NOT o.done AND o.principal_type=$2 AND o.principal_id=$3
     AND o.metadata_type=$4 AND o.metadata_data=$5 AND o.error_code IS NULL
     AND o.response_type IS NULL FOR UPDATE NOWAIT`, id, p.Type, p.ID, kind, raw).Scan(&ok)
	if err == nil {
		err = tx.QueryRow(ctx, `SELECT true FROM ONLY kaname.projects WHERE id=$1 AND account_id=$2 FOR KEY SHARE NOWAIT`, project, account).Scan(&ok)
	}
	if err == nil {
		err = tx.QueryRow(ctx, `SELECT true FROM ONLY kaname.operation_admissions a
    JOIN ONLY kaname.operations o ON a.operation_id=o.id AND a.issued_at=o.created_at
       AND a.metadata_type=o.metadata_type AND a.principal_type=o.principal_type AND a.principal_id=o.principal_id
    JOIN kaname.operation_live_target('iam.project',$2) t
      ON t.generation=a.target_generation AND t.project_id=a.project_id AND t.project_generation=a.project_generation
     AND t.account_id=a.account_id AND t.account_generation=a.account_generation
   WHERE a.operation_id=$1 AND a.target_type='iam.project' AND a.target_id=$2 AND a.account_id=$3
    AND NOT a.proposed AND NOT a.mirror`, id, project, account).Scan(&ok)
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
