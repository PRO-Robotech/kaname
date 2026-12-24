// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"errors"
	"time"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5/pgconn"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
)

// Gen1 runs on the enrolled LOGIN. It has no direct access to either
// operations table. Its closed command invokes the original executor and
// saves the resulting group as one inseparable database operation.
type enrolledGroupOperationWriter struct {
	*authorityWriteTx
	at        time.Time
	protected bool
	updated   *domain.Group
}

type groupOperationRow struct {
	scanner
	result []byte
}

func (r *groupOperationRow) Scan(fields ...any) error {
	return r.scanner.Scan(append(fields, &r.result)...)
}

func (w *enrolledGroupOperationWriter) executeChange(ctx context.Context, id string, actor operations.Principal,
	login operationExecutionLogin, group, account string,
) (kaname.FinishResourceChange, error) {
	if w.updated != nil || w.at.IsZero() || w.authorityWriteTx == nil {
		return nil, kaname.ErrSourceUnconfirmed
	}
	tx, err := resourceChangeTx(ctx, w.authorityWriteTx, login.session != "" || login.standing != "")
	if err != nil {
		return nil, err
	}
	if err := setOperationStanding(ctx, tx, login.standing); err != nil {
		return nil, err
	}
	const apply = `SELECT ` + groupCols + `, decode(r.receipt->>'response','base64')
 FROM kaname.group_operation_execute($1,$2,$3,$4,$5,$6,$7,$8,$9) r(receipt)
 CROSS JOIN LATERAL jsonb_populate_record(NULL::kaname.groups,r.receipt->'group') g`
	row := &groupOperationRow{scanner: tx.QueryRow(ctx, apply, id, actor.Type, actor.ID, group, account, login.session, login.issuance, w.at, w.protected)}
	updated, err := scanGroup(row)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) {
			switch {
			case pgErr.Code == "55P03":
				return nil, errors.Join(kaname.ErrAuthorityClassificationChanged, err)
			case pgErr.Code == "42501" && (pgErr.ConstraintName == "group_operation_login" || pgErr.ConstraintName == "operation_standing_login"):
				return nil, authzguard.PermissionDenied()
			case pgErr.Code == "42501" && pgErr.ConstraintName == "group_operation_conflict":
				return nil, iamerr.ErrFailedPrecondition
			case pgErr.Code == "42501" && pgErr.ConstraintName == "group_operation_target":
				return nil, kaname.ErrSourceUnconfirmed
			}
		}
		return nil, groupGen1ExecutionError(err)
	}
	if string(updated.ID) != group || string(updated.AccountID) != account {
		return nil, kaname.ErrSourceUnconfirmed
	}
	w.updated = &updated
	return func(_ context.Context, reply *anypb.Any) error {
		var stored, issued iamv1.Group
		if reply == nil || reply.UnmarshalTo(&issued) != nil || proto.Unmarshal(row.result, &stored) != nil ||
			!proto.Equal(&issued, &stored) || stored.Id != group || stored.AccountId != account {
			return kaname.ErrSourceUnconfirmed
		}
		// Preserve the exact layout of protobuf maps stored by the owner.
		reply.Value = row.result
		return nil
	}, nil
}
