// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"errors"

	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/jackc/pgx/v5/pgconn"
)

func prepareBindingObjectLabelAuthority(ctx context.Context, w *authorityWriteTx, id domain.AccessBindingID, phase string, enrolled bool) error {
	budget := w.producerBudget
	if budget == nil {
		return kaname.ErrSourceUnconfirmed
	}
	rows, reads := budget.RemainingRows(), budget.RemainingReads()
	if rows == 0 || reads == 0 {
		return kaname.ErrSourceReadLimit
	}
	var cost kaname.SourceReadCost
	query := `SELECT kaname.authority_binding_create_labels_v1($1::text,$2::text,$3::integer,$4::integer)`
	if enrolled {
		query = `SELECT kaname.authority_binding_gen1_create_phase_v1($1::text,$2::text,$3::integer,$4::integer)`
	}
	if err := w.tx.QueryRow(ctx, query, phase, string(id), rows, reads).Scan(&cost); err != nil {
		return mapBindingObjectLabelError(err)
	}
	if cost.Rows < 1 || cost.Rows > rows || cost.Reads < 1 || cost.Reads > reads {
		return kaname.ErrSourceUnconfirmed
	}
	return chargeNativePolicyBudget(budget, cost.Rows, cost.Reads)
}

func mapBindingObjectLabelError(err error) error {
	var pgerr *pgconn.PgError
	if !errors.As(err, &pgerr) {
		return err
	}
	if pgerr.ConstraintName == "binding_create_apply" {
		return errors.Join(iamerr.ErrPermissionDenied, err)
	}
	switch pgerr.Code {
	case "54000":
		return errors.Join(kaname.ErrSourceReadLimit, err)
	case "42501", "42883":
		return errors.Join(iamerr.ErrUnavailable, err)
	case "55P03", "P1034":
		return errors.Join(kaname.ErrAuthorityClassificationChanged, err)
	default:
		return err
	}
}
