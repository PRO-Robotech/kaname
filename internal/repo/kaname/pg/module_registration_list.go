// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/PRO-Robotech/kaname/internal/authzcascade"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/authzsnapshot"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/personmarks"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
)

const moduleRegistrationScopeSQL = `
 SELECT transaction_timestamp(), EXISTS (SELECT 1` + activePublicationHead + `
   AND head.revision=$2 AND head.digest=$3 AND bundle.catalog_id=$4),
   coalesce((SELECT a.id FROM kaname.projects p JOIN kaname.accounts a ON a.id=p.account_id
             JOIN kaname.active_account_ids ok ON ok.account_id=a.id
             WHERE p.id=$5),'')`

// A retained scope alone is a cleanup receipt. The live mirror and its live
// catalogue owner must still exist. Filtering precedes keyset pagination.
const moduleRegistrationListSQL = `
 SELECT s.object_type,s.object_id
   FROM kaname.resource_registration_scope s
   JOIN kaname.catalog_resource c ON c.object_type=s.object_type AND c.live AND c.module=$1
   JOIN kaname.resource_mirror m ON m.object_type=c.dotted AND m.object_id=s.object_id
  WHERE s.project_id=$2 AND s.account_id=$3
    AND m.parent_project_id IN ('',s.project_id) AND m.parent_account_id IN ('',s.account_id)
    AND (s.object_type COLLATE "C",s.object_id COLLATE "C") > ($4::text COLLATE "C",$5::text COLLATE "C")
  ORDER BY s.object_type COLLATE "C",s.object_id COLLATE "C" LIMIT $6`

func (r *Repository) ListModuleRegistrations(ctx context.Context, q kaname.RegistrationListQuery) (page kaname.RegistrationPage, err error) {
	snapshot, pinned := authzsnapshot.FromContext(ctx)
	if !pinned || r == nil || r.master == nil {
		return page, iamerr.ErrUnavailable
	}
	if q.ProjectID == "" || !nativeQuestionToken(q.Service) || !nativeQuestionToken(q.Module) || q.Limit < 1 || q.Limit > kaname.MaxRegistrationPage {
		return page, iamerr.ErrPermissionDenied
	}
	tx, err := r.master.BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly, IsoLevel: pgx.RepeatableRead})
	if err != nil {
		return page, errors.Join(iamerr.ErrUnavailable, err)
	}
	defer func() {
		if e := rollbackInstallation(ctx, tx); e != nil {
			err = errors.Join(iamerr.ErrUnavailable, e)
		}
		if err != nil {
			page = kaname.RegistrationPage{}
		}
	}()
	var confirmed bool
	var at time.Time
	var account string
	err = tx.QueryRow(ctx, moduleRegistrationScopeSQL, granteffect.ProjectorVersion, snapshot.Revision, snapshot.Digest, snapshot.CatalogID, q.ProjectID).Scan(&at, &confirmed, &account)
	if err != nil || !confirmed {
		return page, errors.Join(iamerr.ErrUnavailable, err)
	}
	if account == "" {
		return page, iamerr.ErrPermissionDenied
	}
	actor := authzguard.ServiceAccountIDForService(q.Service)
	assigned, err := registrationListAssignment(ctx, tx, q.Service, actor, account, at)
	if err != nil {
		return page, errors.Join(iamerr.ErrUnavailable, err)
	}
	if !assigned {
		return page, iamerr.ErrPermissionDenied
	}
	checker := authzcascade.WrapAdmitted(relverdict.NewTransactionAsker(tx, snapshot.Plans, at), personmarks.NewTransaction(tx))
	allowed, err := checker.Check(ctx, "service_account:"+actor, authzguard.RelationWriteRelation, "account:"+account)
	if err != nil {
		return page, errors.Join(iamerr.ErrUnavailable, err)
	}
	if !allowed {
		return page, iamerr.ErrPermissionDenied
	}
	page.AccountID = account
	if q.AfterAccount != "" && q.AfterAccount != account {
		return page, nil
	}
	rows, err := tx.Query(ctx, moduleRegistrationListSQL, q.Module, q.ProjectID, account, q.After.Type, q.After.ID, q.Limit+1)
	if err != nil {
		return page, errors.Join(iamerr.ErrUnavailable, err)
	}
	page.Items, err = pgx.CollectRows(rows, pgx.RowToStructByPos[kaname.RegistrationTarget])
	if err != nil {
		return page, errors.Join(iamerr.ErrUnavailable, err)
	}
	if len(page.Items) > q.Limit {
		page.More = true
		page.Items = page.Items[:q.Limit]
	}
	return page, nil
}

// Reuse the registration writer's complete binding, subject and ledger checks.
// A grant limited to initial registration cannot authorize inventory reads.
func registrationListAssignment(ctx context.Context, tx pgx.Tx, service, actor, account string, at time.Time) (bool, error) {
	cursor := ""
	for {
		rows, err := tx.Query(ctx, `SELECT assignment_id FROM kaname.registration_account_writer_assignment
   WHERE account_id=$1 AND module=$2 AND removed_at IS NULL AND initial_registration_scopes='[]'::jsonb
    AND assignment_id COLLATE "C">$3::text COLLATE "C" ORDER BY assignment_id COLLATE "C" LIMIT $4`,
			account, service, cursor, kaname.MaxCanonicalSourcePage)
		if err != nil {
			return false, err
		}
		ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return false, err
		}
		for _, id := range ids {
			var eligible, unsupported bool
			if err := tx.QueryRow(ctx, resourceInstallationWitnessSQL, service, account, id, actor, at, "", "").Scan(nil, nil, &eligible, nil, &unsupported, nil); err != nil {
				return false, err
			}
			if unsupported {
				return false, kaname.ErrSourceUnconfirmed
			}
			if eligible {
				return true, nil
			}
			cursor = id
		}
		if len(ids) < kaname.MaxCanonicalSourcePage {
			return false, nil
		}
	}
}
