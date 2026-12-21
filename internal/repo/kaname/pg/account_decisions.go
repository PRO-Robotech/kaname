// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/PRO-Robotech/kaname/internal/authzcascade"
	"github.com/PRO-Robotech/kaname/internal/authzsnapshot"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/personmarks"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	"github.com/PRO-Robotech/kaname/internal/service"
)

// Native targets with one authoritative account. Resolve the whole batch
// on the primary; neither caller-supplied scope nor the subject's home account
// is evidence of ownership. Unclassified types and dangling owners stay closed.
const activeDecisionTargets = `
 SELECT transaction_timestamp(), EXISTS(SELECT 1` + activePublicationHead + `
   AND head.revision=$2 AND head.digest=$3 AND bundle.catalog_id=$4),
   ARRAY(
    SELECT CASE WHEN q.kind='cluster' THEN q.id IN ($7::text,'*')
        WHEN q.id IN ('','*') THEN false
        ELSE EXISTS (
         SELECT 1 FROM kaname.active_account_ids s
         WHERE s.account_id=CASE q.kind
           WHEN 'account' THEN q.id
           WHEN 'project' THEN (SELECT account_id FROM kaname.projects WHERE id=q.id)
           WHEN 'iam_group' THEN (SELECT account_id FROM kaname.groups WHERE id=q.id)
           WHEN 'group' THEN (SELECT account_id FROM kaname.groups WHERE id=q.id)
           WHEN 'iam_service_account' THEN (SELECT account_id FROM kaname.service_accounts WHERE id=q.id)
           WHEN 'service_account' THEN (SELECT account_id FROM kaname.service_accounts WHERE id=q.id)
         END
        ) END
    FROM unnest($5::text[],$6::text[]) WITH ORDINALITY AS q(kind,id,ordinal)
    ORDER BY ordinal
   )`

func (r *Repository) WithAccountDecisions(ctx context.Context, targets []service.ResourceRef, read func(service.DecisionReader, time.Time, []bool) error) (err error) {
	snapshot, pinned := authzsnapshot.FromContext(ctx)
	if !pinned || r == nil || r.master == nil || read == nil || len(targets) == 0 || len(targets) > 100 {
		return iamerr.ErrUnavailable
	}
	kinds, ids := make([]string, len(targets)), make([]string, len(targets))
	for i, x := range targets {
		kinds[i], ids[i] = x.Type, x.ID
	}
	tx, e := r.master.BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly, IsoLevel: pgx.RepeatableRead})
	if e != nil {
		return errors.Join(iamerr.ErrUnavailable, e)
	}
	defer func() {
		if e := rollbackInstallation(ctx, tx); e != nil {
			err = errors.Join(iamerr.ErrUnavailable, err, e)
		}
	}()
	var at time.Time
	var valid bool
	var active []bool
	e = tx.QueryRow(ctx, activeDecisionTargets, granteffect.ProjectorVersion, snapshot.Revision, snapshot.Digest, snapshot.CatalogID, kinds, ids, domain.ClusterSingletonID).Scan(&at, &valid, &active)
	if e != nil || !valid || len(active) != len(targets) {
		return errors.Join(iamerr.ErrUnavailable, e)
	}
	reader := authzcascade.WrapAdmitted(relverdict.NewTransactionAsker(tx, snapshot.Plans, at), personmarks.NewTransaction(tx))
	if err = read(reader, at, active); err != nil {
		return err
	}
	return ctx.Err()
}
