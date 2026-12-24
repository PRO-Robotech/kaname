// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"errors"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/PRO-Robotech/corelib/subscription"

	"github.com/PRO-Robotech/kaname/internal/authzfilter"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/subscriptionjournal"
)

// The event and the model used to authorize it must come from the same
// primary snapshot. Never substitute the most recent row for the requested
// position. A later occupant of this ID, project or account is unrelated.
const subscriptionOriginSQL = `
 SELECT o.generation IS NOT NULL,
 CASE WHEN j.event_type<>'DELETED' THEN
   EXISTS (SELECT FROM kaname.operation_live_target(o.native,o.target) t
      WHERE t.generation=o.generation
        AND t.account_id IS NOT DISTINCT FROM o.account_id
        AND t.account_generation IS NOT DISTINCT FROM o.account_generation
        AND t.project_id IS NOT DISTINCT FROM NULLIF(j.project_id,'')
        AND t.project_generation IS NOT DISTINCT FROM o.project_generation
        AND (t.account_id IS NULL OR EXISTS (SELECT FROM kaname.active_account_ids a WHERE a.account_id=t.account_id)))
 ELSE
   NOT EXISTS (SELECT FROM ONLY kaname.operation_live_instances i
                WHERE i.object_type=o.native AND i.object_id=o.target)
 END,
 CASE WHEN j.event_type='DELETED' THEN ARRAY(
    SELECT DISTINCT x.type||':'||x.id
    FROM jsonb_to_recordset(j.scope) AS x(type text,id text)
    WHERE CASE x.type
     WHEN 'cluster' THEN x.id=(SELECT id FROM ONLY kaname.clusters) AND j.project_id='' AND j.resource_kind IN ('account','iam_role','iam_access_binding')
     WHEN 'account' THEN EXISTS (
         SELECT FROM ONLY kaname.operation_live_instances i JOIN kaname.active_account_ids a ON a.account_id=i.object_id
          WHERE i.object_type='iam.account' AND i.object_id=x.id
            AND CASE WHEN j.resource_kind='iam_user' THEN i.generation::text=o.removed_memberships->>x.id
                     ELSE o.account_id=x.id AND o.account_generation=i.generation END)
     WHEN 'project' THEN x.id=j.project_id AND EXISTS (
         SELECT FROM kaname.operation_live_target('iam.project',x.id) t JOIN kaname.active_account_ids a ON a.account_id=t.account_id
          WHERE t.generation=o.project_generation AND t.account_id=o.account_id AND t.account_generation=o.account_generation)
     ELSE false END
 ) ELSE ARRAY[]::text[] END
 FROM ONLY kaname.resource_journal j
 LEFT JOIN kaname.subscription_origin o ON o.sequence_no=j.sequence_no AND o.target=j.resource_id
 WHERE j.sequence_no=$1 AND j.resource_kind=$2 AND j.resource_id=$3 AND j.project_id=$4 AND j.event_type=$5`

func (r *PrimaryAccountDecisions) SubscriptionVisible(ctx context.Context, subject string, row subscription.Row) (allowed bool, err error) {
	// Match the journal narrower and the stream's project check, even
	// when a live project is readable separately through Project.Get.
	reader, _, err := r.beginPublicRead(ctx, false)
	if err != nil {
		return false, err
	}
	defer func() {
		if e := rollbackInstallation(ctx, reader.tx); e != nil {
			allowed = false
			err = errors.Join(iamerr.ErrUnavailable, e)
		}
	}()
	var proven, valid bool
	var anchors []string
	err = reader.tx.QueryRow(ctx, subscriptionOriginSQL, row.Position, row.Kind, row.ID, row.ProjectID, row.Change).Scan(&proven, &valid, &anchors)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && !proven) {
		return false, subscriptionjournal.ErrPositionGone
	}
	if err != nil || !valid {
		return false, err
	}
	if row.Change != "DELETED" {
		visible, e := authzfilter.VisibleSet(ctx, reader, subject, row.Kind, []string{row.ID})
		return visible[row.ID], e
	}
	// Exact removal anchors survive the deletion of the object's facts.
	// Multiple captured memberships belong to one person. Ask for them
	// in bounded batches, never one database round trip per membership.
	for len(anchors) > 0 {
		batch := anchors[:min(100, len(anchors))]
		anchors = anchors[len(batch):]
		kind, _, ok := strings.Cut(batch[0], ":")
		if !ok {
			return false, iamerr.ErrUnavailable
		}
		for _, relation := range authzfilter.RelationsFor(kind) {
			visible, e := reader.BatchCheckWithContext(ctx, subject, relation, batch, nil)
			if e != nil || len(visible) != len(batch) {
				return false, errors.Join(iamerr.ErrUnavailable, e)
			}
			for _, v := range visible {
				if v {
					return true, nil
				}
			}
		}
	}
	return false, nil
}
