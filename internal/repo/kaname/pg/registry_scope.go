// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/PRO-Robotech/kaname/internal/authzsnapshot"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
)

// The primary key of resource_parent_edge includes depth. The depth-one row
// identifies the only direct parent. A name prefix or a transitive edge does not.
const registryScopeSQL = `
 SELECT transaction_timestamp(),
        EXISTS (SELECT 1` + activePublicationHead + `
             AND head.revision=$2 AND head.digest=$3 AND bundle.catalog_id=$4),
        EXISTS (
         SELECT 1
           FROM kaname.catalog_resource parent
           JOIN kaname.resource_mirror root ON root.object_type=parent.dotted AND root.object_id=$5
          JOIN kaname.projects p ON p.id=coalesce(nullif(root.parent_project_id,''),
               (SELECT e.parent_id FROM kaname.resource_parent_edge e
                 WHERE e.object_type=parent.object_type AND e.object_id=root.object_id
                   AND e.parent_type='project' ORDER BY e.depth LIMIT 1))
           JOIN kaname.active_account_ids ok ON ok.account_id=p.account_id
          WHERE parent.live AND parent.object_type='registry_registry'
            AND root.parent_account_id IN ('',p.account_id)
            AND NOT EXISTS (SELECT 1 FROM kaname.resource_parent_edge e
               WHERE e.object_type=parent.object_type AND e.object_id=root.object_id
                 AND ((e.parent_type='project' AND e.parent_id<>p.id) OR (e.parent_type='account' AND e.parent_id<>p.account_id)))
            AND ($6::text='' OR EXISTS (
             SELECT 1
               FROM kaname.catalog_resource child
               JOIN kaname.resource_mirror repo ON repo.object_type=child.dotted AND repo.object_id=$6
               JOIN kaname.resource_parent_edge edge ON edge.object_type=child.object_type
                   AND edge.object_id=repo.object_id AND edge.depth=1
                   AND edge.parent_type=parent.object_type AND edge.parent_id=root.object_id
              WHERE child.live AND child.object_type='registry_repository'
                AND repo.parent_project_id IN ('',p.id)
                AND repo.parent_account_id IN ('',p.account_id)
                AND NOT EXISTS (SELECT 1 FROM kaname.resource_parent_edge e
                  WHERE e.object_type=child.object_type AND e.object_id=repo.object_id
                    AND ((e.parent_type='project' AND e.parent_id<>p.id) OR (e.parent_type='account' AND e.parent_id<>p.account_id)))
            ))
        )`

// WithRegistryScope выполняет проверку прав на том же снимке, что и проверку
// принадлежности. Смена реестра между двумя чтениями не расширяет область.
func (r *Repository) WithRegistryScope(ctx context.Context, registryID, repositoryID string, check func(pgx.Tx, time.Time) error) (err error) {
	snapshot, ok := authzsnapshot.FromContext(ctx)
	if !ok || r == nil || r.master == nil || check == nil {
		return iamerr.ErrUnavailable
	}
	if registryID == "" {
		return iamerr.ErrPermissionDenied
	}
	tx, err := r.master.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return errors.Join(iamerr.ErrUnavailable, err)
	}
	defer func() {
		if e := rollbackInstallation(ctx, tx); e != nil {
			err = errors.Join(iamerr.ErrUnavailable, e)
		}
	}()
	var confirmed, belongs bool
	var at time.Time
	if err := tx.QueryRow(ctx, registryScopeSQL, granteffect.ProjectorVersion, snapshot.Revision, snapshot.Digest, snapshot.CatalogID, registryID, repositoryID).Scan(&at, &confirmed, &belongs); err != nil {
		return errors.Join(iamerr.ErrUnavailable, err)
	}
	if !confirmed {
		return iamerr.ErrUnavailable
	}
	if !belongs {
		return iamerr.ErrPermissionDenied
	}
	return check(tx, at)
}
