// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"testing"

	"github.com/PRO-Robotech/kaname/internal/domain"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/stretchr/testify/require"
)

func TestUserChildGrantInventoryOnFullSourceSnapshot(t *testing.T) {
	for _, name := range []string{"held sources", "missing project owner fact"} {
		t.Run(name, func(t *testing.T) {
			r, owner, scene, principal := childStageFixture(t)
			if name == "held sources" {
				_, err := r.admin.Exec(r.ctx, `INSERT INTO kaname.relation_fact(object_type,object_id,relation,subject)
 VALUES ('project',$1,'account','account:'||$2::text) ON CONFLICT DO NOTHING`, scene.Project, scene.Account)
				require.NoError(t, err)
			} else {
				_, err := r.admin.Exec(r.ctx, `DELETE FROM kaname.relation_fact WHERE object_type='project'
 AND object_id=$1 AND relation='account'`, scene.Project)
				require.NoError(t, err)
			}
			require.NoError(t, owner.PrepareAuthorityBundle(r.ctx, r.bundle))
			fullContractActivate(t, r)
			lease, err := r.runtime.Acquire(r.ctx)
			require.NoError(t, err)
			defer lease.Release()
			in := kaname.UserChildRegistrationInput{ResourceType: "childstage.child", ResourceID: "container-one/inventory-child"}
			got, err := kanamepg.ProbeUserChildGrantInventory(r.ctx, lease.Conn(), r.bundle, in, principal)
			if name == "missing project owner fact" {
				require.ErrorIs(t, err, kaname.ErrSourceUnconfirmed)
				return
			}
			require.NoError(t, err)
			require.Equal(t, []domain.ResourceRef{
				{Type: "childstage_container", ID: "container-one"},
				{Type: "project", ID: scene.Project},
				{Type: "account", ID: scene.Account},
			}, got.Stored)
			require.ElementsMatch(t, append(append([]domain.ResourceRef{}, got.Stored...),
				domain.ResourceRef{Type: "cluster", ID: domain.ClusterSingletonID}), got.Flat)
			require.True(t, got.CurrentRoleHolder)
			require.True(t, got.EmptyChildFactPredicate)
			require.True(t, got.Rechecked)
		})
	}
}
