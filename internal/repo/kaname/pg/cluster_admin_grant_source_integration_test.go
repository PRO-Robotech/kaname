// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"errors"
	"testing"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/bootstrap_token"
	clusterapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/cluster"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/service"
	"github.com/PRO-Robotech/kaname/internal/testsupport/bindingset"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestClusterAdminGrantRequiresExactHeldSource(t *testing.T) {
	t.Run("canonical human", func(t *testing.T) {
		f := newClusterParticipantFixture(t, true)
		f.grant.RequireAdminDecision()
		require.NoError(t, clusterFinalCall(f, f.ctx(), false))
		clusterFinalActive(t, f, true)
		require.Equal(t, 1, f.auditCount(t, f.target))

		// Revoke's held Method check accepts the same current human source.
		methodAccepted := errors.New("held Method accepted")
		_, err := f.participant.RunAdminDecision(f.ctx(), clusterapp.AdminDecisionIntent{
			Action: clusterapp.AdminActionRevoke,
			Actor:  domain.Subject{Type: domain.SubjectTypeUser, ID: domain.SubjectID(f.actor)},
			Target: domain.Subject{Type: domain.SubjectTypeUser, ID: domain.SubjectID(f.target)},
		}, func(context.Context, service.Tx) (domain.ClusterAdminGrant, error) {
			return domain.ClusterAdminGrant{}, methodAccepted
		})
		require.ErrorIs(t, err, methodAccepted)
		clusterFinalActive(t, f, true)
		require.Equal(t, 1, f.auditCount(t, f.target))
	})

	t.Run("roleless bootstrap machine and expiry", func(t *testing.T) {
		f := newClusterParticipantFixture(t, false)
		f.grant.RequireAdminDecision()
		sa := bootstrap_token.DeriveIdentity().SvaID
		actor := operations.WithPrincipal(f.r.ctx, operations.Principal{Type: "service_account", ID: sa})
		var canonical bool
		require.NoError(t, f.r.admin.QueryRow(f.r.ctx, `SELECT EXISTS (
			SELECT FROM kaname.cluster_admin_grants WHERE subject_type='service_account' AND subject_id=$1)`, sa).Scan(&canonical))
		require.False(t, canonical, "the stock roleless binding is the sole source")
		tag, err := f.r.admin.Exec(f.r.ctx, `UPDATE kaname.access_bindings
			SET created_at=clock_timestamp()-interval '2 hours',expires_at=clock_timestamp()-interval '1 hour'
			WHERE role_id IS NULL AND is_system AND granted_relation='system_admin'
			AND resource_type='cluster' AND resource_id=$2 AND subject_type='service_account' AND subject_id=$1`, sa, domain.ClusterSingletonID)
		require.NoError(t, err)
		require.EqualValues(t, 1, tag.RowsAffected())
		allowed, err := (delegationNativeDoor{f.r}).Check(f.r.ctx, "service_account:"+sa, "system_admin", "cluster:"+domain.ClusterSingletonID)
		require.NoError(t, err)
		require.True(t, allowed, "the exact native fact still exists after expiration")
		require.Equal(t, codes.PermissionDenied, status.Code(clusterFinalCall(f, actor, false)))
		f.assertAbsent(t)

		tag, err = f.r.admin.Exec(f.r.ctx, `UPDATE kaname.access_bindings SET expires_at=NULL
			WHERE role_id IS NULL AND is_system AND granted_relation='system_admin'
			AND resource_type='cluster' AND resource_id=$2 AND subject_type='service_account' AND subject_id=$1`, sa, domain.ClusterSingletonID)
		require.NoError(t, err)
		require.EqualValues(t, 1, tag.RowsAffected())
		require.NoError(t, lifecycleOwner(f.r).ActivateAuthorityBundle(f.r.ctx, f.r.bundle))
		require.NoError(t, clusterFinalCall(f, actor, false))
		clusterFinalActive(t, f, true)
		require.Equal(t, 1, f.auditCount(t, f.target))
	})

	t.Run("stale role fact supplies neither method", func(t *testing.T) {
		f := newClusterParticipantFixture(t, false)
		f.grant.RequireAdminDecision()
		tx := tokenStorageTx(t, f.r.ctx, f.r.admin)
		tag, err := tx.Exec(f.r.ctx, `DELETE FROM kaname.cluster_admin_grants WHERE subject_type='user' AND subject_id=$1`, f.actor)
		require.NoError(t, err)
		require.EqualValues(t, 1, tag.RowsAffected())
		// Fault injection: a stale system_admin ledger entry survives on an
		// authored role carrier. Authored roles do not emit this cluster fact.
		binding := ids.NewID("acb")
		_, err = tx.Exec(f.r.ctx, bindingset.With(`INSERT INTO kaname.access_bindings
			(id,subject_type,subject_id,role_id,resource_type,resource_id,scope,status,target)
			VALUES($1,'user',$2,$3,'cluster',$4,$5,'ACTIVE','{"allInScope":true}'::jsonb)`),
			binding, f.actor, domain.ClusterAdminRoleID, domain.ClusterSingletonID, int16(domain.ScopeCluster))
		require.NoError(t, err)
		fact := service.RelationTuple{User: "user:" + f.actor, Relation: "system_admin", Object: "cluster:" + domain.ClusterSingletonID}
		_, err = tx.Exec(f.r.ctx, `INSERT INTO kaname.access_binding_emitted_tuples
			(binding_id,member_object_type,member_object_id,fga_user,relation,object,source)
			VALUES($1,'','',$2,$3,$4,'binding')`, binding, fact.User, fact.Relation, fact.Object)
		require.NoError(t, err)
		require.NoError(t, kanamepg.NewFGAOutboxEmitter().EmitWriteTx(f.r.ctx, tx, []service.RelationTuple{fact}))
		require.NoError(t, tx.Commit(f.r.ctx))
		require.NoError(t, lifecycleOwner(f.r).ActivateAuthorityBundle(f.r.ctx, f.r.bundle))
		f.native(t, f.actor, true)

		called := false
		_, err = f.participant.RunAdminDecision(f.ctx(), clusterapp.AdminDecisionIntent{
			Action: clusterapp.AdminActionRevoke,
			Actor:  domain.Subject{Type: domain.SubjectTypeUser, ID: domain.SubjectID(f.actor)},
			Target: domain.Subject{Type: domain.SubjectTypeUser, ID: domain.SubjectID(f.target)},
		}, func(context.Context, service.Tx) (domain.ClusterAdminGrant, error) {
			called = true
			return domain.ClusterAdminGrant{}, errors.New("unexpected revoke callback")
		})
		require.Equal(t, codes.Unavailable, status.Code(err))
		require.False(t, called, "unconfirmed Method source cannot reach the revoke callback")
		require.Equal(t, codes.PermissionDenied, status.Code(clusterFinalCall(f, f.ctx(), false)))
		f.assertAbsent(t)
	})
}
