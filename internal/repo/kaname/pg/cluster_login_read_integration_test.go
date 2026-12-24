// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build integration

package pg_test

import (
	"context"
	"testing"

	"github.com/PRO-Robotech/corelib/operations"
	clusterapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/cluster"
	clusterpublicapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/clusterpublic"
	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestClusterReadTwinsRequireGlobalLogin(t *testing.T) {
	ctx := context.Background()
	pool := hsPool(t)
	logins := operationLoginsWithScope(t, pool, true)
	global := logins.presented(t, logins.first)
	scoped := logins.presented(t, logins.second)
	person := logins.first.ctx.UserID
	require.Equal(t, person, logins.second.ctx.UserID)

	repo := pg.New(pool, nil)
	sa := seedSA(t, ctx, repo, logins.a, "cluster-read-admin")
	machine := operations.WithPrincipal(ctx, operations.Principal{Type: "service_account", ID: string(sa.ID)})
	grantWriter := pg.NewClusterAdminGrantWriter(pool)
	tx := mustBeginTx(t, ctx, pool)
	defer func() { _ = tx.Rollback(ctx) }()
	for _, s := range []struct {
		kind domain.GrantSubjectType
		id   string
	}{
		{domain.GrantSubjectTypeUser, person},
		{domain.GrantSubjectTypeServiceAccount, string(sa.ID)},
	} {
		_, created, err := grantWriter.Grant(ctx, tx, s.kind, domain.SubjectID(s.id), person)
		require.NoError(t, err)
		require.True(t, created)
		_, err = tx.Exec(ctx, "INSERT INTO kaname.relation_fact(object_type,object_id,relation,subject) VALUES ('cluster',$1,'system_admin',$2)",
			domain.ClusterSingletonID, string(s.kind)+":"+s.id)
		require.NoError(t, err)
	}
	require.NoError(t, tx.Commit(ctx))

	plans, err := authzmodel.Shared()
	require.NoError(t, err)
	views := pg.NewPrimaryAccountDecisions(pool, plans).PublicViews(repo)
	internal := clusterapp.NewHandler(nil, nil, nil, nil).WithReadSnapshot(views)
	public := clusterpublicapp.NewHandler(internal)
	type reader interface {
		Get(context.Context, *iamv1.GetClusterRequest) (*iamv1.Cluster, error)
		ListAdmins(context.Context, *iamv1.ListClusterAdminsRequest) (*iamv1.ListClusterAdminsResponse, error)
	}
	twins := []struct {
		name string
		read reader
	}{{"internal", internal}, {"public", public}}

	requireAllowed := func(t *testing.T, r reader, caller context.Context, wantSubjects ...string) {
		t.Helper()
		cluster, err := r.Get(caller, &iamv1.GetClusterRequest{})
		require.NoError(t, err)
		require.Equal(t, domain.ClusterSingletonID, cluster.GetId())
		resp, err := r.ListAdmins(caller, &iamv1.ListClusterAdminsRequest{})
		require.NoError(t, err)
		admins := make(map[string]iamv1.ClusterGrantSubjectType)
		for _, admin := range resp.GetAdmins() {
			admins[admin.GetSubjectId()] = admin.GetSubjectType()
		}
		require.Equal(t, iamv1.ClusterGrantSubjectType_SERVICE_ACCOUNT, admins[string(sa.ID)])
		for _, subject := range wantSubjects {
			require.Equal(t, iamv1.ClusterGrantSubjectType_USER, admins[subject])
		}
		if len(wantSubjects) == 0 {
			require.NotContains(t, admins, person)
		}
	}
	requireDenied := func(t *testing.T, r reader, caller context.Context) {
		t.Helper()
		_, err := r.Get(caller, &iamv1.GetClusterRequest{})
		require.Equal(t, codes.PermissionDenied, status.Code(err))
		_, err = r.ListAdmins(caller, &iamv1.ListClusterAdminsRequest{})
		require.Equal(t, codes.PermissionDenied, status.Code(err))
	}
	for _, twin := range twins {
		t.Run(twin.name, func(t *testing.T) {
			requireAllowed(t, twin.read, global, person)
			requireDenied(t, twin.read, scoped)
			requireAllowed(t, twin.read, machine, person)
		})
	}

	revokeTx := mustBeginTx(t, ctx, pool)
	defer func() { _ = revokeTx.Rollback(ctx) }()
	_, err = grantWriter.Revoke(ctx, revokeTx, domain.GrantSubjectTypeUser, domain.SubjectID(person), string(sa.ID))
	require.NoError(t, err)
	_, err = revokeTx.Exec(ctx, "DELETE FROM kaname.relation_fact WHERE object_type='cluster' AND object_id=$1 AND relation='system_admin' AND subject=$2",
		domain.ClusterSingletonID, "user:"+person)
	require.NoError(t, err)
	require.NoError(t, revokeTx.Commit(ctx))
	for _, twin := range twins {
		t.Run(twin.name+" after revoke", func(t *testing.T) {
			requireDenied(t, twin.read, global)
			requireAllowed(t, twin.read, machine)
		})
	}
}
