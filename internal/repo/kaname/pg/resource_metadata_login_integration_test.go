// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build integration

package pg_test

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	metadataapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/resource_metadata"
	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

func TestResourceMetadataGetRespectsTheIssuedAccount(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	ctx, pool := catalogPool(t)
	logins := twoOperationLogins(t, pool)
	person := logins.first.ctx.UserID
	require.Equal(t, person, logins.second.ctx.UserID)
	repo := pg.New(pool, nil)
	projectA := seedProject(t, ctx, repo, logins.a, "metadata-login-a")
	projectB := seedProject(t, ctx, repo, logins.b, "metadata-login-b")
	const (
		dotted         = "compute.instance"
		objectA        = "metadata-login/a"
		objectB        = "metadata-login/b"
		missing        = "metadata-login/missing"
		missingGranted = "metadata-login/removed"
		incomplete     = "metadata-login/incomplete"
		conflicting    = "metadata-login/conflicting"
	)
	_, err := pool.Exec(ctx, `INSERT INTO kaname.resource_mirror
		(object_type,object_id,parent_project_id,parent_account_id,labels)
		VALUES ($1,$2,$4,$5,'{"team":"a"}'), ($1,$3,'','','{"team":"b"}'),
		       ($1,$6,$4,'','{"team":"incomplete"}')`,
		dotted, objectA, objectB, projectA.ID, logins.a, incomplete)
	require.NoError(t, err)
	_, err = pool.Exec(ctx, `INSERT INTO kaname.resource_mirror
		(object_type,object_id,parent_project_id,parent_account_id)
		VALUES ($1,$2,$3,$4)`, dotted, conflicting, projectA.ID, logins.b)
	require.NoError(t, err)
	// B's owner is confirmed by its current project chain.
	insertParentEdge(t, ctx, pool, "compute_instance", objectB, "project", string(projectB.ID), 1)
	insertParentEdge(t, ctx, pool, "compute_instance", objectB, "account", string(logins.b), 2)
	_, err = pool.Exec(ctx, `INSERT INTO kaname.relation_fact (object_type,object_id,relation,subject)
		VALUES ('compute_instance',$1,'v_get',$5), ('compute_instance',$2,'v_get',$5),
		       ('compute_instance',$3,'v_get',$5), ('compute_instance',$4,'v_get',$5)`,
		objectA, objectB, missingGranted, incomplete, "user:"+person)
	require.NoError(t, err)

	plans, err := authzmodel.Shared()
	require.NoError(t, err)
	h := metadataapp.NewHandler(pg.NewResourceMetadataRepo(pool, plans))
	request := func(id string) *iamv1.GetResourceMetadataRequest {
		return &iamv1.GetResourceMetadataRequest{ResourceType: dotted, ResourceId: id}
	}
	get := func(t *testing.T, c context.Context, id, label string) {
		t.Helper()
		got, err := h.Get(c, request(id))
		require.NoError(t, err)
		require.Equal(t, dotted, got.GetResourceType())
		require.Equal(t, id, got.GetResourceId())
		require.Equal(t, map[string]string{"team": label}, got.GetLabels())
	}
	for _, tc := range []struct {
		name, own, foreign, label string
		scene                     codeScene
	}{
		{"account-a", objectA, objectB, "a", logins.first},
		{"account-b", objectB, objectA, "b", logins.second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			caller := logins.presented(t, tc.scene)
			get(t, caller, tc.own, tc.label)
			forwarded := callForwardedProjectRead(t, membershipForwardedSession(ctx, tc.scene),
				iamv1.ResourceMetadataService_Get_FullMethodName, request(tc.own),
				func(c context.Context, req any) (any, error) {
					return h.Get(c, req.(*iamv1.GetResourceMetadataRequest))
				})
			require.Equal(t, tc.label, forwarded.(*iamv1.ResourceMetadata).GetLabels()["team"])

			row, denied := h.Get(caller, request(tc.foreign))
			require.Nil(t, row)
			require.Equal(t, codes.PermissionDenied, status.Code(denied))
			for _, absent := range []string{missing, missingGranted, conflicting} {
				row, err := h.Get(caller, request(absent))
				require.Nil(t, row)
				require.True(t, proto.Equal(status.Convert(denied).Proto(), status.Convert(err).Proto()), "%v", err)
			}
		})
	}

	t.Run("global", func(t *testing.T) {
		caller := globalOperationLogin(t, ctx, pool, pool, person, "mdg51")
		get(t, caller, objectA, "a")
		get(t, caller, objectB, "b")
		for _, tc := range []struct {
			id   string
			code codes.Code
		}{
			{missing, codes.PermissionDenied},
			{conflicting, codes.PermissionDenied},
			{missingGranted, codes.NotFound},
			{incomplete, codes.Unavailable},
		} {
			row, err := h.Get(caller, request(tc.id))
			require.Nil(t, row)
			require.Equal(t, tc.code, status.Code(err), "%s: %v", tc.id, err)
		}
		_, err := pool.Exec(ctx, `INSERT INTO kaname.relation_fact (object_type,object_id,relation,subject)
			VALUES ('compute_instance',$1,'v_get',$2)`, conflicting, "user:"+person)
		require.NoError(t, err)
		row, err := h.Get(caller, request(conflicting))
		require.Nil(t, row)
		require.Equal(t, codes.Unavailable, status.Code(err))
	})
}
