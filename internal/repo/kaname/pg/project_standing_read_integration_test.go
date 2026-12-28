// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build integration

package pg_test

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/corelib/tokenpolicy"
	projectapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/project"
	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/presentedcred"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

func TestProjectReadsWithStandingUserCredential(t *testing.T) {
	ctx := context.Background()
	pool := basicCredPool(t)
	seedBasicOwners(t, pool)
	const person = "usr0000000000000bat2"
	const account = domain.AccountID("acc0000000000000bat1")
	secret := mintUserCredential(t, pool, "uoc_0000000000000bat1", person)

	repo := pg.New(pool, nil)
	p := seedProject(t, ctx, repo, account, "standing-project")
	insertAB(t, ctx, repo, domain.AccessBinding{
		SubjectType: domain.SubjectTypeUser, SubjectID: domain.SubjectID(person),
		RoleID: domain.SystemViewerRoleID, ResourceType: "project", ResourceID: string(p.ID),
	})
	_, err := pool.Exec(ctx, "INSERT INTO kaname.relation_fact(object_type,object_id,relation,subject) VALUES ('project',$1,'v_get',$2)", string(p.ID), "user:"+person)
	require.NoError(t, err)

	plans, err := authzmodel.Shared()
	require.NoError(t, err)
	views := pg.NewPrimaryAccountDecisions(pool, plans).PublicViews(repo)
	get := projectapp.NewGetProjectUseCase(views).WithRelationStore(unusedPageRelations{t})
	list := projectapp.NewListProjectsUseCase(views).WithRelationStore(unusedPageRelations{t})
	handler := projectapp.NewHandler(nil, nil, nil, get, list)
	reader, err := presentedcred.New(presentedcred.Config{
		BasicCredentials: newBasicAuthority(t, pool),
		Issuer:           assertionIssuer, Audience: presentedAudience,
		AllowedAlgorithms: []string{tokenpolicy.AlgES256}, Keys: newIssuanceRig(t, pool).keys,
		Revocations: pg.NewMintedTokenRevocationRepo(pool), RevocationCacheTTL: time.Minute,
	})
	require.NoError(t, err)
	call := metadata.NewIncomingContext(ctx, metadata.Pairs(presentedcred.MetadataKey, "Bearer "+secret))
	invoke := reader.UnaryOver(nil)
	getResult, err := invoke(call, nil, &grpc.UnaryServerInfo{FullMethod: iamv1.ProjectService_Get_FullMethodName},
		func(c context.Context, _ any) (any, error) {
			return handler.Get(c, &iamv1.GetProjectRequest{ProjectId: string(p.ID)})
		})
	require.NoError(t, err)
	got := getResult.(*iamv1.Project)
	require.Equal(t, string(p.ID), got.GetId())
	require.Equal(t, string(account), got.GetAccountId())

	listResult, err := invoke(call, nil, &grpc.UnaryServerInfo{FullMethod: iamv1.ProjectService_List_FullMethodName},
		func(c context.Context, _ any) (any, error) {
			return handler.List(c, &iamv1.ListProjectsRequest{PageSize: 1})
		})
	require.NoError(t, err)
	page := listResult.(*iamv1.ListProjectsResponse)
	require.Len(t, page.GetProjects(), 1)
	require.True(t, proto.Equal(got, page.GetProjects()[0]))
	require.Empty(t, page.GetNextPageToken())
}
