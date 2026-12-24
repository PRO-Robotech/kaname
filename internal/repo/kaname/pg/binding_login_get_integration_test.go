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
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/corelib/principalwire"
	abapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/edgecredential"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

func TestAccessBindingGetRespectsTheIssuedAccount(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	ctx := context.Background()
	pool := hsPool(t)
	logins := twoOperationLogins(t, pool)
	person := logins.first.ctx.UserID
	require.Equal(t, person, logins.second.ctx.UserID)
	repo := pg.New(pool, nil)
	projectA := seedProject(t, ctx, repo, logins.a, "binding-read-a")
	projectB := seedProject(t, ctx, repo, logins.b, "binding-read-b")
	seed := func(kind domain.ResourceType, ref string, role domain.RoleID) domain.AccessBinding {
		t.Helper()
		return insertAB(t, ctx, repo, domain.AccessBinding{
			SubjectType: domain.SubjectTypeUser, SubjectID: domain.SubjectID(person),
			RoleID: role, ResourceType: kind, ResourceID: ref,
		})
	}
	accountA := seed("account", string(logins.a), domain.SystemViewerRoleID)
	accountB := seed("account", string(logins.b), domain.SystemViewerRoleID)
	projectBindingA := seed("project", string(projectA.ID), domain.SystemViewerRoleID)
	projectBindingB := seed("project", string(projectB.ID), domain.SystemViewerRoleID)
	cluster := seed("cluster", domain.ClusterSingletonID, systemRoleID("view"))

	w, err := repo.Writer(ctx)
	require.NoError(t, err)
	defer func() { _ = w.Rollback(ctx) }()
	revoker := domain.UserID(person)
	projectBindingB, err = w.AccessBindingsW().TransitionStatus(ctx, projectBindingB.ID,
		[]domain.AccessBindingStatus{domain.AccessBindingStatusActive}, domain.AccessBindingStatusRevoked, &revoker)
	require.NoError(t, err)
	require.NoError(t, w.Commit(ctx))
	require.Equal(t, domain.AccessBindingStatusRevoked, projectBindingB.Status)
	targets := []struct {
		binding domain.AccessBinding
		account domain.AccountID
	}{
		{accountA, logins.a}, {accountB, logins.b},
		{projectBindingA, logins.a}, {projectBindingB, logins.b},
		{cluster, ""},
	}
	for _, target := range targets {
		_, err := pool.Exec(ctx, `INSERT INTO kaname.relation_fact(object_type,object_id,relation,subject)
			VALUES ('iam_access_binding',$1,'v_get',$2)`, target.binding.ID, "user:"+person)
		require.NoError(t, err)
	}

	session := hsSession(domain.UserID(person), ceremonyPad("b1nd7"), time.Now().UTC().Add(-time.Minute))
	session.OperationScope = domain.OperationScope{Global: true}
	hsIssue(t, pg.NewHumanSessionRepo(pool), session)
	ceremony := siblingOf(logins.first.ctx, "b1nd7")
	ceremony.SessionID = string(session.ID)
	global := logins.rig.exchangeIn(t, ceremony, 0x4570)

	plans, err := authzmodel.Shared()
	require.NoError(t, err)
	primary := pg.NewPrimaryAccountDecisions(pool, plans)
	outside := unusedPageRelations{t}
	get := abapp.NewGetAccessBindingUseCase(primary.PublicViews(repo)).
		WithRelationStore(outside, nil).WithRelationQueries(outside)
	handler := abapp.NewHandler(nil, nil, get, nil, nil, nil, nil)
	door, err := authzguard.NewOwnDoor(authzguard.OwnDoorOptions{SelfCheck: outside, ObjectDecisions: primary})
	require.NoError(t, err)
	const method = iamv1.AccessBindingService_Get_FullMethodName
	info := &grpc.UnaryServerInfo{FullMethod: method}
	invoke := func(ctx context.Context, req any) (any, error) {
		return handler.Get(ctx, req.(*iamv1.GetAccessBindingRequest))
	}
	for _, test := range []struct {
		name    string
		login   codeScene
		account domain.AccountID
	}{
		{"account-a", logins.first, logins.a},
		{"account-b", logins.second, logins.b},
		{"global", global, ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			caller := logins.presented(t, test.login)
			forwarded := metadata.NewIncomingContext(ctx, metadata.Pairs(
				principalwire.MetaPrincipalType, "user", principalwire.MetaPrincipalID, person,
				edgecredential.MetaSessionID, test.login.ctx.SessionID,
			))
			missing := ids.NewID(domain.PrefixAccessBinding)
			_, miss := get.Execute(caller, domain.AccessBindingID(missing))
			require.Equal(t, codes.PermissionDenied, status.Code(miss))
			_, missAtDoor := door.Unary()(caller, &iamv1.GetAccessBindingRequest{AccessBindingId: missing}, info, invoke)
			require.Equal(t, codes.NotFound, status.Code(missAtDoor))
			for _, target := range targets {
				row, err := get.Execute(caller, target.binding.ID)
				req := &iamv1.GetAccessBindingRequest{AccessBindingId: string(target.binding.ID)}
				response, doorErr := door.Unary()(caller, req, info, invoke)
				if test.account != "" && test.account != target.account {
					require.Equal(t, status.Convert(miss).Proto(), status.Convert(err).Proto())
					require.Equal(t, codes.NotFound, status.Code(doorErr))
					require.Equal(t, "AccessBinding "+req.GetAccessBindingId()+" not found", status.Convert(doorErr).Message())
					continue
				}
				require.NoError(t, err)
				require.Equal(t, target.binding.ID, row.ID)
				require.Equal(t, target.binding.Status, row.Status)
				require.NoError(t, doorErr)
				pb := response.(*iamv1.AccessBinding)
				require.Equal(t, req.GetAccessBindingId(), pb.GetId())
				if target.binding.Status == domain.AccessBindingStatusRevoked {
					require.Equal(t, iamv1.AccessBinding_REVOKED, pb.GetStatus())
				}
				sid := callForwardedProjectRead(t, forwarded, method, req, func(c context.Context, req any) (any, error) {
					return door.Unary()(c, req, info, invoke)
				})
				require.True(t, proto.Equal(pb, sid.(*iamv1.AccessBinding)))
			}
		})
	}
}
