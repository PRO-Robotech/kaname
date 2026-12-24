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
	"google.golang.org/grpc/status"

	authorizeapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/authorize"
	"github.com/PRO-Robotech/kaname/internal/authzcascade"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/catalog"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/service"
	"github.com/PRO-Robotech/kaname/internal/testsupport/moduleroster"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

func TestAuthorizeEnumerationsRespectTheIssuedAccount(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	ctx := context.Background()
	pool := hsPool(t)
	logins := twoOperationLogins(t, pool)
	person := logins.first.ctx.UserID
	repo := pg.New(pool, nil)
	type area struct {
		first, second *iamv1.ResourceRef
		sa            string
	}
	seed := func(account domain.AccountID, name string) area {
		t.Helper()
		p := seedProject(t, ctx, repo, account, "enum-"+name+"-one")
		q := seedProject(t, ctx, repo, account, "enum-"+name+"-two")
		sa := seedSA(t, ctx, repo, account, "enum-"+name+"-sa")
		_, err := pool.Exec(ctx, `INSERT INTO kaname.relation_fact(object_type,object_id,relation,subject)
			VALUES ('project',$1,'viewer',$2),('project',$1,'viewer',$3),('project',$4,'viewer',$3)`,
			p.ID, "service_account:"+string(sa.ID), "user:"+person, q.ID)
		require.NoError(t, err)
		return area{&iamv1.ResourceRef{Type: "project", Id: string(p.ID)}, &iamv1.ResourceRef{Type: "project", Id: string(q.ID)}, "service_account:" + string(sa.ID)}
	}
	a, b := seed(logins.a, "a"), seed(logins.b, "b")
	_, err := pool.Exec(ctx, `INSERT INTO kaname.relation_fact(object_type,object_id,relation,subject)
		VALUES ('cluster',$1,'system_admin',$2), ('cluster',$1,'viewer',$2)`, domain.ClusterSingletonID, "user:"+person)
	require.NoError(t, err)
	plans, err := authzmodel.Shared()
	require.NoError(t, err)
	primary := pg.NewPrimaryAccountDecisions(pool, plans)
	// The ordinary service port is deliberately unwired. Both the caller
	// verdict and the enumeration must use the current decision snapshot.
	svc := service.NewAuthorizeService(service.AuthorizeServiceConfig{
		AccountDecisions: primary, Relations: &authzcascade.Client{},
	})
	modules := moduleroster.Roster(t)
	h := authorizeapp.NewHandler(svc, nil).WithCallerAuthority(primary).WithModuleRoster(modules)
	setSuspended := func(t *testing.T, on bool) {
		t.Helper()
		tag, err := pool.Exec(ctx, `UPDATE kaname.authority_account_access_state SET suspended=$2,revision=revision+1
			WHERE account_id=$1 AND suspended<>$2`, logins.a, on)
		require.NoError(t, err)
		require.EqualValues(t, 1, tag.RowsAffected())
	}
	list := func(c context.Context, resource *iamv1.ResourceRef) (*iamv1.ListSubjectsResponse, error) {
		return h.ListSubjects(c, &iamv1.ListSubjectsRequest{Resource: resource, Action: "iam.project.viewer"})
	}
	expand := func(c context.Context, resource *iamv1.ResourceRef) (*iamv1.ExpandRelationsResponse, error) {
		return h.ExpandRelations(c, &iamv1.ExpandRelationsRequest{Resource: resource, Relation: "viewer"})
	}
	positive := func(t *testing.T, c context.Context, own area) {
		t.Helper()
		full, err := list(c, own.first)
		require.NoError(t, err)
		require.ElementsMatch(t, []string{own.sa, "user:" + person}, full.GetSubjects())
		require.Empty(t, full.GetNextPageToken())
		tree, err := expand(c, own.first)
		require.NoError(t, err)
		require.ElementsMatch(t, full.GetSubjects(), tree.GetTree().GetLeaves())
		require.False(t, tree.GetTree().GetTruncated())
		sibling, err := list(c, own.second)
		require.NoError(t, err)
		require.Equal(t, []string{"user:" + person}, sibling.GetSubjects())
	}
	for _, tc := range []struct {
		name      string
		login     codeScene
		own, peer area
	}{
		{"account-a", logins.first, a, b},
		{"account-b", logins.second, b, a},
	} {
		t.Run(tc.name, func(t *testing.T) {
			caller := logins.presented(t, tc.login)
			positive(t, caller, tc.own)
			for _, foreign := range []*iamv1.ResourceRef{tc.peer.first, tc.peer.second} {
				page, err := list(caller, foreign)
				require.Equal(t, codes.PermissionDenied, status.Code(err))
				require.Nil(t, page)
				tree, err := expand(caller, foreign)
				require.Equal(t, codes.PermissionDenied, status.Code(err))
				require.Nil(t, tree)
			}
			// A yes/no catalog check cannot authorize disclosure of the roster.
			cluster := &iamv1.ResourceRef{Type: "cluster", Id: domain.ClusterSingletonID}
			_, err := expand(caller, cluster)
			require.Equal(t, codes.PermissionDenied, status.Code(err))
			req := &iamv1.ListSubjectsRequest{Resource: tc.own.first, Action: "iam.project.viewer", SubjectTypeFilter: "user", PageSize: 1}
			first, err := h.ListSubjects(caller, req)
			require.NoError(t, err)
			require.Empty(t, first.GetSubjects())
			require.NotEmpty(t, first.GetNextPageToken(), "the filtered service account must not end the traversal")
			req.PageToken = first.GetNextPageToken()
			req.Resource = tc.own.second
			_, err = h.ListSubjects(caller, req)
			require.Equal(t, codes.InvalidArgument, status.Code(err))
			req.Resource = tc.own.first
			req.SubjectTypeFilter = ""
			_, err = h.ListSubjects(caller, req)
			require.Equal(t, codes.InvalidArgument, status.Code(err))
			req.SubjectTypeFilter = "user"
			req.PageSize = 3
			out := callForwardedProjectRead(t, membershipForwardedSession(ctx, tc.login),
				iamv1.AuthorizeService_ListSubjects_FullMethodName, req,
				func(c context.Context, arg any) (any, error) {
					return h.ListSubjects(c, arg.(*iamv1.ListSubjectsRequest))
				})
			second := out.(*iamv1.ListSubjectsResponse)
			require.Equal(t, []string{"user:" + person}, second.GetSubjects())
			require.Empty(t, second.GetNextPageToken())
		})
	}
	t.Run("session-and-account-revision", func(t *testing.T) {
		caller := logins.presented(t, logins.first)
		req := &iamv1.ListSubjectsRequest{Resource: a.first, Action: "iam.project.viewer", PageSize: 1}
		first, err := h.ListSubjects(caller, req)
		require.NoError(t, err)
		require.Equal(t, []string{a.sa}, first.GetSubjects())
		req.PageToken = first.GetNextPageToken()
		require.NotEmpty(t, req.PageToken)

		s := hsSession(domain.UserID(person), ceremonyPad("az8qw"), time.Now().UTC().Add(-time.Minute))
		s.OperationScope = domain.OperationScope{AccountID: logins.a}
		hsIssue(t, pg.NewHumanSessionRepo(pool), s)
		scene := siblingOf(logins.first.ctx, "az8qw")
		scene.SessionID = string(s.ID)
		other := logins.presented(t, logins.rig.exchangeIn(t, scene, 0x4730))
		positive(t, other, a)
		page, err := h.ListSubjects(other, req)
		require.Equal(t, codes.InvalidArgument, status.Code(err))
		require.Nil(t, page)

		setSuspended(t, true)
		page, err = h.ListSubjects(caller, req)
		require.Equal(t, codes.PermissionDenied, status.Code(err))
		require.Nil(t, page)
		positive(t, logins.presented(t, logins.second), b)
		setSuspended(t, false)
		page, err = h.ListSubjects(caller, req)
		require.Equal(t, codes.InvalidArgument, status.Code(err))
		require.Nil(t, page)
		positive(t, caller, a)
	})
	t.Run("edge-module", func(t *testing.T) {
		policy := authzguard.NewCallerPolicy(true, authzguard.GatewayFrontedInternalRPCs()).WithModuleRoster(modules).Unary()
		edge := moduleroster.IdentityContext("spiffe://" + moduleroster.DomainName + "/ns/kacho/sa/kacho-api-gateway")
		req := &iamv1.ListSubjectsRequest{Resource: a.first, Action: "iam.project.viewer", PageSize: 1}
		listInfo := &grpc.UnaryServerInfo{FullMethod: iamv1.AuthorizeService_ListSubjects_FullMethodName}
		handleList := func(c context.Context, req any) (any, error) {
			return h.ListSubjects(c, req.(*iamv1.ListSubjectsRequest))
		}
		raw, err := policy(edge, req, listInfo, handleList)
		require.NoError(t, err)
		first := raw.(*iamv1.ListSubjectsResponse)
		require.Equal(t, []string{a.sa}, first.GetSubjects())
		require.NotEmpty(t, first.GetNextPageToken())
		req.PageToken = first.GetNextPageToken()
		req.PageSize = 10
		raw, err = policy(edge, req, listInfo, handleList)
		require.NoError(t, err)
		last := raw.(*iamv1.ListSubjectsResponse)
		require.Equal(t, []string{"user:" + person}, last.GetSubjects())
		require.Empty(t, last.GetNextPageToken())

		expandReq := &iamv1.ExpandRelationsRequest{Resource: a.first, Relation: "viewer"}
		expandInfo := &grpc.UnaryServerInfo{FullMethod: iamv1.AuthorizeService_ExpandRelations_FullMethodName}
		raw, err = policy(edge, expandReq, expandInfo, func(c context.Context, req any) (any, error) {
			return h.ExpandRelations(c, req.(*iamv1.ExpandRelationsRequest))
		})
		require.NoError(t, err)
		require.ElementsMatch(t, []string{a.sa, "user:" + person}, raw.(*iamv1.ExpandRelationsResponse).GetTree().GetLeaves())
	})
	t.Run("global", func(t *testing.T) {
		s := hsSession(domain.UserID(person), ceremonyPad("az7qw"), time.Now().UTC().Add(-time.Minute))
		s.OperationScope = domain.OperationScope{Global: true}
		hsIssue(t, pg.NewHumanSessionRepo(pool), s)
		scene := siblingOf(logins.first.ctx, "az7qw")
		scene.SessionID = string(s.ID)
		caller := logins.presented(t, logins.rig.exchangeIn(t, scene, 0x4720))
		positive(t, caller, a)
		positive(t, caller, b)

		t.Run("profile-visibility-revision", func(t *testing.T) {
			halves, err := pg.NewCatalogRepo(pool).ReadCatalogHalves(ctx)
			require.NoError(t, err)
			facts, err := catalog.NewFacts(halves)
			require.NoError(t, err)
			profileService := service.NewAuthorizeService(service.AuthorizeServiceConfig{
				AccountDecisions: primary,
				Catalog:          catalog.Fixed{F: facts},
			})
			profileHandler := authorizeapp.NewHandler(profileService, nil).WithCallerAuthority(primary)
			_, err = pool.Exec(ctx, `INSERT INTO kaname.relation_fact(object_type,object_id,relation,subject)
				VALUES ('iam_user',$1,'v_get',$2),('account',$3,'admin',$4)
				ON CONFLICT DO NOTHING`, person, "user:"+person, logins.a, a.sa)
			require.NoError(t, err)
			req := &iamv1.ListSubjectsRequest{
				Resource: &iamv1.ResourceRef{Type: "iam_user", Id: person},
				Action:   "iam.user.get",
			}
			visible, err := profileHandler.ListSubjects(caller, req)
			require.NoError(t, err)
			require.Contains(t, visible.GetSubjects(), a.sa, "account admin is a holder on the global profile")

			setSuspended(t, true)
			visible, err = profileHandler.ListSubjects(caller, req)
			require.NoError(t, err)
			require.NotContains(t, visible.GetSubjects(), a.sa)
			req.PageSize = 1
			first, err := profileHandler.ListSubjects(caller, req)
			require.NoError(t, err)
			require.NotEmpty(t, first.GetNextPageToken())
			req.PageToken = first.GetNextPageToken()

			setSuspended(t, false)
			page, err := profileHandler.ListSubjects(caller, req)
			require.Equal(t, codes.InvalidArgument, status.Code(err))
			require.Nil(t, page)
			req.PageToken, req.PageSize = "", 0
			visible, err = profileHandler.ListSubjects(caller, req)
			require.NoError(t, err)
			require.Contains(t, visible.GetSubjects(), a.sa)
		})
	})
}

// A restored recipient can sort before a position already visited by a
// different, still authorized administrator. The administrator's own login
// has not changed. Only the roster in the affected account must restart.
func TestAuthorizeEnumerationCursorTracksRestoredRecipient(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	ctx := context.Background()
	pool := hsPool(t)
	logins := operationLoginsWithScope(t, pool, true)
	caller := logins.presented(t, logins.first)
	viewer := logins.first.ctx.UserID
	repo := pg.New(pool, nil)
	// ListSubjects also applies the independent verified-email gate.
	recipient := domain.UserID(ceremonyScene(t, ctx, pool, "rstr7").UserID)
	a, b := logins.b, logins.a
	seedMembership(t, ctx, pool, recipient, a, "ACTIVE")
	seedMembership(t, ctx, pool, recipient, b, "ACTIVE")
	_, err := pool.Exec(ctx, `INSERT INTO kaname.relation_fact(object_type,object_id,relation,subject)
  VALUES ('cluster',$1,'system_admin',$2),('cluster',$1,'viewer',$2)`, domain.ClusterSingletonID, "user:"+viewer)
	require.NoError(t, err)
	seed := func(account domain.AccountID, tag string) (*iamv1.ResourceRef, string) {
		t.Helper()
		p := seedProject(t, ctx, repo, account, "enum-member-"+tag)
		sa := seedSA(t, ctx, repo, account, "enum-member-sa-"+tag)
		machine := "service_account:" + string(sa.ID)
		_, err := pool.Exec(ctx, `INSERT INTO kaname.relation_fact(object_type,object_id,relation,subject)
      VALUES ('project',$1,'viewer',$2),('project',$1,'viewer',$3),('project',$1,'viewer',$4)`,
			p.ID, machine, "user:"+viewer, "user:"+string(recipient))
		require.NoError(t, err)
		return &iamv1.ResourceRef{Type: "project", Id: string(p.ID)}, machine
	}
	one, saA := seed(a, "first")
	two, saB := seed(b, "second")
	plans, err := authzmodel.Shared()
	require.NoError(t, err)
	primary := pg.NewPrimaryAccountDecisions(pool, plans)
	svc := service.NewAuthorizeService(service.AuthorizeServiceConfig{
		AccountDecisions: primary, Relations: &authzcascade.Client{},
	})
	h := authorizeapp.NewHandler(svc, nil).WithCallerAuthority(primary).WithModuleRoster(moduleroster.Roster(t))
	read := func(ref *iamv1.ResourceRef, size int64, token string) (*iamv1.ListSubjectsResponse, error) {
		return h.ListSubjects(caller, &iamv1.ListSubjectsRequest{
			Resource: ref, Action: "iam.project.viewer", PageSize: size, PageToken: token,
		})
	}
	first := func(ref *iamv1.ResourceRef, sa string) string {
		t.Helper()
		p, err := read(ref, 1, "")
		require.NoError(t, err)
		require.Equal(t, []string{sa}, p.GetSubjects())
		require.NotEmpty(t, p.GetNextPageToken())
		return p.GetNextPageToken()
	}
	change := func(op string, rev int, stop bool) {
		t.Helper()
		var id string
		require.NoError(t, pool.QueryRow(ctx, `SELECT kaname_history.record_membership_access(
       $1,sha256(convert_to($2,'UTF8')),$2,i.membership_id,i.account_id,i.user_id,
       i.generation,$3,$4,CASE WHEN $4 THEN 'ABUSE' ELSE 'ABUSE_RESOLVED' END)
     FROM kaname_history.membership_instances i WHERE i.account_id=$5 AND i.user_id=$6`,
			viewer, op, rev, stop, a, recipient).Scan(&id))
		require.Equal(t, op, id)
	}
	before, err := read(one, 10, "")
	require.NoError(t, err)
	require.ElementsMatch(t, []string{saA, "user:" + viewer, "user:" + string(recipient)}, before.GetSubjects())
	initialA, initialB := first(one, saA), first(two, saB)
	change("pause-recipient", 0, true)
	// ListSubjects emits a continuation whenever the raw page fills.
	// Leave room for both people to establish that one is now absent.
	narrowed, err := read(one, 3, initialA)
	require.NoError(t, err)
	require.Equal(t, []string{"user:" + viewer}, narrowed.GetSubjects())
	require.Empty(t, narrowed.GetNextPageToken())
	pausedA := first(one, saA)
	change("restore-recipient", 1, false)
	for _, token := range []string{initialA, pausedA} {
		p, err := read(one, 1, token)
		require.Equal(t, codes.InvalidArgument, status.Code(err))
		require.Nil(t, p)
	}
	resumed, err := read(one, 10, "")
	require.NoError(t, err)
	require.ElementsMatch(t, []string{saA, "user:" + viewer, "user:" + string(recipient)}, resumed.GetSubjects())
	require.Empty(t, resumed.GetNextPageToken())
	var other []string
	token := initialB
	for n := 0; token != "" && n < 3; n++ {
		p, err := read(two, 1, token)
		require.NoError(t, err)
		other = append(other, p.GetSubjects()...)
		token = p.GetNextPageToken()
	}
	require.Empty(t, token)
	require.ElementsMatch(t, []string{"user:" + viewer, "user:" + string(recipient)}, other)
}
