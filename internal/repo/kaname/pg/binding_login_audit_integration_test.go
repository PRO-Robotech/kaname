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
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/corelib/ids"
	bindingapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

func TestBindingAuditRespectsTheIssuedAccount(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	ctx := context.Background()
	pool := hsPool(t)
	logins := twoOperationLogins(t, pool)
	person := logins.first.ctx.UserID
	repo := pg.New(pool, nil)
	type area struct {
		account          domain.AccountID
		project          domain.ProjectID
		group            domain.GroupID
		custom           domain.RoleID
		direct, viaGroup domain.AccessBindingID
		member           domain.UserID
	}
	seed := func(account domain.AccountID, name string) area {
		t.Helper()
		group := seedGroup(t, ctx, repo, account, "audit-group-"+name)
		p := seedProject(t, ctx, repo, account, "audit-project-"+name)
		q := seedProject(t, ctx, repo, account, "audit-sibling-"+name)
		custom := seedProjectRole(t, ctx, pool, p.ID, "audit_project_"+name)
		member := lmPeople(t, pool, "aud"+name, 2)[1]
		seedMembership(t, ctx, pool, member, account, "ACTIVE")
		_, err := pool.Exec(ctx, `INSERT INTO kaname.group_members(group_id,member_type,member_id)
			VALUES($1,'user',$2),($1,'user',$3)`, group.ID, person, member)
		require.NoError(t, err)
		_, err = pool.Exec(ctx, `INSERT INTO kaname.relation_fact(object_type,object_id,relation,subject)
			VALUES ('account',$1,'viewer',$2)`, account, "group:"+string(group.ID)+"#member")
		require.NoError(t, err)
		direct := insertAB(t, ctx, repo, domain.AccessBinding{
			SubjectType: domain.SubjectTypeUser, SubjectID: domain.SubjectID(person),
			RoleID: custom, ResourceType: "project", ResourceID: string(p.ID),
		})
		via := insertAB(t, ctx, repo, domain.AccessBinding{
			SubjectType: domain.SubjectTypeGroup, SubjectID: domain.SubjectID(group.ID),
			RoleID: domain.SystemViewerRoleID, ResourceType: "project", ResourceID: string(q.ID),
		})
		return area{account, p.ID, group.ID, custom, direct.ID, via.ID, member}
	}
	a, b := seed(logins.a, "a"), seed(logins.b, "b")
	foreign := seedGroup(t, ctx, repo, logins.b, "audit-no-local-grants")
	missing := ids.NewID(domain.PrefixGroup)
	_, err := pool.Exec(ctx, `INSERT INTO kaname.relation_fact(object_type,object_id,relation,subject)
		VALUES ('cluster',$1,'system_admin',$2)`, domain.ClusterSingletonID, "user:"+person)
	require.NoError(t, err)
	plans, err := authzmodel.Shared()
	require.NoError(t, err)
	primary := pg.NewPrimaryAccountDecisions(pool, plans)
	views := primary.PublicViews(repo)
	outside := unusedPageRelations{t}
	priv := bindingapp.NewListSubjectPrivilegesUseCase(views).WithRelationStore(outside, nil).WithRelationQueries(outside)
	bySubject := bindingapp.NewListBySubjectUseCase(views).WithRelationStore(outside, nil).WithRelationQueries(outside)
	h := bindingapp.NewHandler(nil, nil, nil, nil, bySubject, nil, priv).
		WithListAssignableRoles(bindingapp.NewListAssignableRolesUseCase(views).WithRelationStore(outside, nil)).
		WithExpandAccess(bindingapp.NewExpandAccessUseCase(primary, nil))
	door, err := authzguard.NewOwnDoor(authzguard.OwnDoorOptions{SelfCheck: outside, ObjectDecisions: primary})
	require.NoError(t, err)
	palette := func(c context.Context, req *iamv1.ListAssignableRolesRequest) (*iamv1.ListAssignableRolesResponse, error) {
		info := &grpc.UnaryServerInfo{FullMethod: iamv1.AccessBindingService_ListAssignableRoles_FullMethodName}
		out, err := door.Unary()(c, req, info, func(ctx context.Context, arg any) (any, error) {
			return h.ListAssignableRoles(ctx, arg.(*iamv1.ListAssignableRolesRequest))
		})
		if err != nil {
			return nil, err
		}
		return out.(*iamv1.ListAssignableRolesResponse), nil
	}
	expand := func(c context.Context, account domain.AccountID) (*iamv1.ExpandAccessResponse, error) {
		return h.ExpandAccess(c, &iamv1.ExpandAccessRequest{ObjectType: "account", ObjectId: string(account), Relation: "viewer"})
	}
	for _, tc := range []struct {
		name             string
		login, peerLogin codeScene
		own, peer        area
	}{
		{"account-a", logins.first, logins.second, a, b},
		{"account-b", logins.second, logins.first, b, a},
	} {
		t.Run(tc.name, func(t *testing.T) {
			caller := logins.presented(t, tc.login)
			peer := logins.presented(t, tc.peerLogin)
			req := &iamv1.ListSubjectPrivilegesRequest{SubjectType: "user", SubjectId: person, PageSize: 1}
			page, err := h.ListSubjectPrivileges(caller, req)
			require.NoError(t, err)
			require.Len(t, page.GetPrivileges(), 1)
			row := page.GetPrivileges()[0]
			require.Equal(t, string(tc.own.direct), row.GetBindingId())
			require.Equal(t, string(tc.own.custom), row.GetRoleId())
			require.NotEmpty(t, row.GetRoleName())
			require.Empty(t, row.GetViaGroupId())
			require.NotEmpty(t, page.GetNextPageToken())
			req.PageToken = page.GetNextPageToken()
			_, err = h.ListSubjectPrivileges(peer, req)
			require.Equal(t, codes.InvalidArgument, status.Code(err))
			result := callForwardedProjectRead(t, membershipForwardedSession(ctx, tc.login),
				iamv1.AccessBindingService_ListSubjectPrivileges_FullMethodName, req,
				func(c context.Context, arg any) (any, error) {
					return h.ListSubjectPrivileges(c, arg.(*iamv1.ListSubjectPrivilegesRequest))
				})
			page = result.(*iamv1.ListSubjectPrivilegesResponse)
			require.Empty(t, page.GetNextPageToken())
			require.Len(t, page.GetPrivileges(), 1)
			row = page.GetPrivileges()[0]
			require.Equal(t, string(tc.own.viaGroup), row.GetBindingId())
			require.Equal(t, string(tc.own.group), row.GetViaGroupId())
			require.NotEmpty(t, row.GetRoleName())

			roles, err := palette(caller, &iamv1.ListAssignableRolesRequest{ScopeType: "iam.project", ScopeId: string(tc.own.project), PageSize: 1})
			require.NoError(t, err)
			require.Len(t, roles.GetRoles(), 1)
			require.NotEmpty(t, roles.GetNextPageToken())
			all := roles.GetRoles()
			next := &iamv1.ListAssignableRolesRequest{ResourceType: "project", ResourceId: string(tc.own.project), PageToken: roles.GetNextPageToken(), PageSize: 1000}
			roles, err = palette(caller, next)
			require.NoError(t, err)
			require.Empty(t, roles.GetNextPageToken())
			all = append(all, roles.GetRoles()...)
			var custom []string
			var system bool
			for _, r := range all {
				if r.GetIsSystem() {
					system = true
				} else {
					custom = append(custom, r.GetRoleId())
				}
			}
			require.True(t, system)
			require.Equal(t, []string{string(tc.own.custom)}, custom)
			next.PageToken = ""
			next.ResourceId = string(tc.peer.project)
			_, err = h.ListAssignableRoles(caller, next)
			require.Equal(t, codes.PermissionDenied, status.Code(err))
			_, err = palette(caller, next)
			require.Equal(t, codes.PermissionDenied, status.Code(err))

			holders, err := expand(caller, tc.own.account)
			require.NoError(t, err)
			require.False(t, holders.GetTruncated())
			for _, principal := range holders.GetPrincipals() {
				require.NotEqual(t, string(tc.own.member), principal.GetId(), "unconfirmed member is not admitted")
			}
			// Only the address mark changes. The membership, group grant
			// and scoped administrator remain the same.
			tag, err := pool.Exec(ctx, `UPDATE kaname.users SET email_verified_at=clock_timestamp()
				WHERE id=$1 AND email_verified_at IS NULL`, tc.own.member)
			require.NoError(t, err)
			require.EqualValues(t, 1, tag.RowsAffected())
			holders, err = expand(caller, tc.own.account)
			require.NoError(t, err)
			require.False(t, holders.GetTruncated())
			var people []string
			for _, principal := range holders.GetPrincipals() {
				people = append(people, principal.GetId())
			}
			require.Contains(t, people, person)
			require.Contains(t, people, string(tc.own.member))
			require.NotContains(t, people, string(tc.peer.member))
			forwarded := callForwardedProjectRead(t, membershipForwardedSession(ctx, tc.login),
				iamv1.AccessBindingService_ExpandAccess_FullMethodName,
				&iamv1.ExpandAccessRequest{ObjectType: "account", ObjectId: string(tc.own.account), Relation: "viewer"},
				func(c context.Context, arg any) (any, error) {
					return h.ExpandAccess(c, arg.(*iamv1.ExpandAccessRequest))
				})
			require.True(t, proto.Equal(holders, forwarded.(*iamv1.ExpandAccessResponse)))
			holders, err = expand(caller, tc.peer.account)
			require.Equal(t, codes.PermissionDenied, status.Code(err))
			require.Nil(t, holders)
		})
	}
	t.Run("scoped administrator sees only local grants", func(t *testing.T) {
		caller := logins.presented(t, logins.first)
		byGroup := func(id string) *iamv1.ListSubjectPrivilegesResponse {
			t.Helper()
			page, err := h.ListSubjectPrivileges(caller, &iamv1.ListSubjectPrivilegesRequest{SubjectType: "group", SubjectId: id})
			require.NoError(t, err)
			return page
		}
		empty := byGroup(string(foreign.ID))
		require.Empty(t, empty.GetPrivileges())
		require.Empty(t, empty.GetNextPageToken())
		require.True(t, proto.Equal(empty, byGroup(missing)))
		local := insertAB(t, ctx, repo, domain.AccessBinding{
			SubjectType: domain.SubjectTypeGroup, SubjectID: domain.SubjectID(foreign.ID),
			RoleID: domain.SystemViewerRoleID, ResourceType: "account", ResourceID: string(a.account),
		})
		page := byGroup(string(foreign.ID))
		require.Len(t, page.GetPrivileges(), 1)
		require.Equal(t, string(local.ID), page.GetPrivileges()[0].GetBindingId())
	})
	t.Run("local direct grant survives recipient account suspension", func(t *testing.T) {
		sa := seedSA(t, ctx, repo, b.account, "audit-recipient-b")
		grant := func(account domain.AccountID) domain.AccessBinding {
			t.Helper()
			return insertAB(t, ctx, repo, domain.AccessBinding{
				SubjectType: domain.SubjectTypeServiceAccount, SubjectID: domain.SubjectID(sa.ID),
				RoleID: domain.SystemViewerRoleID, ResourceType: "account", ResourceID: string(account),
			})
		}
		local := grant(a.account)
		grant(b.account)
		caller := logins.presented(t, logins.first)
		checkLocal := func() {
			t.Helper()
			bindings, err := h.ListBySubject(caller, &iamv1.ListAccessBindingsBySubjectRequest{
				SubjectType: "service_account", SubjectId: string(sa.ID), PageSize: 1,
			})
			require.NoError(t, err)
			require.Len(t, bindings.GetAccessBindings(), 1)
			require.Equal(t, string(local.ID), bindings.GetAccessBindings()[0].GetId())
			require.Empty(t, bindings.GetNextPageToken())
			privileges, err := h.ListSubjectPrivileges(caller, &iamv1.ListSubjectPrivilegesRequest{
				SubjectType: "service_account", SubjectId: string(sa.ID), PageSize: 1,
			})
			require.NoError(t, err)
			require.Len(t, privileges.GetPrivileges(), 1)
			row := privileges.GetPrivileges()[0]
			require.Equal(t, bindings.GetAccessBindings()[0].GetId(), row.GetBindingId())
			require.Equal(t, string(local.RoleID), row.GetRoleId())
			require.Empty(t, row.GetViaGroupId())
			require.Empty(t, privileges.GetNextPageToken())
		}
		checkLocal()

		setSuspended := func(on bool) {
			t.Helper()
			tag, err := pool.Exec(ctx, `UPDATE kaname.authority_account_access_state SET suspended=$2,revision=revision+1
				WHERE account_id=$1 AND suspended<>$2`, b.account, on)
			require.NoError(t, err)
			require.EqualValues(t, 1, tag.RowsAffected())
		}
		setSuspended(true)
		t.Cleanup(func() { setSuspended(false) })
		checkLocal()

		absent, err := h.ListSubjectPrivileges(caller, &iamv1.ListSubjectPrivilegesRequest{
			SubjectType: "service_account", SubjectId: ids.NewID(domain.PrefixServiceAccount),
		})
		require.NoError(t, err)
		require.Empty(t, absent.GetPrivileges())
		require.Empty(t, absent.GetNextPageToken())
	})
	t.Run("global", func(t *testing.T) {
		s := hsSession(domain.UserID(person), ceremonyPad("ad9tw"), time.Now().UTC().Add(-time.Minute))
		s.OperationScope = domain.OperationScope{Global: true}
		hsIssue(t, pg.NewHumanSessionRepo(pool), s)
		scene := siblingOf(logins.first.ctx, "ad9tw")
		scene.SessionID = string(s.ID)
		caller := logins.presented(t, logins.rig.exchangeIn(t, scene, 0x4674))
		_, err := h.ListSubjectPrivileges(caller, &iamv1.ListSubjectPrivilegesRequest{SubjectType: "group", SubjectId: missing})
		require.Equal(t, codes.NotFound, status.Code(err))
		page, err := h.ListSubjectPrivileges(caller, &iamv1.ListSubjectPrivilegesRequest{SubjectType: "user", SubjectId: person})
		require.NoError(t, err)
		var grants []string
		for _, row := range page.GetPrivileges() {
			grants = append(grants, row.GetBindingId())
		}
		require.Equal(t, []string{string(a.direct), string(a.viaGroup), string(b.direct), string(b.viaGroup)}, grants)
		for _, area := range []area{a, b} {
			out, err := expand(caller, area.account)
			require.NoError(t, err)
			require.NotEmpty(t, out.GetPrincipals())
		}
	})
}
