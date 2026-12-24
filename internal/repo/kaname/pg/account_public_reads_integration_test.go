// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build integration

package pg_test

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/credsecret"
	"github.com/PRO-Robotech/corelib/operations"
	abapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding"
	accountapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/account"
	authorizeapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/authorize"
	internaliamapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/internal_iam"
	projectapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/project"
	userapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/user"
	"github.com/PRO-Robotech/kaname/internal/authzfilter"
	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/authzsnapshot"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	repoab "github.com/PRO-Robotech/kaname/internal/repo/kaname/access_binding"
	repoaccount "github.com/PRO-Robotech/kaname/internal/repo/kaname/account"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/grant_delegation"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/group"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/membership"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/project"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/role"
	repouser "github.com/PRO-Robotech/kaname/internal/repo/kaname/user"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/visibility"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestAccountSuspensionVisiblePages(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	r, owner := writerProtocolRigBeforePreparation(t)
	a, b := domain.AccountID(r.a), domain.AccountID(r.b)
	first := seedProject(t, r.ctx, owner, b, "visible-first")
	middle := seedProject(t, r.ctx, owner, a, "suspended-middle")
	last := seedProject(t, r.ctx, owner, b, "visible-last")
	g := seedGroup(t, r.ctx, owner, a, "group-middle")
	sa := seedSA(t, r.ctx, owner, a, "sa-middle")
	custom := seedCustomRole(t, r.ctx, owner, a, "custom_middle")
	pr := seedProjectRole(t, r.ctx, r.admin, middle.ID, "project_middle")
	delegation := delegationProtocolFixture(t, r, r.a)
	func() {
		w, err := owner.Writer(r.ctx)
		require.NoError(t, err)
		defer w.Rollback(r.ctx)
		_, err = w.AccessBindingsW().GrantDelegationsW().Insert(r.ctx, delegation)
		require.NoError(t, err)
		require.NoError(t, w.Commit(r.ctx))
	}()
	var admin string
	require.NoError(t, r.admin.QueryRow(r.ctx, "SELECT owner_user_id FROM kaname.accounts WHERE id=$1", r.b).Scan(&admin))
	seedMembership(t, r.ctx, r.admin, domain.UserID(admin), a, "ACTIVE")
	seedMembership(t, r.ctx, r.admin, domain.UserID(admin), b, "ACTIVE")
	var member string
	require.NoError(t, r.admin.QueryRow(r.ctx, "SELECT owner_user_id FROM kaname.accounts WHERE id=$1", r.a).Scan(&member))
	seedMembership(t, r.ctx, r.admin, domain.UserID(member), a, "ACTIVE")
	makeBinding := func(account string) domain.AccessBinding {
		return insertAB(t, r.ctx, owner, domain.AccessBinding{SubjectType: domain.SubjectTypeUser, SubjectID: domain.SubjectID(admin), RoleID: domain.SystemViewerRoleID, ResourceType: "account", ResourceID: account})
	}
	ba, bb := makeBinding(r.a), makeBinding(r.b)
	_, err := r.admin.Exec(r.ctx, `INSERT INTO kaname.group_members(group_id,member_type,member_id) VALUES($1,'user',$2)`, string(g.ID), admin)
	require.NoError(t, err)
	// Account-scoped profile reads require a live grant behind the system_admin fact.
	tx := mustBeginTx(t, r.ctx, r.admin)
	_, created, err := kanamepg.NewClusterAdminGrantWriter(r.admin).Grant(r.ctx, tx, domain.GrantSubjectTypeUser, domain.SubjectID(admin), admin)
	require.NoError(t, err)
	require.True(t, created)
	_, err = tx.Exec(r.ctx, `INSERT INTO kaname.relation_fact(object_type,object_id,relation,subject) VALUES
 ('cluster',$1,'system_admin',$2),('project',$3,'viewer',$2),('project',$3,'v_get',$2),('project',$4,'v_get',$2),
 ('iam_user',$5,'viewer',$2),('iam_user',$5,'v_get',$2)`,
		domain.ClusterSingletonID, "user:"+admin, string(middle.ID), string(last.ID), member)
	require.NoError(t, err)
	require.NoError(t, tx.Commit(r.ctx))
	const credential = "soc0000000000000cx11"
	secret, hash, err := credsecret.Mint(credential)
	require.NoError(t, err)
	_, err = r.admin.Exec(r.ctx, `INSERT INTO kaname.service_account_oauth_clients(id,sva_id,created_by_user_id,credential_kind,secret_hash,expires_at)
 VALUES ($1,$2,$3,'SECRET',$4,now()+interval '1 day')`, credential, sa.ID, member, hash)
	require.NoError(t, err)
	basic, err := kanamepg.NewBasicCredentialRepo(r.runtime, 2*time.Second)
	require.NoError(t, err)
	plans, err := authzmodel.Shared()
	require.NoError(t, err)
	// A public administrator can list more than one batch of accounts.
	// The full page and all its authorization checks share one snapshot.
	const extra = authzfilter.MaxBatchChecksPerRequest + 1
	extraIDs := make([]string, extra)
	for i := range extraIDs {
		_, extraIDs[i] = kac127SeedUserAndAccount(t, r.ctx, r.admin, fmt.Sprintf("page%04d", i))
	}
	_, err = r.admin.Exec(r.ctx, `INSERT INTO kaname.relation_fact(object_type,object_id,relation,subject)
    SELECT 'account',id,'v_get',$2 FROM unnest($1::text[]) AS page(id)`, extraIDs, "user:"+admin)
	require.NoError(t, err)
	primary := kanamepg.NewPrimaryAccountDecisions(r.runtime, plans)
	repo := primary.PublicViews(r.repo)
	fullContractActivate(t, r)
	_, err = owner.BootstrapCatalogPublication(r.ctx, r.bundle, nil)
	require.NoError(t, err)
	unpinned, err := repo.Reader(r.ctx)
	require.ErrorIs(t, err, iamerr.ErrUnavailable)
	require.Nil(t, unpinned)
	publication, err := kanamepg.NewCatalogRepo(r.runtime).LoadActivePublication(r.ctx)
	require.NoError(t, err)
	pinned, err := authzsnapshot.WithContext(r.ctx, &publication)
	require.NoError(t, err)
	ctx := operations.WithPrincipal(pinned, operations.Principal{Type: "user", ID: admin})
	list := projectapp.NewListProjectsUseCase(repo).WithRelationStore(unusedPageRelations{t})
	get := projectapp.NewGetProjectUseCase(repo).WithRelationStore(unusedPageRelations{t})
	page := func(token string, want domain.ProjectID) string {
		t.Helper()
		rows, next, err := list.Execute(ctx, project.ListFilter{PageSize: 1, PageToken: token})
		require.NoError(t, err)
		require.Len(t, rows, 1)
		require.Equal(t, want, rows[0].ID)
		return next
	}
	cursor := page("", first.ID)
	require.NotEmpty(t, cursor)
	require.NotEmpty(t, page(cursor, middle.ID))
	// B has two visible projects. Its own traversal must not be reset
	// by a change in A, even for an unrestricted administrator.
	onlyB := func(token string, want domain.ProjectID) string {
		t.Helper()
		rows, next, err := list.Execute(ctx, project.ListFilter{AccountID: b, PageSize: 1, PageToken: token})
		require.NoError(t, err)
		require.Len(t, rows, 1)
		require.Equal(t, want, rows[0].ID)
		return next
	}
	bCursor := onlyB("", first.ID)
	require.NotEmpty(t, bCursor)
	_, err = get.Execute(ctx, middle.ID)
	require.NoError(t, err)
	listUsers := userapp.NewListUsersUseCase(repo).WithRelationStore(unusedPageRelations{t})
	getUser := userapp.NewGetUserUseCase(repo).WithRelationStore(unusedPageRelations{t})
	// A user's global profile remains readable with independent authority.
	// Asking for its membership in A must not yield a row or a cursor.
	userPage := func(account domain.AccountID, token string, want int) string {
		t.Helper()
		users, next, err := listUsers.Execute(ctx, repouser.ListFilter{AccountID: account, PageSize: 1, PageToken: token})
		require.NoError(t, err)
		require.Len(t, users, want)
		if account == b {
			require.Equal(t, domain.UserID(admin), users[0].ID)
		}
		return next
	}
	userCursor := userPage(a, "", 1)
	require.NotEmpty(t, userCursor)
	require.Empty(t, userPage(a, userCursor, 1))
	bindings := abapp.NewListByRoleUseCase(repo).WithRelationStore(unusedPageRelations{t}, nil)
	check := func(suspended bool) {
		t.Helper()
		batchAccounts, next, err := accountapp.NewListAccountsUseCase(repo).WithRelationStore(unusedPageRelations{t}).Execute(ctx, repoaccount.ListFilter{PageSize: 1000})
		require.NoError(t, err)
		require.Empty(t, next)
		ids := make(map[domain.AccountID]bool)
		for _, row := range batchAccounts {
			require.False(t, ids[row.ID])
			ids[row.ID] = true
		}
		require.True(t, ids[b])
		require.Equal(t, !suspended, ids[a])
		for _, id := range extraIDs {
			require.True(t, ids[domain.AccountID(id)], id)
		}
		who, err := authorizeapp.NewWhoAmIUseCase(repo, nil).Execute(ctx)
		require.NoError(t, err)
		wantAccounts := []domain.AccountID{b}
		if !suspended {
			wantAccounts = append(wantAccounts, a)
		}
		var reported []domain.AccountID
		for _, account := range who.Accounts {
			reported = append(reported, account.AccountID)
		}
		require.ElementsMatch(t, wantAccounts, reported)
		identity, err := internaliamapp.NewLookupSubjectUseCase(repo).Execute(ctx, &iamv1.LookupSubjectRequest{Key: &iamv1.LookupSubjectRequest_Id{Id: string(sa.ID)}})
		require.NoError(t, err)
		got := identity.GetServiceAccount()
		me, err := authorizeapp.NewWhoAmIUseCase(repo, nil).Execute(operations.WithPrincipal(pinned, operations.Principal{Type: "service_account", ID: string(sa.ID), DisplayName: "cached"}))
		require.NoError(t, err)
		require.Equal(t, got.GetName(), me.DisplayName)
		require.Equal(t, "service_account:"+string(sa.ID), me.Subject)
		require.Equal(t, string(sa.ID), got.GetId())
		basicIdentity, err := basic.ResolveBasic(ctx, secret)
		require.NoError(t, err)
		require.NoError(t, basic.CheckBasicLive(ctx, credential))
		require.Equal(t, string(sa.ID), basicIdentity.PrincipalID)
		if suspended {
			require.Empty(t, got.GetAccountId())
			require.Empty(t, got.GetName())
			require.Empty(t, got.GetDescription())
			require.Empty(t, basicIdentity.DisplayName)
		} else {
			require.Equal(t, string(a), got.GetAccountId())
			require.Equal(t, string(sa.Name), got.GetName())
			require.Equal(t, string(sa.Description), got.GetDescription())
			require.Equal(t, string(sa.Name), basicIdentity.DisplayName)
		}

		if suspended {
			require.Empty(t, userPage(a, "", 0))
			require.Empty(t, userPage(a, userCursor, 0))
		} else {
			require.NotEmpty(t, userPage(a, "", 1))
		}
		require.Empty(t, userPage(b, "", 1))
		for _, who := range []string{admin, member} {
			profile, err := getUser.Execute(ctx, domain.UserID(who))
			require.NoError(t, err)
			require.Equal(t, who, string(profile.ID))
		}
		page, token, err := bindings.Execute(ctx, domain.SystemViewerRoleID, repoab.ListByRoleFilter{PageSize: 1})
		require.NoError(t, err)
		require.Len(t, page, 1)
		require.Equal(t, !suspended, token != "")
		if suspended {
			require.Equal(t, bb.ID, page[0].ID)
		}
		rd, err := repo.Reader(ctx)
		require.NoError(t, err)
		defer rd.Rollback(ctx)
		visible := func(err error) {
			t.Helper()
			if suspended {
				require.ErrorIs(t, err, iamerr.ErrNotFound)
			} else {
				require.NoError(t, err)
			}
		}
		_, err = rd.Projects().Get(ctx, middle.ID)
		visible(err)
		count, err := rd.Projects().CountByAccount(ctx, a)
		require.NoError(t, err)
		require.Equal(t, !suspended, count > 0)
		_, err = rd.Groups().Get(ctx, g.ID)
		visible(err)
		members, _, err := rd.Groups().ListMembers(ctx, g.ID, group.MemberPage{PageSize: 1})
		require.NoError(t, err)
		require.Equal(t, !suspended, len(members) == 1)
		inGroup, err := rd.Groups().IsMember(ctx, g.ID, domain.SubjectTypeUser, domain.SubjectID(admin))
		require.NoError(t, err)
		require.Equal(t, !suspended, inGroup)
		many, _, err := rd.Groups().MembersOfGroups(ctx, []domain.GroupID{g.ID})
		require.NoError(t, err)
		require.Equal(t, !suspended, len(many) == 1)
		_, err = rd.AccessBindings().GrantDelegations().Get(ctx, delegation.ID)
		visible(err)
		grants, _, err := rd.AccessBindings().GrantDelegations().List(ctx, a, grant_delegation.PageFilter{PageSize: 1})
		require.NoError(t, err)
		require.Equal(t, !suspended, len(grants) == 1)
		_, err = rd.ServiceAccounts().Get(ctx, sa.ID)
		visible(err)
		_, err = rd.Roles().Get(ctx, custom.ID)
		visible(err)
		_, err = rd.Roles().Get(ctx, pr)
		visible(err)
		roles, _, err := rd.Roles().List(ctx, role.ListFilter{PageSize: 1000})
		require.NoError(t, err)
		_, system := roleIDs(roles)[domain.SystemViewerRoleID]
		require.True(t, system)
		for typ, id := range map[string]string{"account": r.a, "project": string(middle.ID)} {
			palette, token, err := rd.Roles().ListAssignable(ctx, typ, id, role.ListFilter{PageSize: 1})
			require.NoError(t, err)
			require.Equal(t, suspended, len(palette) == 0)
			if suspended {
				require.Empty(t, token)
			}
		}
		_, present := roleIDs(roles)[pr]
		require.Equal(t, !suspended, present)
		_, err = rd.AccessBindings().Get(ctx, ba.ID)
		visible(err)
		_, err = rd.AccessBindings().Get(ctx, bb.ID)
		require.NoError(t, err)
		rows, next, err := rd.AccessBindings().ListByRole(ctx, domain.SystemViewerRoleID, repoab.ListByRoleFilter{PageSize: 1})
		require.NoError(t, err)
		require.Len(t, rows, 1)
		require.Equal(t, !suspended, next != "")
		if suspended {
			require.Equal(t, bb.ID, rows[0].ID)
		}
		priv, _, err := rd.AccessBindings().ListSubjectPrivileges(ctx, domain.SubjectTypeUser, domain.SubjectID(admin), repoab.PageFilter{})
		require.NoError(t, err)
		if suspended {
			require.Len(t, priv, 1)
		} else {
			require.Len(t, priv, 2)
		}
		for _, filter := range []repouser.ListFilter{
			{AccountID: a},
			{AccountIDs: []domain.AccountID{a}},
			{Candidates: &visibility.PageScope{AccountIDs: []string{r.a}}},
		} {
			filter.PageSize = 1
			users, more, err := rd.Users().List(ctx, filter)
			require.NoError(t, err)
			if suspended {
				require.Empty(t, users)
				require.Empty(t, more)
			} else {
				require.Len(t, users, 1)
				require.NotEmpty(t, more)
			}
		}
		users, _, err := rd.Users().List(ctx, repouser.ListFilter{AccountIDs: []domain.AccountID{a, b}})
		require.NoError(t, err)
		var userIDs []string
		for _, user := range users {
			userIDs = append(userIDs, string(user.ID))
		}
		require.Contains(t, userIDs, admin)
		if suspended {
			require.NotContains(t, userIDs, member)
		} else {
			require.Contains(t, userIDs, member)
		}
		accounts, err := rd.Users().ListAccountsForUser(ctx, domain.UserID(admin))
		require.NoError(t, err)
		require.ElementsMatch(t, wantAccounts, accounts)
		inA, err := rd.Users().MembershipExists(ctx, domain.UserID(admin), a)
		require.NoError(t, err)
		require.Equal(t, !suspended, inA)
		inB, err := rd.Users().MembershipExists(ctx, domain.UserID(admin), b)
		require.NoError(t, err)
		require.True(t, inB)
		m, err := r.repo.MembershipReader(ctx)
		require.NoError(t, err)
		defer m.Close(ctx)
		memberships, next, err := m.Memberships().ListMine(ctx, domain.UserID(admin), membership.MinePage{PageSize: 1})
		require.NoError(t, err)
		require.Len(t, memberships, 1)
		require.Equal(t, !suspended, next != "")
		if suspended {
			require.Equal(t, b, memberships[0].AccountID)
		}
	}
	check(false)
	expand := abapp.NewExpandAccessUseCase(primary, nil)
	_, _, err = expand.Execute(operations.WithPrincipal(r.ctx, operations.Principal{Type: "user", ID: admin}), "project", string(middle.ID), "viewer", 1)
	require.Equal(t, codes.Unavailable, status.Code(err))
	// The operation has admitted A and the operator. Suspend A before
	// enumeration. Only the already open snapshot may still see A.
	func() {
		rd, err := primary.OpenActiveExpansion(ctx, "project", string(middle.ID))
		require.NoError(t, err)
		defer rd.Rollback(ctx)
		allowed, err := rd.Check(ctx, "user:"+admin, "system_admin", "cluster:"+domain.ClusterSingletonID)
		require.NoError(t, err)
		require.True(t, allowed)
		setSuspensionFixture(t, r, r.a, true, 0)
		_, err = rd.Projects().Get(ctx, middle.ID)
		require.NoError(t, err)
		users, _, err := rd.ListUsers(ctx, "project", string(middle.ID), "viewer", []string{"user"})
		require.NoError(t, err)
		require.Contains(t, users, "user:"+admin)
	}()
	for _, target := range []string{string(middle.ID), "absent"} {
		rows, more, err := expand.Execute(ctx, "project", target, "viewer", 1)
		require.Equal(t, codes.PermissionDenied, status.Code(err), "%v", err)
		require.Equal(t, "permission denied", status.Convert(err).Message())
		require.Nil(t, rows)
		require.False(t, more)
	}
	_, _, err = expand.Execute(ctx, "project", string(last.ID), "viewer", 1)
	require.NoError(t, err)
	require.Empty(t, page(cursor, last.ID))
	during := page("", first.ID)
	require.NotEmpty(t, during)
	require.Empty(t, page(during, last.ID))
	require.Empty(t, onlyB(bCursor, last.ID))
	_, err = get.Execute(ctx, middle.ID)
	require.Equal(t, codes.NotFound, status.Code(err))
	_, err = get.Execute(ctx, last.ID)
	require.NoError(t, err)
	check(true)
	setSuspensionFixture(t, r, r.a, false, 1)
	// Resume can bring a project back before a previously issued boundary.
	// Only a fresh traversal may include the newly restored account.
	for _, stale := range []string{cursor, during} {
		rows, next, err := list.Execute(ctx, project.ListFilter{PageSize: 1, PageToken: stale})
		require.Equal(t, codes.InvalidArgument, status.Code(err))
		require.Empty(t, rows)
		require.Empty(t, next)
	}
	require.Empty(t, onlyB(bCursor, last.ID))
	fresh := page("", first.ID)
	require.NotEmpty(t, fresh)
	require.NotEmpty(t, page(fresh, middle.ID))
	rows, _, err := expand.Execute(ctx, "project", string(middle.ID), "viewer", 1)
	require.NoError(t, err)
	require.Len(t, rows, 1)
	check(false)
}

// Requests must never fall back to a verdict outside the page transaction.
type unusedPageRelations struct{ t *testing.T }

func (s unusedPageRelations) Check(context.Context, string, string, string) (bool, error) {
	s.t.Fatal("outside point check")
	return false, nil
}
func (s unusedPageRelations) CheckWithContext(context.Context, string, string, string, map[string]any) (bool, error) {
	s.t.Fatal("outside check")
	return false, nil
}
func (s unusedPageRelations) BatchCheckWithContext(context.Context, string, string, []string, map[string]any) ([]bool, error) {
	s.t.Fatal("outside batch")
	return nil, nil
}
func (s unusedPageRelations) ListSubjects(context.Context, string, string, string, int, string) ([]string, string, error) {
	s.t.Fatal("outside subjects")
	return nil, "", nil
}
