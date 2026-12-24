// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build integration

package pg_test

import (
	"context"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	authorizeapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/authorize"
	projectapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/project"
	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/edgecredential"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/service"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

// Both projects in A are tenant grants. In B, one path is direct and the
// other either uses an independent group in B or depends on a group in A.
// Transitions are set by the database owner. All reads use public handlers.
func TestMembershipPausePreservesIndependentTenantAccess(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	for _, linked := range []bool{false, true} {
		name := "independent"
		if linked {
			name = "linked_group"
		}
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			pool := hsPool(t)
			logins := operationLoginsWithScope(t, pool, true)
			repo := pg.New(pool, nil)
			person := logins.first.ctx.UserID
			member := domain.UserID(person)
			subject := "user:" + person
			global := logins.presented(t, logins.first)
			oldA := logins.presented(t, logins.second)
			a := logins.b
			var ownerA, mid, gen string
			require.NoError(t, pool.QueryRow(ctx, `SELECT a.owner_user_id,i.membership_id,i.generation::text
   FROM kaname.accounts a JOIN kaname_history.membership_instances i ON i.account_id=a.id
   WHERE a.id=$1 AND i.user_id=$2`, a, person).Scan(&ownerA, &mid, &gen))
			ownerB := mustSeedUser(t, ctx, pool, "member-tenant-b")
			b := seedAccount(t, ctx, repo, "member-pause-b", ownerB).ID
			seedMembership(t, ctx, pool, member, b, "ACTIVE")
			login := func(account domain.AccountID, tag string) context.Context {
				t.Helper()
				c, _ := forwardedScopedOperationLogin(t, ctx, pool, person, tag, "", domain.OperationScope{AccountID: account})
				return edgecredential.From(c)
			}
			currentB := login(b, "mpa001")
			forwardGlobal := callForwardedProjectRead(t, membershipForwardedSession(ctx, logins.first),
				iamv1.ProjectService_List_FullMethodName, nil, func(c context.Context, _ any) (any, error) { return c, nil }).(context.Context)
			ga := seedGroup(t, ctx, repo, a, "group-paused-account")
			gb := seedGroup(t, ctx, repo, b, "group-other-account")
			_, err := pool.Exec(ctx, `INSERT INTO kaname.group_members(group_id,member_type,member_id)
   VALUES($1,'user',$3),($2,'user',$3)`, ga.ID, gb.ID, person)
			require.NoError(t, err)
			bGroup := gb.ID
			if linked {
				bGroup = ga.ID
			}
			add := func(acc domain.AccountID, label string, group domain.GroupID) (domain.ProjectID, domain.AccessBindingID) {
				t.Helper()
				project := seedProject(t, ctx, repo, acc, label).ID
				grant := domain.AccessBinding{SubjectType: domain.SubjectTypeUser, SubjectID: domain.SubjectID(member),
					RoleID: domain.SystemViewerRoleID, ResourceType: "project", ResourceID: string(project)}
				who := subject
				if group != "" {
					who = "group:" + string(group) + "#member"
					grant.SubjectType, grant.SubjectID = domain.SubjectTypeGroup, domain.SubjectID(group)
				}
				binding := insertAB(t, ctx, repo, grant)
				_, err := pool.Exec(ctx, `INSERT INTO kaname.relation_fact(object_type,object_id,relation,subject)
      VALUES ('project',$1,'v_get',$2)`, project, who)
				require.NoError(t, err)
				return project, binding.ID
			}
			a1, bindingA := add(a, "local-direct", "")
			a2, _ := add(a, "local-group", ga.ID)
			b1, _ := add(b, "remote-direct", "")
			b2, _ := add(b, "remote-group", bGroup)
			// A separate relation on the home account is reached through
			// the same group, without a corresponding binding carrier.
			_, err = pool.Exec(ctx, `INSERT INTO kaname.relation_fact(object_type,object_id,relation,subject)
				VALUES ('account',$1,'viewer',$2)`, logins.a, "group:"+string(ga.ID)+"#member")
			require.NoError(t, err)
			homeVisibility := func() string {
				t.Helper()
				var stamp string
				require.NoError(t, pool.QueryRow(ctx, "SELECT kaname.read_page_visibility($1,ARRAY[$2::text])", subject, logins.a).Scan(&stamp))
				return stamp
			}
			originalHome := homeVisibility()
			plans, err := authzmodel.Shared()
			require.NoError(t, err)
			primary := pg.NewPrimaryAccountDecisions(pool, plans)
			views := primary.PublicViews(repo)
			h := projectapp.NewHandler(nil, nil, nil,
				projectapp.NewGetProjectUseCase(views).WithRelationStore(unusedPageRelations{t}),
				projectapp.NewListProjectsUseCase(views).WithRelationStore(unusedPageRelations{t}))
			checker := authorizeapp.NewHandler(service.NewAuthorizeService(service.AuthorizeServiceConfig{
				AccountDecisions: primary}), nil).WithCallerAuthority(primary)
			get := func(c context.Context, id domain.ProjectID, want bool) {
				t.Helper()
				p, err := h.Get(c, &iamv1.GetProjectRequest{ProjectId: string(id)})
				if want {
					require.NoError(t, err, "Get %s", id)
					require.Equal(t, string(id), p.GetId())
				} else {
					require.Equal(t, codes.NotFound, status.Code(err), "Get %s, %v", id, err)
					require.Nil(t, p)
				}
			}
			decisions := func(c context.Context, pausedA bool, want ...bool) {
				t.Helper()
				req := &iamv1.BatchAuthorizeCheckRequest{}
				for _, id := range []domain.ProjectID{a1, a2, b1, b2} {
					req.Checks = append(req.Checks, &iamv1.AuthorizeCheckRequest{Subject: subject, Resource: &iamv1.ResourceRef{
						Type: "project", Id: string(id)}, Action: "iam.projects.get", RequiredRelation: "v_get"})
				}
				batch, err := checker.BatchCheck(c, req)
				require.NoError(t, err)
				require.Len(t, batch.GetResponses(), len(want))
				for j, q := range req.Checks {
					got, err := checker.Check(c, q)
					require.NoError(t, err)
					require.Equal(t, want[j], got.GetAllowed(), "Check index %d", j)
					require.Equal(t, want[j], batch.GetResponses()[j].GetAllowed(), "BatchCheck index %d", j)
					if pausedA && j < 2 {
						require.Empty(t, got.GetDenyReasons())
						require.Empty(t, batch.GetResponses()[j].GetDenyReasons())
					} else if !want[j] {
						// An ordinary denial in an accessible account identifies
						// only the named target, never the suppressed group or A.
						reasons := []string{fmt.Sprintf("subject %s lacks relation %q on project:%s (action %q); no direct relations granted", subject, q.RequiredRelation, q.Resource.Id, q.Action)}
						require.Equal(t, reasons, got.GetDenyReasons())
						require.Equal(t, reasons, batch.GetResponses()[j].GetDenyReasons())
					}
					get(c, domain.ProjectID(q.Resource.Id), want[j])
				}
			}
			page := func(c context.Context, acc domain.AccountID, token string, want domain.ProjectID) string {
				t.Helper()
				p, err := h.List(c, &iamv1.ListProjectsRequest{AccountId: string(acc), PageSize: 1, PageToken: token})
				require.NoError(t, err, "project page of %s", acc)
				if want == "" {
					require.Empty(t, p.GetProjects())
					require.Empty(t, p.GetNextPageToken())
					return ""
				}
				require.Len(t, p.GetProjects(), 1)
				require.Equal(t, string(want), p.GetProjects()[0].GetId())
				return p.GetNextPageToken()
			}
			stale := func(acc domain.AccountID, token string) {
				t.Helper()
				p, err := h.List(global, &iamv1.ListProjectsRequest{AccountId: string(acc), PageSize: 1, PageToken: token})
				require.Equal(t, codes.InvalidArgument, status.Code(err))
				require.Nil(t, p)
			}
			change := func(pause bool, rev int, tag string) {
				t.Helper()
				var op string
				require.NoError(t, pool.QueryRow(ctx, `SELECT kaname_history.record_membership_access(
       $1,sha256(convert_to($2,'UTF8')),$2,$3,$4,$5,$6::uuid,$7,$8,
       CASE WHEN $8 THEN 'ABUSE' ELSE 'ABUSE_RESOLVED' END)`,
					ownerA, tag, mid, a, person, gen, rev, pause).Scan(&op))
				require.Equal(t, tag, op)
			}
			decisions(global, false, true, true, true, true)
			get(oldA, a1, true)
			get(currentB, b1, true)
			ca := page(global, a, "", a1)
			cb := page(global, b, "", b1)
			all := page(global, "", "", a1)
			require.NotEmpty(t, ca)
			require.NotEmpty(t, cb)
			require.NotEmpty(t, all)
			require.Empty(t, page(forwardGlobal, a, ca, a2))
			require.Empty(t, page(forwardGlobal, b, cb, b2))

			change(true, 0, "pause-one")
			require.Equal(t, originalHome, homeVisibility())
			for _, c := range []context.Context{global, forwardGlobal} {
				decisions(c, true, false, false, true, !linked)
				page(c, a, "", "")
				page(c, a, ca, "")
				page(c, "", all, b1)
			}
			get(oldA, a1, false)
			get(currentB, b1, true)
			get(currentB, b2, !linked)
			if linked {
				page(global, b, cb, "")
			} else {
				require.Empty(t, page(global, b, cb, b2))
			}
			change(false, 1, "resume-one")
			require.NotEqual(t, originalHome, homeVisibility())
			decisions(global, false, true, true, true, true)
			stale(a, ca)
			stale("", all)
			if linked {
				stale(b, cb)
			} else {
				require.Empty(t, page(global, b, cb, b2))
			}
			get(oldA, a1, false)
			newA := login(a, "mpa002")
			get(newA, a1, true)
			get(currentB, b1, true)

			// The second pause includes a real withdrawal. Restoring the person
			// must never reconstruct the withdrawn direct grant from the old page.
			change(true, 2, "pause-two")
			w, err := repo.Writer(ctx)
			require.NoError(t, err)
			defer func() { _ = w.Rollback(ctx) }()
			revoked, err := w.AccessBindingsW().RevokeGuarded(ctx, bindingA, domain.UserID(ownerA))
			require.NoError(t, err)
			require.Equal(t, domain.AccessBindingStatusRevoked, revoked.Status)
			require.NoError(t, w.Commit(ctx))
			tag, err := pool.Exec(ctx, `DELETE FROM kaname.relation_fact
   WHERE object_type='project' AND object_id=$1 AND relation='v_get' AND subject=$2`, a1, subject)
			require.NoError(t, err)
			require.EqualValues(t, 1, tag.RowsAffected())
			change(false, 3, "resume-two")
			decisions(forwardGlobal, false, false, true, true, true)
			require.Empty(t, page(global, a, "", a2))
			get(newA, a2, false)
			get(login(a, "mpa003"), a2, true)
			get(currentB, b1, true)
		})
	}
}
