// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build integration

package pg_test

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/authzcascade"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/authzsnapshot"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/personmarks"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	"github.com/PRO-Robotech/kaname/internal/service"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// The same global profile has two account parents. A tier fact can
// likewise have one or more live emitters. Losing A must only affect
// the grants derived exclusively from A.
func seedProfileAccess(t *testing.T, r protocolRig, repo *kanamepg.Repository, aAdmin, target string) func(context.Context, *authzcascade.Client, bool) {
	t.Helper()
	person := strings.TrimPrefix(target, "user:")
	for _, id := range []string{r.a, r.b} {
		seedMembership(t, r.ctx, r.admin, domain.UserID(person), domain.AccountID(id), "ACTIVE")
	}
	bAdmin, _ := kac127SeedUserAndAccount(t, r.ctx, r.admin, "reader-b")
	onlyA, _ := kac127SeedUserAndAccount(t, r.ctx, r.admin, "grant-a")
	both, _ := kac127SeedUserAndAccount(t, r.ctx, r.admin, "grant-both")
	_, err := r.admin.Exec(r.ctx, `INSERT INTO kaname.relation_fact(object_type,object_id,relation,subject) VALUES
	('account',$1,'admin',$2),('account',$3,'admin',$4),
	('iam_user',$5,'viewer',$6),('iam_user',$5,'viewer',$7),
	('iam_user',$5,'subject',$8)`, r.a, aAdmin, r.b, "user:"+bAdmin, person, "user:"+onlyA, "user:"+both, target)
	require.NoError(t, err)
	for _, binding := range []struct{ account, holder string }{{r.a, onlyA}, {r.a, both}, {r.b, both}} {
		b := insertAB(t, r.ctx, repo, domain.AccessBinding{SubjectType: domain.SubjectTypeUser, SubjectID: domain.SubjectID(binding.holder), RoleID: domain.SystemViewerRoleID, ResourceType: "account", ResourceID: binding.account})
		_, err = r.admin.Exec(r.ctx, `INSERT INTO kaname.access_binding_emitted_tuples
			(binding_id,member_object_type,member_object_id,fga_user,relation,object,source)
			VALUES($1,'iam.user',$2,$3,'viewer',$4,'member')`, string(b.ID), person, "user:"+binding.holder, "iam_user:"+person)
		require.NoError(t, err)
	}
	return func(ctx context.Context, gates *authzcascade.Client, activeA bool) {
		t.Helper()
		object := "iam_user:" + person
		for _, tc := range []struct {
			subject, relation string
			want              bool
		}{
			{aAdmin, "v_get", activeA}, {"user:" + bAdmin, "v_get", true},
			{"user:" + onlyA, "viewer", activeA}, {"user:" + both, "viewer", true},
			{target, "v_get", true},
		} {
			t.Run(tc.subject+"/"+tc.relation, func(t *testing.T) {
				ok, err := gates.Check(ctx, tc.subject, tc.relation, object)
				require.NoError(t, err)
				assert.Equal(t, tc.want, ok, "Check")
				results, err := gates.BatchCheckWithContext(ctx, tc.subject, tc.relation, []string{object}, nil)
				require.NoError(t, err)
				assert.Equal(t, []bool{tc.want}, results, "BatchCheck")
				users, _, err := gates.ListUsers(ctx, "iam_user", person, tc.relation, []string{"user"})
				require.NoError(t, err)
				assert.Equal(t, tc.want, slices.Contains(users, tc.subject), "ListUsers")
				sources, err := gates.Sources(ctx, "iam_user", person, tc.relation)
				require.NoError(t, err)
				assert.Equal(t, tc.want, slices.Contains(sources, tc.subject), "Expand")
				if tc.relation == "viewer" {
					direct, err := gates.DirectRelations(ctx, tc.subject, "iam_user", person, 16)
					require.NoError(t, err)
					assert.Equal(t, tc.want, slices.Contains(direct, tc.relation), "DirectRelations")
					many, err := gates.DirectRelationsMany(ctx, tc.subject, "iam_user", []string{person}, 16)
					require.NoError(t, err)
					assert.Equal(t, tc.want, slices.Contains(many[person], tc.relation), "DirectRelationsMany")
				}
				tx, err := r.runtime.Begin(ctx)
				require.NoError(t, err)
				defer func() { _ = tx.Rollback(ctx) }()
				list, _, err := relverdict.List(ctx, tx, relverdict.ListQuery{Subject: tc.subject, ObjectType: "iam_user", Relation: tc.relation})
				require.NoError(t, err)
				assert.Equal(t, tc.want, slices.Contains(list, person), "List")
			})
		}
	}
}

func TestAccountSuspensionDecisionsOnPrimary(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	r, owner := writerProtocolRigBeforePreparation(t)
	pa := string(seedProject(t, r.ctx, owner, domain.AccountID(r.a), "decision-one").ID)
	pb := string(seedProject(t, r.ctx, owner, domain.AccountID(r.b), "decision-two").ID)
	principal := func(account string) string {
		var id string
		require.NoError(t, r.admin.QueryRow(r.ctx, "SELECT owner_user_id FROM kaname.accounts WHERE id=$1", account).Scan(&id))
		return "user:" + id
	}
	user, admin := principal(r.a), principal(r.b)
	profiles := seedProfileAccess(t, r, owner, user, admin)
	// The same subject must still reach a foreign grant in B even when
	// issuing another key for its service account in A is prohibited.
	sa := "service_account:" + string(seedSA(t, r.ctx, owner, domain.AccountID(r.a), "decision-sa").ID)
	_, err := r.admin.Exec(r.ctx, `INSERT INTO kaname.relation_fact(object_type,object_id,relation,subject) VALUES
 ('account',$1,'viewer',$5),('account',$2,'viewer',$5),
 ('project',$3,'viewer',$5),('project',$4,'viewer',$5),
 ('project',$3,'v_get',$5),('project',$4,'v_get',$5),
 ('cluster',$6,'system_admin',$7),
 ('project',$3,'viewer',$8), ('project',$4,'viewer',$8),
 ('project',$3,'v_get',$8), ('project',$4,'v_get',$8)`, r.a, r.b, pa, pb, user, domain.ClusterSingletonID, admin, sa)
	require.NoError(t, err)
	_, err = r.admin.Exec(r.ctx, `INSERT INTO kaname.resource_mirror
 (object_type,object_id,parent_project_id,parent_account_id)
 VALUES ('compute.instance','compute-a',$1,$2),
 ('compute.instance','compute-b',$3,$4),
 ('compute.instance','compute-conflict',$1,$4)`, pa, r.a, pb, r.b)
	require.NoError(t, err)
	plans, err := authzmodel.Shared()
	require.NoError(t, err)
	primary := kanamepg.NewPrimaryAccountDecisions(r.runtime, plans)
	// The same adapter handles a static installation and a published one.
	ok, err := primary.Check(r.ctx, user, "viewer", "account:"+r.a)
	require.NoError(t, err)
	require.True(t, ok)
	fullContractActivate(t, r)
	_, err = owner.BootstrapCatalogPublication(r.ctx, r.bundle, nil)
	require.NoError(t, err)
	active, err := kanamepg.NewCatalogRepo(r.runtime).LoadActivePublication(r.ctx)
	require.NoError(t, err)
	ctx, err := authzsnapshot.WithContext(r.ctx, &active)
	require.NoError(t, err)
	gates := authzcascade.WrapAdmitted(relverdict.NewAsker(r.runtime), personmarks.New(r.runtime))
	svc := service.NewAuthorizeService(service.AuthorizeServiceConfig{Relations: gates, ClusterAdminChecker: gates, AccountDecisions: primary})
	door, err := authzguard.NewOwnDoor(authzguard.OwnDoorOptions{SelfCheck: gates, ObjectDecisions: primary, PositiveTTL: time.Hour})
	require.NoError(t, err)
	unary := door.Unary()
	// A missing global identity must reach the reset handlers only for
	// cloud administrators. Block shares the relation, not the exception.
	const absent = "usr00000000000000000"
	for _, tc := range []struct {
		method, action string
		request        any
		reset          bool
	}{
		{iamv1.UserService_ResetAccessKeys_FullMethodName, "iam.users.resetAccessKeys", &iamv1.ResetAccessKeysRequest{UserId: absent}, true},
		{iamv1.UserService_ResetSecondFactor_FullMethodName, "iam.users.resetSecondFactor", &iamv1.ResetSecondFactorRequest{UserId: absent}, true},
		{iamv1.UserService_Block_FullMethodName, "iam.users.block", &iamv1.BlockUserRequest{UserId: absent}, false},
	} {
		for _, who := range []string{user, admin} {
			want := who == admin && tc.reset
			actor := operations.WithPrincipal(ctx, operations.Principal{Type: "user", ID: strings.TrimPrefix(who, "user:")})
			called := false
			_, e := unary(actor, tc.request, &grpc.UnaryServerInfo{FullMethod: tc.method}, func(context.Context, any) (any, error) {
				called = true
				return nil, status.Error(codes.NotFound, "User "+absent+" not found")
			})
			if want {
				require.Equal(t, codes.NotFound, status.Code(e), "%s: %v", tc.action, e)
			} else {
				require.Equal(t, codes.PermissionDenied, status.Code(e), "%s: %v", tc.action, e)
			}
			require.Equal(t, want, called)
			q := service.CheckRequest{Subject: who, Resource: service.ResourceRef{Type: "iam_user", ID: absent}, Action: tc.action, RequiredRelation: "identity_suspender"}
			got, e := svc.Check(ctx, q)
			require.NoError(t, e)
			require.Equal(t, want, got.Allowed, tc.action)
			unrelated, wildcard := q, q
			unrelated.RequiredRelation = "viewer"
			wildcard.Resource.ID = "*"
			many, e := svc.BatchCheck(ctx, []service.CheckRequest{unrelated, q, wildcard})
			require.NoError(t, e)
			require.Len(t, many, 3)
			require.False(t, many[0].Allowed)
			require.Equal(t, want, many[1].Allowed, tc.action)
			require.False(t, many[2].Allowed)
		}
	}
	checkPoint := func(who, pid string, allowed bool) {
		t.Helper()
		kind, id, found := strings.Cut(who, ":")
		require.True(t, found)
		actor := operations.WithPrincipal(ctx, operations.Principal{Type: kind, ID: id})
		called := false
		_, e := unary(actor, &iamv1.GetProjectRequest{ProjectId: pid}, &grpc.UnaryServerInfo{FullMethod: iamv1.ProjectService_Get_FullMethodName},
			func(context.Context, any) (any, error) { called = true; return &iamv1.Project{}, nil })
		if allowed {
			require.NoError(t, e)
		} else {
			require.Contains(t, []codes.Code{codes.PermissionDenied, codes.NotFound}, status.Code(e))
		}
		require.Equal(t, allowed, called)
	}
	qa := service.CheckRequest{Subject: user, Resource: service.ResourceRef{Type: "account", ID: r.a}, Action: "iam.account.viewer", RequiredRelation: "viewer"}
	qb := qa
	qb.Resource.ID = r.b
	qpa, qpb := qa, qb
	qpa.Resource = service.ResourceRef{Type: "project", ID: pa}
	qpb.Resource = service.ResourceRef{Type: "project", ID: pb}
	qpa.Action = "iam.project.viewer"
	qpb.Action = qpa.Action
	saA, saB := qpa, qpb
	saA.Subject, saB.Subject = sa, sa
	ga, gb := qa, qb
	ga.Subject, gb.Subject = admin, admin
	ga.RequiredRelation, gb.RequiredRelation = "owner", "owner"
	wildcard := ga
	wildcard.Resource.ID = "*"
	global := ga
	global.Resource = service.ResourceRef{Type: "cluster", ID: domain.ClusterSingletonID}
	global.RequiredRelation = "system_admin"
	cursors := map[string]string{}
	validate := func(open bool) {
		t.Helper()
		var membershipID string
		require.NoError(t, r.admin.QueryRow(ctx, "SELECT id FROM kaname.memberships WHERE user_id=$1 AND account_id=$2", strings.TrimPrefix(admin, "user:"), r.a).Scan(&membershipID))
		scopes := []service.ResourceRef{
			{Type: "iam_user", ID: strings.TrimPrefix(user, "user:")},
			{Type: "cluster", ID: "*"}, {Type: "iam_fgaproxy", ID: "system"},
			{Type: "compute_instance", ID: "compute-a"}, {Type: "compute_instance", ID: "compute-b"},
			{Type: "compute_instance", ID: "compute-conflict"}, {Type: "compute_instance", ID: "missing"},
			{Type: "unrecognized", ID: r.b}, {Type: "membership", ID: membershipID}, qa.Resource, qpb.Resource,
		}
		require.NoError(t, primary.WithAccountDecisions(ctx, scopes, func(reader service.DecisionReader, _ time.Time, got []bool) error {
			require.Equal(t, []bool{true, true, true, open, true, false, false, false, open, open, true}, got)
			accountScope := func(account string, active bool) service.TargetScope {
				return service.TargetScope{Kind: service.TargetScopeAccount, AccountID: domain.AccountID(account), Active: active}
			}
			for _, i := range []int{0, 1, 2} {
				require.Equal(t, service.TargetScope{Kind: service.TargetScopeGlobal, Active: true}, reader.TargetScope(scopes[i]))
			}
			for _, i := range []int{3, 8} {
				if open {
					require.Equal(t, accountScope(r.a, true), reader.TargetScope(scopes[i]))
				} else {
					require.Equal(t, service.TargetScope{}, reader.TargetScope(scopes[i]))
				}
			}
			require.Equal(t, accountScope(r.b, true), reader.TargetScope(scopes[4]))
			require.Equal(t, service.TargetScope{}, reader.TargetScope(scopes[5]))
			require.Equal(t, accountScope(r.a, open), reader.TargetScope(qa.Resource))
			require.Equal(t, accountScope(r.b, true), reader.TargetScope(qpb.Resource))
			return nil
		}))
		for _, who := range []string{user, admin, sa} {
			checkPoint(who, pa, open)
			checkPoint(who, pb, true)
		}
		invalid := qa
		invalid.Subject = ""
		_, bad := svc.Check(ctx, invalid)
		require.ErrorContains(t, bad, "Illegal argument subject")
		mixed, e := svc.BatchCheck(ctx, []service.CheckRequest{invalid, qa, qb})
		require.NoError(t, e)
		require.Len(t, mixed, 3)
		require.Equal(t, []string{bad.Error()}, mixed[0].DenyReasons)
		require.Equal(t, open, mixed[1].Allowed)
		require.True(t, mixed[2].Allowed)
		requests := []service.CheckRequest{qa, qb, ga, gb, qpa, qpb, qa, wildcard, global, saA, saB}
		expected := []bool{open, true, open, true, open, true, open, false, true, open, true}
		results, e := svc.BatchCheck(ctx, requests)
		require.NoError(t, e)
		require.Len(t, results, len(requests))
		for i, q := range requests {
			require.Equal(t, expected[i], results[i].Allowed, "batch %d", i)
			v, e := svc.Check(ctx, q)
			require.NoError(t, e)
			require.Equal(t, expected[i], v.Allowed, "check %d", i)
			rel, e := svc.CheckRelation(ctx, service.CheckRelationRequest{Subject: q.Subject, Relation: q.RequiredRelation, Object: q.Resource.Type + ":" + q.Resource.ID})
			require.NoError(t, e)
			require.Equal(t, expected[i], rel.Allowed, "internal %d", i)
		}
		for _, q := range []service.CheckRequest{qa, qb} {
			query := service.ListSubjectsRequest{ResourceType: q.Resource.Type, ResourceID: q.Resource.ID, Action: q.Action, PageSize: 1}
			page, e1 := svc.ListSubjects(ctx, query)
			tree, e2 := svc.ExpandRelations(ctx, service.ExpandRequest{ResourceType: q.Resource.Type, ResourceID: q.Resource.ID, Relation: q.RequiredRelation})
			if q.Resource.ID == r.a && !open {
				require.ErrorIs(t, e1, iamerr.ErrPermissionDenied)
				require.ErrorIs(t, e2, iamerr.ErrPermissionDenied)
				require.Nil(t, page)
				require.Nil(t, tree)
				query.PageToken = cursors[q.Resource.ID]
				require.NotEmpty(t, query.PageToken)
				old, e := svc.ListSubjects(ctx, query)
				require.ErrorIs(t, e, iamerr.ErrPermissionDenied)
				require.Nil(t, old)
			} else {
				require.NoError(t, e1)
				require.NoError(t, e2)
				var subjects []string
				seen := map[string]bool{}
				for {
					require.LessOrEqual(t, len(page.Subjects), 1)
					subjects = append(subjects, page.Subjects...)
					query.PageToken = page.NextPageToken
					if query.PageToken == "" {
						break
					}
					require.False(t, seen[query.PageToken])
					seen[query.PageToken] = true
					if cursors[q.Resource.ID] == "" {
						cursors[q.Resource.ID] = query.PageToken
					}
					page, e1 = svc.ListSubjects(ctx, query)
					require.NoError(t, e1)
				}
				require.Contains(t, subjects, user)
				require.Contains(t, tree.Tree.Leaves, user)
			}
		}
	}
	validate(true)
	profiles(ctx, gates, true)
	v, e := svc.Check(r.ctx, qa)
	require.ErrorIs(t, e, iamerr.ErrUnavailable)
	require.Nil(t, v)
	stale := active
	stale.Revision++
	wrong, e := authzsnapshot.WithContext(r.ctx, &stale)
	require.NoError(t, e)
	batch, e := svc.BatchCheck(wrong, []service.CheckRequest{qa, qb})
	require.ErrorIs(t, e, iamerr.ErrUnavailable)
	require.Nil(t, batch)
	require.NoError(t, r.repo.WithAccountDecisions(ctx, []service.ResourceRef{qa.Resource, qb.Resource}, func(reader service.DecisionReader, at time.Time, scopes []bool) error {
		require.Equal(t, []bool{true, true}, scopes)
		setSuspensionFixture(t, r, r.a, true, 0)
		// Already-admitted work sees the same snapshot. Fresh decisions must close A.
		ok, e := reader.Check(ctx, user, "viewer", "account:"+r.a)
		require.NoError(t, e)
		require.True(t, ok)
		return nil
	}))
	validate(false)
	profiles(ctx, gates, false)

	// Remove only the status source in this disposable database. All the
	// positive grants, the primary connection and the pinned model survive.
	// Neither cached success nor system_admin may substitute for fresh state.
	_, e = r.admin.Exec(ctx, "ALTER VIEW kaname.active_account_ids RENAME TO unavailable_account_ids")
	require.NoError(t, e)
	for _, q := range []service.CheckRequest{qa, qb, ga, gb, saA, saB} {
		result, err := svc.Check(ctx, q)
		require.ErrorIs(t, err, iamerr.ErrUnavailable)
		require.Nil(t, result)
	}
	batch, e = svc.BatchCheck(ctx, []service.CheckRequest{qa, qb})
	require.ErrorIs(t, e, iamerr.ErrUnavailable)
	require.Nil(t, batch)
	for _, pid := range []string{pa, pb} {
		actor := operations.WithPrincipal(ctx, operations.Principal{Type: "user", ID: strings.TrimPrefix(admin, "user:")})
		_, err := unary(actor, &iamv1.GetProjectRequest{ProjectId: pid}, &grpc.UnaryServerInfo{FullMethod: iamv1.ProjectService_Get_FullMethodName},
			func(context.Context, any) (any, error) {
				t.Fatal("reached a resource without the account status source")
				return nil, nil
			})
		require.Equal(t, codes.Unavailable, status.Code(err))
	}
	_, e = r.admin.Exec(ctx, "ALTER VIEW kaname.unavailable_account_ids RENAME TO active_account_ids")
	require.NoError(t, e)
	validate(false)
	setSuspensionFixture(t, r, r.a, false, 1)
	validate(true)
	profiles(ctx, gates, true)

	// A live identity with no generation witness is never a missing user.
	// Keep the person, the published model and the administrator intact.
	liveID := strings.TrimPrefix(user, "user:")
	reset := service.CheckRequest{Subject: admin, Resource: service.ResourceRef{Type: "iam_user", ID: liveID},
		Action: "iam.users.resetAccessKeys", RequiredRelation: "identity_suspender"}
	got, err := svc.Check(ctx, reset)
	require.NoError(t, err)
	require.True(t, got.Allowed)
	tag, err := r.admin.Exec(ctx, "DELETE FROM kaname.operation_live_instances WHERE object_type='iam.user' AND object_id=$1", liveID)
	require.NoError(t, err)
	require.EqualValues(t, 1, tag.RowsAffected())
	got, err = svc.Check(ctx, reset)
	require.NoError(t, err)
	require.False(t, got.Allowed)
	actor := operations.WithPrincipal(ctx, operations.Principal{Type: "user", ID: strings.TrimPrefix(admin, "user:")})
	_, err = unary(actor, &iamv1.ResetAccessKeysRequest{UserId: liveID}, &grpc.UnaryServerInfo{FullMethod: iamv1.UserService_ResetAccessKeys_FullMethodName},
		func(context.Context, any) (any, error) {
			t.Fatal("allowed reset without an identity generation")
			return nil, nil
		})
	require.Equal(t, codes.PermissionDenied, status.Code(err))
}
