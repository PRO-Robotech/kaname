// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build integration

package pg_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/corelib/operations"
	internaliam "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/internal_iam"
	membershipapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/membership"
	userapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/user"
	"github.com/PRO-Robotech/kaname/internal/authzcascade"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/authzsnapshot"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/personmarks"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	repouser "github.com/PRO-Robotech/kaname/internal/repo/kaname/user"
	"github.com/PRO-Robotech/kaname/internal/service"
	"github.com/PRO-Robotech/kaname/internal/testsupport/activewayin"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// IAM-ID-1-31 and IAM-ID-1-57 must give different answers for the same
// person on the same publication, even while the global question says yes.
func TestMembershipProfileAccountRead(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	r, owner := writerProtocolRigBeforePreparation(t)
	a, b := domain.AccountID(r.a), domain.AccountID(r.b)
	var actor, other domain.UserID
	require.NoError(t, r.admin.QueryRow(r.ctx, "SELECT owner_user_id FROM kaname.accounts WHERE id=$1", a).Scan(&actor))
	require.NoError(t, r.admin.QueryRow(r.ctx, "SELECT owner_user_id FROM kaname.accounts WHERE id=$1", b).Scan(&other))
	uid := domain.UserID(ids.NewID(domain.PrefixUser))
	tx := mustBeginTx(t, r.ctx, r.admin)
	_, err := tx.Exec(r.ctx, `INSERT INTO kaname.users (id,account_id,external_id,email,display_name,invited_by,invite_status,email_verified_at)
 VALUES ($1,$2,'test-profile-reader','member-scope@example.com','Shared person',$3,'ACTIVE',now())`, uid, a, actor)
	require.NoError(t, err)
	activewayin.Seed(t, r.ctx, tx)
	require.NoError(t, tx.Commit(r.ctx))
	mA := seedMembershipRow(t, r.ctx, r.admin, uid, a, "ACTIVE", actor, time.Now())
	mB := seedMembershipRow(t, r.ctx, r.admin, uid, b, "ACTIVE", other, time.Now())
	require.NotEqual(t, mA, mB)
	_, err = r.admin.Exec(r.ctx, `INSERT INTO kaname.relation_fact(object_type,object_id,relation,subject) VALUES
 ('account',$1,'owner',$2) ON CONFLICT DO NOTHING`, a, "user:"+string(actor))
	require.NoError(t, err)
	plans, err := authzmodel.Shared()
	require.NoError(t, err)
	primary := kanamepg.NewPrimaryAccountDecisions(r.runtime, plans)
	repo := primary.PublicViews(r.repo)
	// The generated address belongs to the pair throughout activation.
	pending := domain.UserID(ids.NewID(domain.PrefixUser))
	invite, err := owner.Writer(r.ctx)
	require.NoError(t, err)
	defer policyFixtureRollback(invite)
	_, inserted, err := invite.UsersW().InsertPending(r.ctx, domain.User{
		ID: pending, AccountID: a, Email: "s31-pending@example.com", InvitedBy: actor,
	}, time.Now().Add(time.Hour))
	require.NoError(t, err)
	require.True(t, inserted)
	require.NoError(t, invite.Commit(r.ctx))
	pendingRows := membershipsOf(t, r.ctx, r.admin, pending)
	require.Len(t, pendingRows, 1)
	pendingID := domain.MembershipID(pendingRows[0].ID)
	pre := operations.WithPrincipal(r.ctx, operations.Principal{Type: "user", ID: string(actor)})
	prePoint := userapp.NewGetUserByMembershipUseCase(repo).WithRelationStore(unusedPageRelations{t})
	invited, err := prePoint.Execute(pre, pendingID)
	require.NoError(t, err)
	require.Equal(t, domain.InviteStatusPending, invited.InviteStatus)
	require.Equal(t, pending, invited.ID)
	mayLogin, err := primary.Check(r.ctx, "user:"+string(pending), "profile_reader", "membership:"+string(pendingID))
	require.NoError(t, err)
	require.False(t, mayLogin, "an unverified invite is not an admitted principal")
	markAddressVerified(t, r.ctx, r.admin, pending)
	w, err := owner.Writer(r.ctx)
	require.NoError(t, err)
	defer policyFixtureRollback(w)
	_, err = w.UsersW().ActivateInvite(r.ctx, pending, "s31-confirmed", "Confirmed")
	require.NoError(t, err)
	activewayin.Seed(t, r.ctx, kanamepg.WriterTx(w))
	require.NoError(t, w.Commit(r.ctx))
	activeRows := membershipsOf(t, r.ctx, r.admin, pending)
	require.Len(t, activeRows, 1)
	require.Equal(t, pendingRows[0].ID, activeRows[0].ID)
	require.Equal(t, "ACTIVE", activeRows[0].State)

	fullContractActivate(t, r)
	_, err = owner.BootstrapCatalogPublication(r.ctx, r.bundle, nil)
	require.NoError(t, err)
	pub, err := kanamepg.NewCatalogRepo(r.runtime).LoadActivePublication(r.ctx)
	require.NoError(t, err)
	pinned, err := authzsnapshot.WithContext(r.ctx, &pub)
	require.NoError(t, err)
	ctx := operations.WithPrincipal(pinned, operations.Principal{Type: "user", ID: string(actor)})
	get := userapp.NewGetUserUseCase(repo).WithRelationStore(unusedPageRelations{t})
	point := userapp.NewGetUserByMembershipUseCase(repo).WithRelationStore(unusedPageRelations{t})
	list := userapp.NewListUsersUseCase(repo).WithRelationStore(unusedPageRelations{t})
	confirmed, err := point.Execute(ctx, pendingID)
	require.NoError(t, err)
	require.Equal(t, pending, confirmed.ID)
	require.Equal(t, domain.InviteStatusActive, confirmed.InviteStatus)
	u, err := get.Execute(ctx, uid)
	require.NoError(t, err)
	require.Equal(t, uid, u.ID)
	membershipGet := membershipapp.NewGetMembershipUseCase(primary)
	ma, err := membershipGet.Execute(ctx, a, mA)
	require.NoError(t, err)
	require.Equal(t, uid, ma.UserID)
	_, err = membershipGet.Execute(ctx, a, mB)
	require.Equal(t, codes.NotFound, status.Code(err))
	t.Logf("global Get OK, Membership.Get(A,mA) OK, Membership.Get(A,mB) NotFound, publication=%d digest=%s catalog=%s", pub.Revision, pub.Digest, pub.CatalogID)
	for _, tc := range []struct {
		account domain.AccountID
		id      domain.MembershipID
		want    bool
	}{{a, mA, true}, {b, mB, false}} {
		scenario := "IAM-ID-1-57"
		if tc.want {
			scenario = "IAM-ID-1-31"
		}
		t.Run(scenario, func(t *testing.T) {
			allowed, err := primary.Check(ctx, "user:"+string(actor), "profile_reader", "membership:"+string(tc.id))
			require.NoError(t, err)
			require.Equal(t, tc.want, allowed)
			profile, err := point.Execute(ctx, tc.id)
			if tc.want {
				require.NoError(t, err)
				require.Equal(t, uid, profile.ID)
				require.Empty(t, profile.InvitedBy)
				require.Empty(t, profile.ExternalID)
			} else {
				require.Nil(t, profile)
				require.Equal(t, codes.NotFound, status.Code(err), "%v", err)
			}
			users, _, err := list.Execute(ctx, repouser.ListFilter{AccountID: tc.account, Filter: `email="member-scope@example.com"`})
			require.NoError(t, err)
			t.Logf("scoped List allowed=%t rows=%d", tc.want, len(users))
			if tc.want {
				require.Len(t, users, 1)
				require.Equal(t, *profile, users[0])
			} else {
				assert.Empty(t, users, "profile from A leaked into account B")
			}
		})
	}
	plan, err := pub.Plans.Plan("membership", "profile_reader")
	require.NoError(t, err)
	require.NotEmpty(t, plan.Atoms)
	assert.NotNil(t, iamv1.File_kaname_cloud_iam_v1_user_service_proto.Services().ByName("UserService").Methods().ByName("GetByMembership"))
}

// IAM-ID-1-31 and IAM-ID-1-57 on actual projected role rules. Use the same
// person for both objects, so accidental fallback to iam_user cannot pass.
func TestMembershipProfileGrantScope(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	r, owner := writerProtocolRigBeforePreparation(t)
	member := func(suffix string) string {
		t.Helper()
		id := seedMemberUser(t, r.ctx, r.admin, r.a, "profile-"+suffix)
		markAddressVerified(t, r.ctx, r.admin, id)
		return id
	}
	write := func(sql string, args ...any) {
		t.Helper()
		tag, err := r.admin.Exec(r.ctx, sql, args...)
		require.NoError(t, err)
		require.Positive(t, tag.RowsAffected())
	}
	uid, delegate, admin, viewer := member("target"), member("delegate"), member("admin"), member("viewer")
	groupUser, system, listOnly := member("group"), member("system"), member("list")
	byName, byLabel, unrelated := member("by-name"), member("by-label"), member("unrelated")
	stale, wide := member("stale"), member("wide")
	a, b := domain.AccountID(r.a), domain.AccountID(r.b)
	ma := seedMembershipRow(t, r.ctx, r.admin, domain.UserID(uid), a, "ACTIVE", domain.UserID(admin), time.Now())
	mb := seedMembershipRow(t, r.ctx, r.admin, domain.UserID(uid), b, "ACTIVE", domain.UserID(viewer), time.Now())
	write(`UPDATE kaname.users SET labels='{"team":"north"}' WHERE id=$1`, uid)
	sevenCRUDSystemRelation(t, r, admin, "account", r.a, "admin")
	timer := member("admin-timer")
	timerID := sevenCRUDSystemRelation(t, r, timer, "account", r.a, "admin")
	cloud := member("cloud-timer")
	cloudID := sevenCRUDSystemRelation(t, r, cloud, "cluster", domain.ClusterSingletonID, "system_admin")
	tx := mustBeginTx(t, r.ctx, r.admin)
	_, created, err := kanamepg.NewClusterAdminGrantWriter(r.admin).Grant(r.ctx, tx, domain.GrantSubjectTypeUser, domain.SubjectID(system), system)
	require.NoError(t, err)
	require.True(t, created)
	require.NoError(t, tx.Commit(r.ctx))
	write(`INSERT INTO kaname.relation_fact(object_type,object_id,relation,subject) VALUES
        ('account',$1,'viewer',$2),('cluster',$3,'system_admin',$4),
        ('membership',$5,'profile_grantee',$6), ('membership',$5,'subject',$6),
        ('iam_user',$7,'v_get',$6)`,
		r.a, "user:"+viewer, domain.ClusterSingletonID, "user:"+system, ma, "user:"+stale, uid)
	get := domain.Rule{Module: "iam", Resources: []string{"user"}, Verbs: []string{"get"}}
	grant := func(subject, name string, rule domain.Rule) domain.AccessBindingID {
		t.Helper()
		return groupLifecycleBinding(t, r, r.a, subject, "profile_"+name, rule)
	}
	direct := grant(delegate, "direct", get)
	onlyList := get
	onlyList.Verbs = []string{"list"}
	grant(listOnly, "list", onlyList)
	names := get
	names.ResourceNames = []string{uid}
	grant(byName, "name", names)
	names.ResourceNames = []string{unrelated}
	grant(unrelated, "wrong_name", names)
	labels := get
	labels.MatchLabels = map[string]string{"team": "north"}
	grant(byLabel, "team", labels)
	labels.MatchLabels = map[string]string{"team": "south"}
	grant(unrelated, "wrong_team", labels)
	scopedGroupLifecycleBinding(t, r, domain.ScopeAnchor{Type: "cluster", ID: domain.ClusterSingletonID}, wide, "profile_wide", get)
	var role domain.RoleID
	require.NoError(t, r.admin.QueryRow(r.ctx, "SELECT role_id FROM kaname.access_bindings WHERE id=$1", direct).Scan(&role))
	group := seedGroup(t, r.ctx, owner, a, "profile-group")
	sa := seedSA(t, r.ctx, owner, a, "profile-sa")
	w, err := owner.Writer(r.ctx)
	require.NoError(t, err)
	defer policyFixtureRollback(w)
	require.NoError(t, w.GroupsW().AddMember(r.ctx, domain.GroupMember{GroupID: group.ID, MemberType: domain.SubjectTypeUser, MemberID: domain.SubjectID(groupUser)}))
	require.NoError(t, w.Commit(r.ctx))
	bind := func(kind domain.SubjectType, id, target string) domain.AccessBindingID {
		t.Helper()
		b := domain.AccessBinding{RoleID: role, SubjectType: kind, SubjectID: domain.SubjectID(id), ResourceType: "account", ResourceID: r.a, Scope: domain.ScopeAccount, Status: domain.AccessBindingStatusActive}
		if target != "" {
			b.Target.Resources = []domain.ResourceRef{{Type: "iam.user", ID: target}}
		}
		return insertAB(t, r.ctx, owner, b).ID
	}
	bind(domain.SubjectTypeGroup, string(group.ID), "")
	expiring := bind(domain.SubjectTypeServiceAccount, string(sa.ID), uid)
	bind(domain.SubjectTypeUser, unrelated, unrelated)
	plans, err := authzmodel.Shared()
	require.NoError(t, err)
	primary := kanamepg.NewPrimaryAccountDecisions(r.runtime, plans)
	views := primary.PublicViews(r.repo)
	point := userapp.NewGetUserByMembershipUseCase(views).WithRelationStore(unusedPageRelations{t})
	list := userapp.NewListUsersUseCase(views).WithRelationStore(unusedPageRelations{t})
	gates := authzcascade.WrapAdmitted(relverdict.NewAsker(r.runtime), personmarks.New(r.runtime))
	svc := service.NewAuthorizeService(service.AuthorizeServiceConfig{Relations: gates, ClusterAdminChecker: gates, AccountDecisions: primary})
	internal := internaliam.NewHandler(nil, svc)
	ctx := r.ctx
	const action = "iam.users.getByMembership"
	const relation = "profile_reader"
	check := func(t *testing.T, subject string, wantA, wantB bool) {
		t.Helper()
		kind, actor, _ := strings.Cut(subject, ":")
		principal := operations.WithPrincipal(ctx, operations.Principal{Type: kind, ID: actor})
		var requests []service.CheckRequest
		for _, tc := range []struct {
			account domain.AccountID
			id      domain.MembershipID
			want    bool
		}{{a, ma, wantA}, {b, mb, wantB}} {
			object := "membership:" + string(tc.id)
			q := service.CheckRequest{Subject: subject, Resource: service.ResourceRef{Type: "membership", ID: string(tc.id)}, Action: action}
			requests = append(requests, q)
			result, e := svc.Check(ctx, q)
			require.NoError(t, e)
			require.Equal(t, tc.want, result.Allowed, "Authorize.Check %s on %s", subject, object)
			resp, e := internal.Check(ctx, &iamv1.CheckRequest{SubjectId: subject, Object: object, Relation: relation, Consistency: iamv1.CheckRequest_HIGHER_CONSISTENCY})
			require.NoError(t, e)
			require.Equal(t, tc.want, resp.Allowed, "internal Check %s on %s", subject, object)
			if !tc.want {
				require.Empty(t, result.DenyReasons)
				require.Empty(t, resp.Reason)
				require.Empty(t, svc.NeutralDenyReasons(ctx, q))
			}
			u, e := point.Execute(principal, tc.id)
			if tc.want {
				require.NoError(t, e)
				require.Equal(t, domain.UserID(uid), u.ID)
				require.Empty(t, u.InvitedBy)
				require.Empty(t, u.Labels)
			} else {
				require.Nil(t, u)
				require.Equal(t, codes.NotFound, status.Code(e), "%v", e)
			}
			rows, next, e := list.Execute(principal, repouser.ListFilter{AccountID: tc.account, Filter: `email="m-profile-target@example.com"`})
			require.NoError(t, e)
			require.Empty(t, next)
			if tc.want {
				require.Equal(t, []domain.User{*u}, rows)
			} else {
				require.Empty(t, rows)
			}
		}
		// Out of order, with a duplicate and with an explicit relation on one item.
		explicit := requests[0]
		explicit.RequiredRelation = relation
		answers, e := svc.BatchCheck(ctx, []service.CheckRequest{requests[1], requests[0], explicit})
		require.NoError(t, e)
		require.Len(t, answers, 3)
		for _, answer := range answers {
			require.Empty(t, answer.DenyReasons)
		}
		require.Equal(t, []bool{wantB, wantA, wantA}, []bool{answers[0].Allowed, answers[1].Allowed, answers[2].Allowed})
	}
	u := func(id string) string { return "user:" + id }
	testMatrix := func() {
		for _, tc := range []struct {
			name, subject string
			wantA, wantB  bool
		}{
			{"self", u(uid), true, true}, {"admin", u(admin), true, false}, {"system administrator", u(system), true, true},
			{"account viewer", u(viewer), false, false}, {"delegate", u(delegate), true, false}, {"group", u(groupUser), true, false},
			{"service account", "service_account:" + string(sa.ID), true, false}, {"list only", u(listOnly), false, false},
			{"name", u(byName), true, false}, {"labels", u(byLabel), true, false}, {"wrong selectors and target", u(unrelated), false, false},
			{"copied facts", u(stale), false, false}, {"cluster grant", u(wide), true, true},
		} {
			t.Run(tc.name, func(t *testing.T) { check(t, tc.subject, tc.wantA, tc.wantB) })
		}
	}
	testMatrix()
	t.Run("ancestor grant deadlines", func(t *testing.T) {
		check(t, u(timer), true, false)
		check(t, u(cloud), true, true)
		write("UPDATE kaname.access_bindings SET expires_at=clock_timestamp() WHERE id=$1", timerID)
		write("UPDATE kaname.access_bindings SET status='REVOKED',revoked_at=clock_timestamp() WHERE id=$1", cloudID)
		var copied int
		require.NoError(t, r.admin.QueryRow(ctx, `SELECT count(*) FROM kaname.relation_fact
            WHERE (subject=$1 AND relation='admin' AND object_type='account') OR (subject=$2 AND relation='system_admin' AND object_type='cluster')`, u(timer), u(cloud)).Scan(&copied))
		require.Equal(t, 2, copied)
		check(t, u(timer), false, false)
		check(t, u(cloud), false, false)
	})
	if t.Failed() {
		return
	}
	allowed, err := primary.Check(ctx, u(delegate), "v_get", "iam_user:"+uid)
	require.NoError(t, err)
	require.True(t, allowed)
	allowed, err = primary.Check(ctx, u(viewer), "viewer", "account:"+r.a)
	require.NoError(t, err)
	require.True(t, allowed)
	// Removing the type or one of its inputs from the selected plan must
	// change the verdict even if a global get would still succeed.
	for _, reduced := range []string{
		strings.Replace(authzmodel.DSL, "type membership\n", "type absent_membership\n", 1),
		strings.Replace(authzmodel.DSL, "subject or profile_grantee or admin from account", "subject or admin from account", 1),
	} {
		require.NotEqual(t, authzmodel.DSL, reduced)
		legacy, e := authzmodel.New(reduced)
		require.NoError(t, e)
		ok, e := kanamepg.NewPrimaryAccountDecisions(r.runtime, legacy).Check(ctx, u(delegate), relation, "membership:"+string(ma))
		require.NoError(t, e)
		require.False(t, ok)
	}
	for _, bad := range []service.CheckRequest{
		{Subject: u(system), Action: "iam.users.delete", Resource: service.ResourceRef{Type: "membership", ID: string(ma)}},
		{Subject: u(system), Action: action, RequiredRelation: "subject", Resource: service.ResourceRef{Type: "membership", ID: string(ma)}},
		{Subject: u(system), Action: action, Resource: service.ResourceRef{Type: "membership", ID: "*"}},
	} {
		result, e := svc.Check(ctx, bad)
		require.NoError(t, e)
		require.False(t, result.Allowed)
		many, e := svc.BatchCheck(ctx, []service.CheckRequest{bad})
		require.NoError(t, e)
		require.False(t, many[0].Allowed)
		require.Empty(t, result.DenyReasons)
		require.Empty(t, many[0].DenyReasons)
	}
	_, err = svc.ListSubjects(ctx, service.ListSubjectsRequest{ResourceType: "membership", ResourceID: string(ma), Action: action})
	require.ErrorContains(t, err, "Illegal argument")
	_, err = svc.ExpandRelations(ctx, service.ExpandRequest{ResourceType: "membership", ResourceID: string(ma), Relation: relation})
	require.ErrorContains(t, err, "Illegal argument")
	_, err = internal.Check(ctx, &iamv1.CheckRequest{SubjectId: u(system), Object: "membership:" + string(ma), Relation: "profile_grantee"})
	require.Equal(t, codes.InvalidArgument, status.Code(err))
	_, _, err = gates.ListUsers(ctx, "membership", string(ma), relation, []string{"user"})
	require.Error(t, err)
	_, err = gates.Sources(ctx, "membership", string(ma), relation)
	require.Error(t, err)
	directFacts, err := gates.DirectRelations(ctx, u(stale), "membership", string(ma), 16)
	require.NoError(t, err)
	require.Empty(t, directFacts)

	groupLifecycleBinding(t, r, r.b, delegate, "profile_independent", get)
	check(t, u(delegate), true, true)
	write(`UPDATE kaname.access_bindings SET expires_at=clock_timestamp() WHERE id=$1`, expiring)
	check(t, "service_account:"+string(sa.ID), false, false)
	door, err := authzguard.NewOwnDoor(authzguard.OwnDoorOptions{SelfCheck: gates, ObjectDecisions: primary, PositiveTTL: time.Hour})
	require.NoError(t, err)
	request := &iamv1.GetUserByMembershipRequest{MembershipId: string(ma)}
	entered := false
	_, err = door.Unary()(operations.WithPrincipal(ctx, operations.Principal{Type: "user", ID: delegate}), request,
		&grpc.UnaryServerInfo{FullMethod: iamv1.UserService_GetByMembership_FullMethodName},
		func(call context.Context, _ any) (any, error) {
			entered = true
			write(`UPDATE kaname.access_bindings SET status='REVOKED',revoked_at=clock_timestamp() WHERE id=$1`, direct)
			return point.Execute(call, ma)
		})
	require.True(t, entered, "%v", err)
	require.Equal(t, codes.NotFound, status.Code(err), "%v", err)
	check(t, u(delegate), false, true)
	write("DELETE FROM kaname.memberships WHERE id=$1", ma)
	check(t, u(system), false, true)
	check(t, u(uid), false, true)
	require.Equal(t, ma, seedMembershipRow(t, r.ctx, r.admin, domain.UserID(uid), a, "ACTIVE", domain.UserID(admin), time.Now()))
	check(t, u(stale), false, false)
	check(t, u(delegate), false, true)
	grant(delegate, "fresh", get)
	check(t, u(delegate), true, true)
	fullContractActivate(t, r)
	_, err = owner.BootstrapCatalogPublication(r.ctx, r.bundle, nil)
	require.NoError(t, err)
	pub, err := kanamepg.NewCatalogRepo(r.runtime).LoadActivePublication(ctx)
	require.NoError(t, err)
	ctx, err = authzsnapshot.WithContext(ctx, &pub)
	require.NoError(t, err)
	check(t, u(admin), true, false)
	check(t, u(delegate), true, true)
	check(t, u(groupUser), true, false)
	setSuspensionFixture(t, r, r.a, true, 0)
	check(t, u(admin), false, false)
	check(t, u(system), false, true)
	check(t, u(delegate), false, true)
	setSuspensionFixture(t, r, r.a, false, 1)
	check(t, u(delegate), true, true)
}

func TestMembershipProfileRoleDowngrade(t *testing.T) {
	w := delegationUCFixture(t)
	r := w.r
	uid := seedMemberUser(t, r.ctx, r.admin, r.a, "profile-role")
	m := seedMembershipRow(t, r.ctx, r.admin, domain.UserID(uid), domain.AccountID(r.a), "ACTIVE", domain.UserID(w.owner), time.Now())
	id := domain.AccessBindingID(ids.NewID("acb"))
	materializeAdministrativeHolder(t, w, id, domain.Subject{Type: domain.SubjectTypeUser, ID: domain.SubjectID(w.member)})
	check := func(want bool) {
		t.Helper()
		got, err := w.door.Check(r.ctx, "user:"+w.member, "profile_reader", "membership:"+string(m))
		require.NoError(t, err)
		require.Equal(t, want, got)
		beforeFirstPublication, err := relverdict.NewAsker(r.runtime).Allowed(r.ctx, "user:"+w.member, "membership", string(m), "profile_reader", nil)
		require.NoError(t, err)
		require.Equal(t, want, beforeFirstPublication)
	}
	check(true)
	// Role.Update commits before the asynchronous member reconciler.
	// Keep the old fact and ledger throughout. An explicit delete gives no
	// tier, and a wildcard confined to another account no longer covers A.
	change := func(rule domain.Rule, want bool) {
		t.Helper()
		rules, err := domain.EncodeRules(domain.Rules{rule})
		require.NoError(t, err)
		tag, err := r.admin.Exec(r.ctx, `UPDATE kaname.roles SET rules=$2,permissions='[]' WHERE id=$1`, domain.ClusterAdminRoleID, rules)
		require.NoError(t, err)
		require.EqualValues(t, 1, tag.RowsAffected())
		stale, err := w.door.Check(r.ctx, "user:"+w.member, "admin", "account:"+r.a)
		require.NoError(t, err)
		require.True(t, stale)
		check(want)
	}
	role := domain.Rule{Module: "iam", Resources: []string{"account"}, Verbs: []string{"delete"}}
	change(role, false)
	role.Verbs = []string{"*"}
	role.ResourceNames = []string{ids.NewID("acc")}
	change(role, false)
	role.ResourceNames = []string{r.a}
	change(role, true)
	role.ResourceNames = nil
	role.MatchLabels = map[string]string{"team": "not-this-account"}
	change(role, false)
}
