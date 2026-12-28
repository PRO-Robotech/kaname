// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package user

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/authzfilter"
	"github.com/PRO-Robotech/kaname/internal/clients"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	kanamerepo "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	repouser "github.com/PRO-Robotech/kaname/internal/repo/kaname/user"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/visibility"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

const (
	listAcctA = "acc0000000000000aaaa"
	listAcctB = "acc0000000000000bbbb"
	listSelf  = "usr0000000000000cafe"
	listUser1 = "usr00000000000000001"
	listUser2 = "usr00000000000000002"
	listUser3 = "usr00000000000000003"
	listMbr1A = "mbr-00000000000000001"
	listMbr1B = "mbr-00000000000000002"
	listMbr2A = "mbr-00000000000000003"
	listMbr3A = "mbr-00000000000000004"
	listSelfA = "mbr-00000000000000005"
)

type scopeUserRepo struct {
	kanamerepo.Repository
	users        []domain.User
	memberships  map[domain.AccountID]map[domain.UserID]domain.MembershipID
	lookupErr    error
	lookupCalls  [][]domain.UserID
	listCalls    int
	lastFilter   string
	pointLookups int
}

func (f *scopeUserRepo) Reader(context.Context) (kanamerepo.Reader, error) {
	return &scopeUserReader{parent: f}, nil
}

type scopeUserReader struct {
	kanamerepo.Reader
	parent *scopeUserRepo
}

func (r *scopeUserReader) Users() repouser.ReaderIface  { return &scopeUserRdr{parent: r.parent} }
func (*scopeUserReader) Rollback(context.Context) error { return nil }

func (*scopeUserReader) Visibility() visibility.ReaderIface { return usrUnrestrictedVisibility{} }

type usrUnrestrictedVisibility struct{}

func (usrUnrestrictedVisibility) ScopeOf(context.Context, visibility.Subject) (visibility.Scope, error) {
	return visibility.Scope{Unrestricted: true}, nil
}

type scopeUserRdr struct {
	repouser.ReaderIface
	parent *scopeUserRepo
}

func (r *scopeUserRdr) List(_ context.Context, f repouser.ListFilter) ([]domain.User, string, error) {
	r.parent.listCalls++
	r.parent.lastFilter = f.Filter
	var rows []domain.User
	for _, u := range r.parent.users {
		if f.AccountID != "" && r.parent.memberships[f.AccountID][u.ID] == "" {
			continue
		}
		if f.After != nil && (u.CreatedAt.Before(f.After.CreatedAt) || (u.CreatedAt.Equal(f.After.CreatedAt) && string(u.ID) <= f.After.ID)) {
			continue
		}
		rows = append(rows, u)
		if len(rows) == int(f.PageSize) {
			break
		}
	}
	return rows, "", nil
}

func (r *scopeUserRdr) MembershipProfileIDs(_ context.Context, a domain.AccountID, ids []domain.UserID) (map[domain.UserID]domain.MembershipID, error) {
	r.parent.lookupCalls = append(r.parent.lookupCalls, slices.Clone(ids))
	memberships := make(map[domain.UserID]domain.MembershipID, len(ids))
	for _, id := range ids {
		if m := r.parent.memberships[a][id]; m != "" {
			memberships[id] = m
		}
	}
	return memberships, r.parent.lookupErr
}

func (r *scopeUserRdr) MembershipProfileAccount(_ context.Context, id domain.MembershipID) (domain.AccountID, error) {
	for account, members := range r.parent.memberships {
		for _, member := range members {
			if member == id {
				return account, nil
			}
		}
	}
	return "", iamerr.ErrNotFound
}

func (r *scopeUserRdr) ProfileByMembershipID(_ context.Context, id domain.MembershipID) (domain.User, error) {
	r.parent.pointLookups++
	if r.parent.lookupErr != nil {
		return domain.User{}, r.parent.lookupErr
	}
	for _, members := range r.parent.memberships {
		for _, u := range r.parent.users {
			if members[u.ID] == id {
				return u, nil
			}
		}
	}
	return domain.User{}, iamerr.ErrNotFound
}

type userUnionFGAStub struct {
	clients.RelationQueries
	mu        sync.Mutex
	grants    map[string]map[string][]string
	err       error
	errObject string
	calls     []string
	batches   [][]string
}

func newUserUnionFGAStub() *userUnionFGAStub {
	return &userUnionFGAStub{grants: map[string]map[string][]string{}}
}

func (s *userUnionFGAStub) set(relation, subject string, objects ...string) {
	if s.grants[relation] == nil {
		s.grants[relation] = map[string][]string{}
	}
	s.grants[relation][subject] = objects
}

func (s *userUnionFGAStub) Check(ctx context.Context, subject, relation, object string) (bool, error) {
	return s.CheckWithContext(ctx, subject, relation, object, nil)
}

func (s *userUnionFGAStub) CheckWithContext(_ context.Context, subject, relation, object string, _ map[string]any) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls = append(s.calls, relation+" "+object)
	if s.err != nil && (s.errObject == "" || object == s.errObject) {
		return false, s.err
	}
	return slices.Contains(s.grants[relation][subject], object), nil
}

func (s *userUnionFGAStub) BatchCheckWithContext(ctx context.Context, subject, relation string,
	objects []string, condCtx map[string]any) ([]bool, error) {
	if len(objects) > authzfilter.MaxBatchChecksPerRequest {
		return nil, fmt.Errorf("batch received %d objects", len(objects))
	}
	s.mu.Lock()
	s.batches = append(s.batches, slices.Clone(objects))
	s.mu.Unlock()
	out := make([]bool, len(objects))
	for i, object := range objects {
		allowed, err := s.CheckWithContext(ctx, subject, relation, object, condCtx)
		if err != nil {
			return nil, err
		}
		out[i] = allowed
	}
	return out, nil
}

func userIDs(in []domain.User) []string {
	out := make([]string, 0, len(in))
	for _, u := range in {
		out = append(out, string(u.ID))
	}
	return out
}

func ctxListUser(id string) context.Context {
	return operations.WithPrincipal(context.Background(), operations.Principal{Type: "user", ID: id})
}

func profileFixture() *scopeUserRepo {
	repo := &scopeUserRepo{
		memberships: map[domain.AccountID]map[domain.UserID]domain.MembershipID{
			listAcctA: {listUser1: listMbr1A, listUser2: listMbr2A, listUser3: listMbr3A, listSelf: listSelfA},
			listAcctB: {listUser1: listMbr1B},
		},
	}
	for i, id := range []domain.UserID{listUser1, listUser2, listUser3, listSelf} {
		repo.users = append(repo.users, domain.User{
			ID: id, AccountID: listAcctA, ExternalID: "provider-id", Email: "person@example.com",
			DisplayName: "Person", InviteStatus: domain.InviteStatusActive, InvitedBy: listSelf,
			CreatedAt: time.Unix(int64(i)+1, 0), InviteExpiresAt: time.Unix(int64(i)+10, 0),
			Labels: domain.Labels{"private": "label"}, AccessLabels: domain.Labels{"private": "access-label"},
		})
	}
	return repo
}

func TestListUsers_PageMembershipRequiresReadRelation(t *testing.T) {
	// Keep the original three global decisions and exercise both list
	// contracts with the very same caller, user and relation store.
	for _, tc := range []struct {
		name, relation string
		wantGlobal     []string
	}{
		{name: "ярус — Get откажет", relation: "viewer"},
		{name: "объектный грант-селектор", relation: "v_list"},
		{name: "отношение, которым гейтится Get", relation: "v_get", wantGlobal: []string{listUser1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const caller = "usr0000000000000deaf"
			ctx := ctxListUser(caller)
			repo := profileFixture()
			fga := newUserUnionFGAStub()
			fga.set(tc.relation, "user:"+caller, "iam_user:"+listUser1)
			uc := NewListUsersUseCase(repo).WithRelationStore(fga)
			global, _, err := uc.Execute(ctx, repouser.ListFilter{})
			require.NoError(t, err)
			require.ElementsMatch(t, tc.wantGlobal, userIDs(global))
			require.Contains(t, fga.calls, "v_get iam_user:"+listUser1)

			account := repouser.ListFilter{AccountID: listAcctA}
			scoped, _, err := uc.Execute(ctx, account)
			require.NoError(t, err)
			require.Empty(t, scoped)
			require.Contains(t, fga.calls, "profile_reader membership:"+listMbr1A)

			fga.set("profile_reader", "user:"+caller, "membership:"+listMbr1A)
			scoped, _, err = uc.Execute(ctx, account)
			require.NoError(t, err)
			require.Equal(t, []string{listUser1}, userIDs(scoped))
			global, _, err = uc.Execute(ctx, repouser.ListFilter{})
			require.NoError(t, err)
			require.ElementsMatch(t, tc.wantGlobal, userIDs(global))
		})
	}

	for _, tc := range []struct {
		name, relation, object string
		wantSeen               []string
	}{
		{name: "account viewer", relation: "viewer", object: "membership:" + listMbr1A},
		{name: "list only", relation: "v_list", object: "membership:" + listMbr1A},
		{name: "global reader", relation: "v_get", object: "iam_user:" + listUser1},
		{name: "profile reader wrong account", relation: "profile_reader", object: "membership:" + listMbr1B},
		{name: "profile reader", relation: "profile_reader", object: "membership:" + listMbr1A, wantSeen: []string{listUser1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			repo := profileFixture()
			fga := newUserUnionFGAStub()
			fga.set(tc.relation, "user:"+listSelf, tc.object)
			uc := NewListUsersUseCase(repo).WithRelationStore(fga)
			out, _, err := uc.Execute(ctxListUser(listSelf), repouser.ListFilter{AccountID: listAcctA})
			require.NoError(t, err)
			require.ElementsMatch(t, tc.wantSeen, userIDs(out))
			require.Equal(t, [][]string{{"membership:" + listMbr1A, "membership:" + listMbr2A, "membership:" + listMbr3A, "membership:" + listSelfA}}, fga.batches)
			assert.Len(t, repo.lookupCalls, 1)
		})
	}
}

func TestListUsers_MembershipWithoutGrant_Hidden(t *testing.T) {
	repo := profileFixture()
	fga := newUserUnionFGAStub()
	uc := NewListUsersUseCase(repo).WithRelationStore(fga)
	out, next, err := uc.Execute(ctxListUser(listSelf), repouser.ListFilter{AccountID: listAcctA})
	require.NoError(t, err)
	assert.Empty(t, out)
	assert.Empty(t, next)
	assert.Contains(t, fga.calls, "profile_reader membership:"+listMbr1A)
}

func TestListUsers_SelfVisible(t *testing.T) {
	repo := profileFixture()
	fga := newUserUnionFGAStub()
	fga.set("profile_reader", "user:"+listSelf, "membership:"+listSelfA)
	uc := NewListUsersUseCase(repo).WithRelationStore(fga)
	out, _, err := uc.Execute(ctxListUser(listSelf), repouser.ListFilter{AccountID: listAcctA})
	require.NoError(t, err)
	assert.Equal(t, []string{listSelf}, userIDs(out))
}

func TestListUsers_ScopedClusterAdminRequiresProfileReader(t *testing.T) {
	repo := profileFixture()
	fga := newUserUnionFGAStub()
	fga.set("system_admin", "user:"+listSelf, "cluster:"+domain.ClusterSingletonID)
	uc := NewListUsersUseCase(repo).WithRelationStore(fga)
	ctx := ctxListUser(listSelf)
	f := repouser.ListFilter{AccountID: listAcctA}
	out, next, err := uc.Execute(ctx, f)
	require.NoError(t, err)
	assert.Empty(t, out)
	assert.Empty(t, next)

	fga.set("profile_reader", "user:"+listSelf, "membership:"+listMbr1A)
	out, _, err = uc.Execute(ctx, f)
	require.NoError(t, err)
	assert.Equal(t, []string{listUser1}, userIDs(out))
}

func TestListUsers_UnscopedKeepsReadRelationAndFields(t *testing.T) {
	repo := profileFixture()
	fga := newUserUnionFGAStub()
	const caller = "usr0000000000000deaf"
	fga.set("viewer", "user:"+caller, "iam_user:"+listUser1)
	fga.set("v_list", "user:"+caller, "iam_user:"+listUser2)
	fga.set("v_get", "user:"+caller, "iam_user:"+listUser3)
	uc := NewListUsersUseCase(repo).WithRelationStore(fga)
	const filter = `external_id="provider-id"`
	out, next, err := uc.Execute(ctxListUser(caller), repouser.ListFilter{Filter: filter})
	require.NoError(t, err)
	require.Equal(t, []domain.User{repo.users[2]}, out)
	assert.Empty(t, next)
	assert.Empty(t, repo.lookupCalls)
	assert.Equal(t, filter, repo.lastFilter)
}

func TestListUsers_SelfFloor_NoFGATuple(t *testing.T) {
	repo := profileFixture()
	fga := newUserUnionFGAStub()
	uc := NewListUsersUseCase(repo).WithRelationStore(fga)
	out, next, err := uc.Execute(ctxListUser(listSelf), repouser.ListFilter{})
	require.NoError(t, err)
	assert.Equal(t, []string{listSelf}, userIDs(out))
	assert.Empty(t, next)
	assert.Equal(t, [][]string{{"iam_user:" + listUser1, "iam_user:" + listUser2, "iam_user:" + listUser3}}, fga.batches)
}

func TestListUsers_SelfFloor_ServiceAccountPrincipal_NoSelf(t *testing.T) {
	repo := profileFixture()
	fga := newUserUnionFGAStub()
	uc := NewListUsersUseCase(repo).WithRelationStore(fga)
	// Deliberately use the same ID as a candidate user.
	ctx := operations.WithPrincipal(context.Background(), operations.Principal{Type: "service_account", ID: listUser1})
	out, next, err := uc.Execute(ctx, repouser.ListFilter{})
	require.NoError(t, err)
	assert.Empty(t, out)
	assert.Empty(t, next)
	assert.Contains(t, fga.calls, "v_get iam_user:"+listUser1)
}

func TestListUsers_ScopedPageOrderAndProfileProjection(t *testing.T) {
	repo := profileFixture()
	fga := newUserUnionFGAStub()
	fga.set("profile_reader", "user:"+listSelf, "membership:"+listMbr2A, "membership:"+listMbr3A)
	h := (&Handler{list: NewListUsersUseCase(repo).WithRelationStore(fga)}).
		WithGetByMembership(NewGetUserByMembershipUseCase(repo).WithRelationStore(fga))
	ctx := ctxListUser(listSelf)
	first, err := h.List(ctx, &iamv1.ListUsersRequest{AccountId: listAcctA, PageSize: 1})
	require.NoError(t, err)
	require.NotEmpty(t, first.GetNextPageToken())
	require.Len(t, first.GetUsers(), 1)
	second, err := h.List(ctx, &iamv1.ListUsersRequest{AccountId: listAcctA, PageSize: 1, PageToken: first.GetNextPageToken()})
	require.NoError(t, err)
	require.Empty(t, second.GetNextPageToken())
	require.Len(t, second.GetUsers(), 1)

	for _, tc := range []struct {
		fromList   *iamv1.User
		membership string
		user       domain.User
	}{
		{first.GetUsers()[0], listMbr2A, repo.users[1]},
		{second.GetUsers()[0], listMbr3A, repo.users[2]},
	} {
		point, err := h.GetByMembership(ctx, &iamv1.GetUserByMembershipRequest{MembershipId: tc.membership})
		require.NoError(t, err)
		want := &iamv1.User{
			Id: string(tc.user.ID), Email: string(tc.user.Email), DisplayName: string(tc.user.DisplayName),
			InviteStatus: iamv1.User_ACTIVE, CreatedAt: timestamppb.New(tc.user.CreatedAt),
		}
		assert.True(t, proto.Equal(want, tc.fromList), "page has unexpected fields: %v", tc.fromList)
		assert.True(t, proto.Equal(want, point), "point read has unexpected fields: %v", point)
	}
	require.Equal(t, [][]domain.UserID{{listUser1, listUser2}, {listUser3, listSelf}, {listUser3, listSelf}}, repo.lookupCalls)
}

func TestListUsers_ScopedFiltersRejectHiddenFieldsBeforeReading(t *testing.T) {
	repo := profileFixture()
	fga := newUserUnionFGAStub()
	uc := NewListUsersUseCase(repo).WithRelationStore(fga)
	for _, field := range []string{"external_id", "invited_by", "labels.team", "access_labels.team"} {
		_, _, err := uc.Execute(ctxListUser(listSelf), repouser.ListFilter{AccountID: listAcctA, Filter: field + `="value"`})
		require.Equal(t, codes.InvalidArgument, status.Code(err))
		assert.Contains(t, status.Convert(err).Message(), field)
	}
	assert.Zero(t, repo.listCalls)
	assert.Empty(t, fga.calls)
}

func TestListUsers_AnonymousEmpty(t *testing.T) {
	assertListUsersEmptyBeforeRead(t, context.Background())
}

func TestListUsers_SystemBootstrapFallback_FailClosed(t *testing.T) {
	ctx := operations.WithPrincipal(context.Background(),
		operations.Principal{Type: domain.PrincipalTypeSystem, ID: domain.PrincipalIDBootstrap})
	assertListUsersEmptyBeforeRead(t, ctx)
}

func assertListUsersEmptyBeforeRead(t *testing.T, ctx context.Context) {
	t.Helper()
	for _, tc := range []struct {
		name      string
		accountID domain.AccountID
	}{
		{name: "scoped", accountID: listAcctA},
		{name: "unscoped"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			repo := profileFixture()
			fga := newUserUnionFGAStub()
			uc := NewListUsersUseCase(repo).WithRelationStore(fga)
			out, next, err := uc.Execute(ctx, repouser.ListFilter{AccountID: tc.accountID})
			require.NoError(t, err)
			assert.Empty(t, out)
			assert.Empty(t, next)
			assert.Zero(t, repo.listCalls)
			assert.Empty(t, fga.calls)
		})
	}
}

func TestListUsers_FGAUnavailable_FailClosed(t *testing.T) {
	for _, tc := range []struct {
		name, relation, object string
		accountID              domain.AccountID
	}{
		{name: "scoped", accountID: listAcctA, relation: "profile_reader", object: "membership:" + listMbr1A},
		{name: "unscoped", relation: "v_get", object: "iam_user:" + listUser1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			repo := profileFixture()
			fga := newUserUnionFGAStub()
			fga.err = errors.New("relation store unavailable")
			fga.errObject = tc.object
			uc := NewListUsersUseCase(repo).WithRelationStore(fga)
			out, next, err := uc.Execute(ctxListUser(listSelf), repouser.ListFilter{AccountID: tc.accountID})
			require.Equal(t, codes.Unavailable, status.Code(err))
			assert.Empty(t, out)
			assert.Empty(t, next)
			assert.Contains(t, fga.calls, tc.relation+" "+tc.object)
		})
	}
}

func TestListUsers_ScopedMembershipLookupUnavailable(t *testing.T) {
	repo := profileFixture()
	repo.lookupErr = errors.New("membership lookup unavailable")
	fga := newUserUnionFGAStub()
	uc := NewListUsersUseCase(repo).WithRelationStore(fga)
	out, next, err := uc.Execute(ctxListUser(listSelf), repouser.ListFilter{AccountID: listAcctA})
	require.Equal(t, codes.Unavailable, status.Code(err))
	assert.Empty(t, out)
	assert.Empty(t, next)
	assert.Empty(t, fga.calls)
}

func TestListUsers_ScopedFailureDuringRefillReturnsNoPage(t *testing.T) {
	repo := profileFixture()
	fga := newUserUnionFGAStub()
	fga.set("profile_reader", "user:"+listSelf, "membership:"+listMbr1A)
	fga.err = errors.New("unavailable during refill")
	fga.errObject = "membership:" + listMbr3A
	uc := NewListUsersUseCase(repo).WithRelationStore(fga)
	out, next, err := uc.Execute(ctxListUser(listSelf), repouser.ListFilter{AccountID: listAcctA, PageSize: 1})
	require.Equal(t, codes.Unavailable, status.Code(err))
	assert.Nil(t, out)
	assert.Empty(t, next)
	assert.Len(t, fga.batches, 2)
}
