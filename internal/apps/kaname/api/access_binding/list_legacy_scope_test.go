// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package access_binding

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/PRO-Robotech/corelib/pagetoken"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kanamerepo "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	repoab "github.com/PRO-Robotech/kaname/internal/repo/kaname/access_binding"
)

type legacyListsRepo struct {
	bindingReadLoginRepo
	next           string
	scopePages     []repoab.PageFilter
	accountPages   []repoab.AccountPageFilter
	authorityReads int
}

func (r *legacyListsRepo) OpenResourceSnapshot(context.Context) (kanamerepo.ResourceSnapshot, error) {
	fga := newABQueriesStub()
	fga.set("v_get", "user:"+string(multiSubjectBindingSubjects[1].ID), []string{string(r.ab.ID)})
	base := bindingReadLoginSnapshot{&abFakeReader{repo: r.abFakeRepo}, fga, &denyingFGA{}, &r.bindingReadLoginRepo}
	return legacyListsSnapshot{base, r}, nil
}

type legacyListsSnapshot struct {
	bindingReadLoginSnapshot
	source *legacyListsRepo
}

func (s legacyListsSnapshot) AccessBindings() repoab.ReaderIface {
	return legacyListsRows{s.abFakeReader.AccessBindings(), s.source}
}

func (s legacyListsSnapshot) Check(context.Context, string, string, string) (bool, error) {
	s.source.authorityReads++
	return false, nil
}

func (s legacyListsSnapshot) ResourceVisibility(_ context.Context, account domain.AccountID, _ string, _, _ []string, _ bool) (string, error) {
	return "visibility:" + string(account), nil
}

type legacyListsRows struct {
	repoab.ReaderIface
	source *legacyListsRepo
}

func (r legacyListsRows) ListByScope(ctx context.Context, kind domain.ResourceType, id string, f repoab.PageFilter) ([]domain.AccessBinding, string, error) {
	r.source.scopePages = append(r.source.scopePages, f)
	if f.PageToken == "" {
		return nil, r.source.next, nil
	}
	return r.ReaderIface.ListByScope(ctx, kind, id, f)
}

func (r legacyListsRows) ListByAccount(ctx context.Context, account domain.AccountID, f repoab.AccountPageFilter) ([]domain.AccessBinding, string, error) {
	r.source.accountPages = append(r.source.accountPages, f)
	if f.PageToken == "" {
		return nil, r.source.next, nil
	}
	return r.ReaderIface.ListByAccount(ctx, account, f)
}

func TestLegacyBindingListsRespectScopeAndKeepShortPageContinuation(t *testing.T) {
	const (
		accountA = "acc00000000000000001"
		accountB = "acc00000000000000002"
		projectB = "prj00000000000000002"
	)
	fixture := newABFakeRepo("usr_owner-----------", accountB, projectB, "rol_v---------------", "kaname.view", nil)
	id := seedMultiSubjectBinding(fixture)
	fixture.ab.Scope = domain.ScopeProject
	fixture.ab.ResourceType = "project"
	fixture.ab.ResourceID = projectB
	fixture.ab.Status = domain.AccessBindingStatusRevoked
	seedABListByScope(fixture, []domain.AccessBinding{*fixture.ab})
	fixture.seedABListByAccount([]domain.AccessBinding{*fixture.ab})
	repo := &legacyListsRepo{
		bindingReadLoginRepo: bindingReadLoginRepo{abFakeRepo: fixture, scope: domain.OperationScope{AccountID: accountA}},
		next:                 pagetoken.Encode(pagetoken.Cursor{CreatedAt: time.Unix(100, 0), ID: "acb00000000000000001"}),
	}
	caller := bindingReadLoginContext(t.Context())
	byScope := NewListByScopeUseCase(repo).WithRelationStore(&denyingFGA{}, nil).WithRelationQueries(newABQueriesStub())
	byAccount := NewListByAccountUseCase(repo).WithRelationStore(&denyingFGA{}, nil).WithRelationQueries(newABQueriesStub())
	scopeFilter := repoab.PageFilter{PageSize: 1}
	accountFilter := repoab.AccountPageFilter{PageSize: 1, SubjectTypeFilter: "user", IncludeRevoked: true}

	_, _, err := byScope.Execute(caller, "project", projectB, scopeFilter)
	require.Equal(t, codes.PermissionDenied, status.Code(err))
	_, _, err = byScope.Execute(caller, "cluster", domain.ClusterSingletonID, scopeFilter)
	require.Equal(t, codes.PermissionDenied, status.Code(err))
	_, _, err = byAccount.Execute(caller, accountB, accountFilter)
	require.Equal(t, codes.PermissionDenied, status.Code(err))
	require.Empty(t, repo.scopePages)
	require.Empty(t, repo.accountPages)
	require.Zero(t, repo.authorityReads)

	repo.scope = domain.OperationScope{AccountID: accountB}
	page, next, err := byScope.Execute(caller, "project", projectB, scopeFilter)
	require.NoError(t, err)
	require.Empty(t, page)
	require.NotEmpty(t, next)
	require.NotEqual(t, repo.next, next)
	scopeFilter.PageToken = next
	page, next, err = byScope.Execute(caller, "project", projectB, scopeFilter)
	require.NoError(t, err)
	require.Empty(t, next)
	require.Len(t, page, 1)
	require.Equal(t, id, page[0].ID)
	require.Equal(t, domain.AccessBindingStatusRevoked, page[0].Status)
	require.Equal(t, []repoab.PageFilter{
		{PageSize: 1, OwnerAccountID: accountB},
		{PageSize: 1, OwnerAccountID: accountB, PageToken: repo.next},
	}, repo.scopePages)

	page, next, err = byAccount.Execute(caller, accountB, accountFilter)
	require.NoError(t, err)
	require.Empty(t, page)
	require.NotEmpty(t, next)
	require.NotEqual(t, repo.next, next)
	accountFilter.PageToken = next
	mismatch := accountFilter
	mismatch.IncludeRevoked = false
	_, _, err = byAccount.Execute(caller, accountB, mismatch)
	require.Equal(t, codes.InvalidArgument, status.Code(err))
	page, next, err = byAccount.Execute(caller, accountB, accountFilter)
	require.NoError(t, err)
	require.Empty(t, next)
	require.Len(t, page, 1)
	require.Equal(t, id, page[0].ID)
	require.Equal(t, domain.AccessBindingStatusRevoked, page[0].Status)
	require.Equal(t, []repoab.AccountPageFilter{
		{PageSize: 1, SubjectTypeFilter: "user", IncludeRevoked: true},
		{PageSize: 1, SubjectTypeFilter: "user", IncludeRevoked: true, PageToken: repo.next},
	}, repo.accountPages)
}
