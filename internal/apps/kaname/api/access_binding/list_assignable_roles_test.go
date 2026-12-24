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
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	kanamerepo "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	repoproject "github.com/PRO-Robotech/kaname/internal/repo/kaname/project"
	reporole "github.com/PRO-Robotech/kaname/internal/repo/kaname/role"
)

const missingAssignableProject = "prj00000000000000003"

type assignableListCall struct {
	kind, id string
	filter   reporole.ListFilter
}

type assignableListRepo struct {
	bindingReadLoginRepo
	roles          []domain.Role
	next           string
	authorityReads int
	roleReads      []assignableListCall
}

func (r *assignableListRepo) OpenResourceSnapshot(context.Context) (kanamerepo.ResourceSnapshot, error) {
	base := bindingReadLoginSnapshot{&abFakeReader{repo: r.abFakeRepo}, newABQueriesStub(), &denyingFGA{}, &r.bindingReadLoginRepo}
	return assignableListSnapshot{base, r}, nil
}

type assignableListSnapshot struct {
	bindingReadLoginSnapshot
	source *assignableListRepo
}

func (s assignableListSnapshot) Roles() reporole.ReaderIface {
	return assignableListRoles{s.abFakeReader.Roles(), s.source}
}

func (s assignableListSnapshot) Projects() repoproject.ReaderIface {
	return assignableListProjects{s.abFakeReader.Projects()}
}

func (s assignableListSnapshot) Check(_ context.Context, _, relation, object string) (bool, error) {
	s.source.authorityReads++
	return relation == "system_admin" && object == authzguard.ClusterObject(), nil
}

func (s assignableListSnapshot) ResourceVisibility(_ context.Context, account domain.AccountID, _ string, _, _ []string, _ bool) (string, error) {
	return "visibility:" + string(account), nil
}

type assignableListProjects struct{ repoproject.ReaderIface }

func (r assignableListProjects) Get(ctx context.Context, id domain.ProjectID) (domain.Project, error) {
	if id == missingAssignableProject {
		return domain.Project{}, iamerr.ErrNotFound
	}
	return r.ReaderIface.Get(ctx, id)
}

type assignableListRoles struct {
	reporole.ReaderIface
	source *assignableListRepo
}

func (r assignableListRoles) ListAssignable(_ context.Context, kind, id string, f reporole.ListFilter) ([]domain.Role, string, error) {
	r.source.roleReads = append(r.source.roleReads, assignableListCall{kind, id, f})
	if kind == "cluster" {
		return r.source.roles[:1], "", nil
	}
	if f.PageToken == "" {
		return r.source.roles[:1], r.source.next, nil
	}
	return r.source.roles[1:], "", nil
}

func TestListAssignableRolesChecksLoginAndBindsContinuationToAnchor(t *testing.T) {
	const (
		accountA = "acc00000000000000001"
		accountB = "acc00000000000000002"
		projectB = "prj00000000000000002"
	)
	fixture := newABFakeRepo("usr_owner-----------", accountB, projectB, "rol_v---------------", "kaname.view", nil)
	at := time.Unix(100, 0)
	system := domain.Role{ID: "rol00000000000000001", Name: "view", IsSystem: true, CreatedAt: at}
	custom := domain.Role{ID: "rol00000000000000002", Name: "project_view", ProjectID: projectB, CreatedAt: at}
	repo := &assignableListRepo{
		bindingReadLoginRepo: bindingReadLoginRepo{abFakeRepo: fixture, scope: domain.OperationScope{AccountID: accountA}},
		roles:                []domain.Role{system, custom},
		next:                 pagetoken.Encode(pagetoken.Cursor{CreatedAt: at, ID: string(system.ID)}),
	}
	list := NewListAssignableRolesUseCase(repo).WithRelationStore(&denyingFGA{}, nil)
	caller := bindingReadLoginContext(t.Context())
	filter := reporole.ListFilter{PageSize: 1}

	_, _, foreign := list.Execute(caller, "project", projectB, filter)
	_, _, missing := list.Execute(caller, "project", missingAssignableProject, filter)
	_, _, cluster := list.Execute(caller, "cluster", domain.ClusterSingletonID, filter)
	require.Equal(t, codes.PermissionDenied, status.Code(foreign))
	require.Equal(t, status.Convert(foreign).Proto(), status.Convert(missing).Proto())
	require.Equal(t, status.Convert(foreign).Proto(), status.Convert(cluster).Proto())
	require.Zero(t, repo.authorityReads)
	require.Empty(t, repo.roleReads)

	repo.scope = domain.OperationScope{AccountID: accountB}
	page, next, err := list.Execute(caller, "project", projectB, filter)
	require.NoError(t, err)
	require.Len(t, page, 1)
	require.Equal(t, system.ID, page[0].RoleID)
	require.Equal(t, domain.RoleScopeGroupSystem, page[0].ScopeGroup)
	require.NotEmpty(t, next)
	require.NotEqual(t, repo.next, next)
	filter.PageToken = next
	_, _, err = list.Execute(caller, "account", accountB, filter)
	require.Equal(t, codes.InvalidArgument, status.Code(err))
	page, next, err = list.Execute(caller, "project", projectB, filter)
	require.NoError(t, err)
	require.Empty(t, next)
	require.Len(t, page, 1)
	require.Equal(t, custom.ID, page[0].RoleID)
	require.Equal(t, domain.RoleScopeGroupProject, page[0].ScopeGroup)
	require.Equal(t, []assignableListCall{
		{"project", projectB, reporole.ListFilter{PageSize: 1}},
		{"project", projectB, reporole.ListFilter{PageSize: 1, PageToken: repo.next}},
	}, repo.roleReads)

	repo.scope = domain.OperationScope{Global: true}
	_, _, err = list.Execute(caller, "project", missingAssignableProject, reporole.ListFilter{})
	require.Equal(t, codes.NotFound, status.Code(err))
	page, next, err = list.Execute(caller, "cluster", domain.ClusterSingletonID, reporole.ListFilter{})
	require.NoError(t, err)
	require.Empty(t, next)
	require.Len(t, page, 1)
	require.Equal(t, domain.RoleScopeGroupSystem, page[0].ScopeGroup)
}
