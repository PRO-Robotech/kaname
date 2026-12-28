// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package listvisibility_test

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/grpc-ecosystem/grpc-gateway/v2/runtime"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	projectapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/project"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

func TestProjectReadsAcrossAccountsForSharedUser(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test (requires Docker)")
	}
	e := newEnv(t)
	person := e.seedUser(t, e.callerAcc, "project-reader")
	ctx := e.ctxAs(person, "user")

	_, err := e.pool.Exec(ctx, `
		INSERT INTO memberships (id, user_id, account_id, state)
		VALUES (kaname.membership_mirror_id($1, $2), $1, $2, 'ACTIVE')`,
		person, string(e.foreignAcc))
	require.NoError(t, err, "add the same user to the second account")
	var memberships int
	require.NoError(t, e.pool.QueryRow(ctx, `
		SELECT count(*) FROM memberships
		WHERE user_id = $1 AND account_id IN ($2, $3) AND state = 'ACTIVE'`,
		person, string(e.callerAcc), string(e.foreignAcc)).Scan(&memberships))
	require.Equal(t, 2, memberships, "the fixture must have one active user in both accounts")

	type projectRef struct {
		id      string
		account domain.AccountID
	}
	seed := func(account domain.AccountID, name string) projectRef {
		t.Helper()
		id := e.seedProject(t, account, name)
		e.factThroughJournal(t, "project", id, "account", "account:"+string(account))
		e.grantVerb(t, "user", person, "project", id, "get")
		return projectRef{id: id, account: account}
	}
	firstA := seed(e.callerAcc, "first-a")
	firstB := seed(e.foreignAcc, "first-b")
	secondA := seed(e.callerAcc, "second-a")
	secondB := seed(e.foreignAcc, "second-b")
	all := []projectRef{firstA, firstB, secondA, secondB}

	get := projectapp.NewGetProjectUseCase(e.repo).WithRelationStore(e.gates)
	list := projectapp.NewListProjectsUseCase(e.repo).WithRelationStore(e.gates)
	handler := projectapp.NewHandler(nil, nil, nil, get, list)
	byID := make(map[string]*iamv1.Project, len(all))
	for _, want := range all {
		got, err := handler.Get(ctx, &iamv1.GetProjectRequest{ProjectId: want.id})
		require.NoErrorf(t, err, "Get must read granted project %s", want.id)
		require.Equal(t, want.id, got.GetId())
		require.Equal(t, string(want.account), got.GetAccountId(), "Get reports the project's account")
		byID[want.id] = got
	}

	for _, tc := range []struct {
		name    string
		account domain.AccountID
		want    []projectRef
	}{
		{name: "all_accounts", want: all},
		{name: "first_account", account: e.callerAcc, want: []projectRef{firstA, secondA}},
		{name: "second_account", account: e.foreignAcc, want: []projectRef{firstB, secondB}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			token := ""
			for i, want := range tc.want {
				page, err := handler.List(ctx, &iamv1.ListProjectsRequest{
					AccountId: string(tc.account),
					PageSize:  1,
					PageToken: token,
				})
				require.NoErrorf(t, err, "List page %d", i+1)
				require.Len(t, page.GetProjects(), 1, "page %d must hold one project", i+1)
				listed := page.GetProjects()[0]
				require.Equal(t, want.id, listed.GetId(), "unexpected project on page %d", i+1)
				require.True(t, proto.Equal(byID[want.id], listed), "List page %d and Get must return the same project", i+1)

				token = page.GetNextPageToken()
				if i+1 < len(tc.want) {
					require.NotEmpty(t, token, "page %d has a successor", i+1)
				}
			}
			require.Empty(t, token, "the last project must end the traversal")
		})
	}

	mux := runtime.NewServeMux()
	require.NoError(t, iamv1.RegisterProjectServiceHandlerServer(ctx, mux, handler))
	t.Run("http_get", func(t *testing.T) {
		request := httptest.NewRequest(http.MethodGet, "/iam/v1/projects/"+firstB.id, nil).WithContext(ctx)
		response := httptest.NewRecorder()
		mux.ServeHTTP(response, request)

		require.Equalf(t, http.StatusOK, response.Code, "HTTP Get for project %s returned %s", firstB.id, response.Body.String())
		var got iamv1.Project
		require.NoError(t, protojson.Unmarshal(response.Body.Bytes(), &got))
		require.True(t, proto.Equal(byID[firstB.id], &got), "HTTP Get returns the same project as the direct handler")
	})

	t.Run("http_list", func(t *testing.T) {
		pages := []struct {
			size string
			want []projectRef
		}{
			{size: "1", want: all[:1]},
			{size: "2", want: all[1:3]},
			{size: "2", want: all[3:]},
		}
		token := ""
		for i, expected := range pages {
			query := url.Values{"pageSize": {expected.size}}
			if token != "" {
				query.Set("pageToken", token)
			}
			request := httptest.NewRequest(http.MethodGet, "/iam/v1/projects?"+query.Encode(), nil).WithContext(ctx)
			response := httptest.NewRecorder()
			mux.ServeHTTP(response, request)

			require.Equalf(t, http.StatusOK, response.Code, "HTTP List page %d returned %s", i+1, response.Body.String())
			var page iamv1.ListProjectsResponse
			require.NoErrorf(t, protojson.Unmarshal(response.Body.Bytes(), &page), "decode HTTP List page %d", i+1)
			require.Len(t, page.GetProjects(), len(expected.want), "unexpected number of projects on HTTP List page %d", i+1)
			for j, want := range expected.want {
				listed := page.GetProjects()[j]
				require.Equal(t, want.id, listed.GetId(), "unexpected project on HTTP List page %d at index %d", i+1, j)
				require.True(t, proto.Equal(byID[want.id], listed), "HTTP List and Get must both return project %s", want.id)
			}

			token = page.GetNextPageToken()
			if i+1 < len(pages) {
				require.NotEmpty(t, token, "HTTP List page %d has a successor", i+1)
			}
		}
		require.Empty(t, token, "the last project must end the HTTP List traversal")
	})
}
