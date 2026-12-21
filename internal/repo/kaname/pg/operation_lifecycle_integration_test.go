// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	operationpb "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/project"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

// Shared with the Newman generator test. Protobuf equality alone cannot
// distinguish JSON encodings that a script would handle differently.
//
//go:embed testdata/operation_success.json
var operationSuccessJSON []byte

// OH-05, OH-10 and OH-11. Exercise the actual asynchronous handlers and
// their public interceptors. The author can write but has no object Get.
// An administrator can reuse IDs in this isolated database without going
// through the public creation API.
func TestOperationTarget_PublicProjectLifecycle(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: PostgreSQL")
	}
	ctx, pool := catalogPool(t)
	l := twoOperationLogins(t, pool)
	l.first = operationAssuredLogin(t, l.rig, l.first)
	repo, err := pg.NewOperationRepo(pool, shared.NewTerminalRefusalRepo(operations.NewRepo(pool, "kaname")))
	require.NoError(t, err)
	storage := pg.New(pool, nil)
	service := project.NewHandler(project.NewCreateProjectUseCase(storage, repo), project.NewUpdateProjectUseCase(storage, repo),
		project.NewDeleteProjectUseCase(storage, repo), nil, nil).WithListOperations(
		shared.NewResourceOperationsUseCase(repo, "iam.project", &operationListCheck{}))
	denied := func(context.Context, domain.ResourceRef) (proto.Message, error) {
		return nil, errors.New("resource read denied")
	}
	conn, front := operationWireReader(t, l, repo.PublicResultReads(denied), func(s *grpc.Server) {
		iamv1.RegisterProjectServiceServer(s, service)
	})
	projects := iamv1.NewProjectServiceClient(conn)
	client := operationpb.NewOperationServiceClient(conn)
	bearer := "Bearer " + l.first.at.Token
	call := metadata.NewOutgoingContext(t.Context(), metadata.Pairs("authorization", bearer))
	rest := func(method, path, data string, out proto.Message) []byte {
		t.Helper()
		rec := httptest.NewRecorder()
		in := httptest.NewRequestWithContext(t.Context(), method, path, strings.NewReader(data))
		in.Header.Set("Authorization", bearer)
		in.Header.Set("Content-Type", "application/json")
		front.ServeHTTP(rec, in)
		require.Equal(t, 200, rec.Code, "%s", rec.Body.String())
		require.NoError(t, protojson.Unmarshal(rec.Body.Bytes(), out))
		return rec.Body.Bytes()
	}
	receipt := func(op *operations.Operation) {
		t.Helper()
		expected := shared.AuthorReceipt(op)
		got, err := client.Get(call, &operationpb.GetOperationRequest{OperationId: op.ID})
		require.NoError(t, err)
		require.True(t, proto.Equal(expected, got), "only the outcome is public")
		var body operationpb.Operation
		raw := rest(http.MethodGet, "/operations/"+op.ID, "", &body)
		if op.Error == nil {
			var expected map[string]any
			require.NoError(t, json.Unmarshal(operationSuccessJSON, &expected))
			expected["id"] = op.ID
			want, err := json.Marshal(expected)
			require.NoError(t, err)
			require.JSONEq(t, string(want), string(raw))
		}
		require.True(t, proto.Equal(got, &body))
	}
	finish := func(initial *operationpb.Operation, code codes.Code) *operations.Operation {
		t.Helper()
		require.NotEmpty(t, initial.Id)
		require.True(t, proto.Equal(&operationpb.Operation{Id: initial.Id}, initial), "no provisional target")
		op := awaitOperation(t, ctx, repo, initial.Id)
		require.Equal(t, int32(code), op.Error.GetCode(), "%v", op.Error)
		receipt(op)
		return op
	}
	history := func(id string, expected map[string]string) {
		t.Helper()
		page, err := projects.ListOperations(call, &iamv1.ListProjectOperationsRequest{ProjectId: id})
		require.NoError(t, err)
		var listed iamv1.ListProjectOperationsResponse
		rest(http.MethodGet, "/iam/v1/projects/"+id+"/operations", "", &listed)
		require.True(t, proto.Equal(page, &listed))
		require.Empty(t, page.NextPageToken)
		require.Len(t, page.Operations, len(expected))
		got := map[string]string{}
		for _, row := range page.Operations {
			got[row.Id] = row.Description
			require.True(t, row.Done)
			require.Nil(t, row.Metadata)
			require.Empty(t, row.CreatedBy)
			require.Empty(t, row.PrincipalId)
			require.Nil(t, row.GetError())
			require.Equal(t, "type.googleapis.com/google.protobuf.Empty", row.GetResponse().GetTypeUrl())
			require.Empty(t, row.GetResponse().GetValue())
		}
		require.Equal(t, expected, got)
	}
	create := &iamv1.CreateProjectRequest{AccountId: string(l.a), Name: "test-life", Description: "private"}
	initial, err := projects.Create(call, create)
	require.NoError(t, err)
	made := finish(initial, codes.OK)
	var target iamv1.CreateProjectMetadata
	require.NoError(t, made.Metadata.UnmarshalTo(&target))
	id := target.ProjectId
	require.NotEmpty(t, id)
	history(id, map[string]string{made.ID: "Create"})
	// A name collision is a failed attempt with a different provisional ID.
	repeated, err := projects.Create(call, create)
	require.NoError(t, err)
	failed := finish(repeated, codes.AlreadyExists)
	var candidate iamv1.CreateProjectMetadata
	require.NoError(t, failed.Metadata.UnmarshalTo(&candidate))
	require.NotEqual(t, id, candidate.ProjectId)
	replace := func(pid, name string) {
		t.Helper()
		_, err := pool.Exec(ctx, "INSERT INTO kaname.projects(id,account_id,name) VALUES($1,$2,$3)", pid, string(l.a), name)
		require.NoError(t, err)
		history(pid, map[string]string{})
	}
	replace(candidate.ProjectId, "test-unused")
	receipt(failed)
	change := func() *operations.Operation {
		t.Helper()
		var updated operationpb.Operation
		rest(http.MethodPatch, "/iam/v1/projects/"+id, `{"description":"private change","updateMask":"description"}`, &updated)
		return finish(&updated, codes.OK)
	}
	changed := change()
	history(id, map[string]string{made.ID: "Create", changed.ID: "Update"})
	var removed operationpb.Operation
	rest(http.MethodDelete, "/iam/v1/projects/"+id, "", &removed)
	deleted := finish(&removed, codes.OK)
	var exists bool
	require.NoError(t, pool.QueryRow(ctx, "SELECT EXISTS(SELECT FROM kaname.projects WHERE id=$1)", id).Scan(&exists))
	require.False(t, exists)
	replace(id, "test-reused")
	for _, previous := range []*operations.Operation{made, changed, deleted, failed} {
		receipt(previous)
	}
	fresh := change()
	history(id, map[string]string{fresh.ID: "Update"})
}
