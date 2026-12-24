// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"

	operationpb "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/corelib/tokenpolicy"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/project"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/tokensigner"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

type resultAuthority struct {
	kaname.Repository
	subject, object  string
	enabled, offline atomic.Bool
}

// Keep the fixture's switchable verdict for v_get and source outages.
// The resource and login are both read from one real public snapshot.
type resultSnapshot struct {
	kaname.ResourceSnapshot
	kaname.OperationSessions
	authority *resultAuthority
}

func (a *resultAuthority) OpenResourceSnapshot(ctx context.Context) (kaname.ResourceSnapshot, error) {
	rd, err := a.Repository.Reader(ctx)
	if err != nil {
		return nil, err
	}
	view, ok := rd.(interface {
		kaname.ResourceSnapshot
		kaname.OperationSessions
	})
	if !ok {
		_ = rd.Rollback(ctx)
		return nil, errors.New("operation result fixture requires a public session snapshot")
	}
	return &resultSnapshot{ResourceSnapshot: view, OperationSessions: view, authority: a}, nil
}

func (s *resultSnapshot) Check(ctx context.Context, subject, relation, object string) (bool, error) {
	return s.authority.Check(ctx, subject, relation, object)
}

func (a *resultAuthority) Check(_ context.Context, s, r, o string) (bool, error) {
	if a.offline.Load() {
		return false, errors.New("source unavailable")
	}
	return a.enabled.Load() && s == a.subject && r == "v_get" && o == a.object, nil
}

// The revocation fixture deliberately signs only an identity. A public
// resource Get also requires the assurance of the exchanged grant.
func operationAssuredLogin(t *testing.T, f familyRig, scene codeScene) codeScene {
	t.Helper()
	at, err := f.signer.Sign(t.Context(), tokensigner.Request{Subject: scene.ctx.UserID, Audience: []string{presentedAudience},
		TokenType: tokenpolicy.TokenTypeAccess, TTL: assertionTokenTTL, Claims: map[string]any{
			domain.ClaimPrincipalType: "user", domain.ClaimPrincipalID: scene.ctx.UserID, "acr": "1",
		}})
	require.NoError(t, err)
	require.NoError(t, f.recorder.RecordAccessToken(t.Context(), at.JTI, scene.ctx.FamilyID, at.IssuedAt, at.ExpiresAt))
	scene.at = at
	return scene
}

// The writer has already completed and may still hold the raw private
// snapshot when the response crosses the public listener.
type completedProjectWrite struct {
	iamv1.UnimplementedProjectServiceServer
	raw *operationpb.Operation
}

func (w completedProjectWrite) Update(context.Context, *iamv1.UpdateProjectRequest) (*operationpb.Operation, error) {
	return w.raw, nil
}

func TestOperationTarget_ResultRechecksCurrentGet(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: PostgreSQL")
	}
	ctx, pool := catalogPool(t)
	l := twoOperationLogins(t, pool)
	writer := l.presented(t, l.first)
	repo, err := pg.NewOperationRepo(pool, shared.NewTerminalRefusalRepo(operations.NewRepo(pool, "kaname")))
	require.NoError(t, err)
	const id = "prj00000000000000031"
	_, err = pool.Exec(ctx, `INSERT INTO kaname.projects(id,account_id,name,description,labels)
 VALUES ($1,$2,'test31','private snapshot','{"team":"internal"}')`, id, string(l.a))
	require.NoError(t, err)
	plans, err := authzmodel.Shared()
	require.NoError(t, err)
	views := pg.NewPrimaryAccountDecisions(pool, plans).PublicViews(pg.New(pool, nil))
	rights := &resultAuthority{Repository: views, subject: "user:" + l.first.ctx.UserID, object: "project:" + id}
	rights.enabled.Store(true)
	get := project.NewHandler(nil, nil, nil, project.NewGetProjectUseCase(rights).WithRelationStore(rights), nil)
	reader := func(c context.Context, ref domain.ResourceRef) (proto.Message, error) {
		if ref.Type != "iam.project" || ref.ID != id {
			return nil, errors.New("different resource")
		}
		return get.Get(c, &iamv1.GetProjectRequest{ProjectId: ref.ID})
	}
	snapshot, err := get.Get(writer, &iamv1.GetProjectRequest{ProjectId: id})
	require.NoError(t, err)
	packed, err := anypb.New(snapshot)
	require.NoError(t, err)
	op := operationFor(t, writer, &iamv1.UpdateProjectMetadata{ProjectId: id, AccountId: string(l.a)})
	require.NoError(t, repo.Create(writer, op))
	require.NoError(t, repo.MarkDone(ctx, op.ID, packed))
	op.Done = true
	op.Description = "private description"
	op.CreatedBy = "internal author"
	op.Response = packed
	conn, front := operationWireReader(t, l, repo.PublicResultReads(reader), func(server *grpc.Server) {
		iamv1.RegisterProjectServiceServer(server, completedProjectWrite{raw: shared.OperationToProto(&op)})
	})
	client := operationpb.NewOperationServiceClient(conn)
	check := func(details bool) {
		t.Helper()
		gc := metadata.NewOutgoingContext(t.Context(), metadata.Pairs("authorization", "Bearer "+l.first.at.Token))
		response, err := client.Get(gc, &operationpb.GetOperationRequest{OperationId: op.ID})
		require.NoError(t, err)
		rec := httptest.NewRecorder()
		request := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/operations/"+op.ID, nil)
		request.Header.Set("Authorization", "Bearer "+l.first.at.Token)
		front.ServeHTTP(rec, request)
		require.Equal(t, 200, rec.Code)
		var body operationpb.Operation
		require.NoError(t, protojson.Unmarshal(rec.Body.Bytes(), &body))
		require.True(t, proto.Equal(&body, response))
		direct, err := iamv1.NewProjectServiceClient(conn).Update(gc, &iamv1.UpdateProjectRequest{ProjectId: id})
		require.NoError(t, err)
		require.True(t, proto.Equal(direct, response))
		mutation := httptest.NewRecorder()
		patch := httptest.NewRequestWithContext(t.Context(), http.MethodPatch, "/iam/v1/projects/"+id, strings.NewReader("{}"))
		patch.Header.Set("Authorization", "Bearer "+l.first.at.Token)
		patch.Header.Set("Content-Type", "application/json")
		front.ServeHTTP(mutation, patch)
		require.Equal(t, 200, mutation.Code)
		var initial operationpb.Operation
		require.NoError(t, protojson.Unmarshal(mutation.Body.Bytes(), &initial))
		require.True(t, proto.Equal(&initial, response))
		require.Empty(t, response.Description)
		require.Empty(t, response.CreatedBy)
		require.Empty(t, response.GetPrincipalId())
		if !details {
			require.True(t, proto.Equal(response, shared.AuthorReceipt(&op)))
			require.NotContains(t, rec.Body.String(), "private")
			require.NotContains(t, rec.Body.String(), "internal")
			return
		}
		var result iamv1.Project
		require.NoError(t, response.GetResponse().UnmarshalTo(&result))
		require.True(t, proto.Equal(snapshot, &result))
		var meta iamv1.UpdateProjectMetadata
		require.NoError(t, response.GetMetadata().UnmarshalTo(&meta))
		require.Equal(t, id, meta.ProjectId)
	}
	check(false) // no signed assurance, even when v_get is present
	l.first = operationAssuredLogin(t, l.rig, l.first)
	rights.enabled.Store(false)
	check(false)
	rights.enabled.Store(true)
	check(true)
	rights.offline.Store(true)
	check(false)
	rights.offline.Store(false)
	rights.enabled.Store(false)
	check(false)
	rights.enabled.Store(true)
	check(true)
	_, err = pool.Exec(ctx, `UPDATE kaname.projects SET description='later value' WHERE id=$1`, id)
	require.NoError(t, err)
	check(false)
	_, err = pool.Exec(ctx, "DELETE FROM kaname.projects WHERE id=$1", id)
	require.NoError(t, err)
	check(false)
	_, err = pool.Exec(ctx, `INSERT INTO kaname.projects(id,account_id,name,description,labels,created_at)
 VALUES ($1,$2,'test31','private snapshot','{"team":"internal"}',$3)`, id, string(l.a), snapshot.CreatedAt.AsTime())
	require.NoError(t, err)
	check(false)
}
