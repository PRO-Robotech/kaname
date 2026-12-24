// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	operationpb "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/project"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/clients"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

type operationListCheck struct {
	deny, down atomic.Bool
}

func (c *operationListCheck) OperationListRelations(kaname.ResourceSnapshot) clients.RelationStore {
	return c
}

func (c *operationListCheck) Check(_ context.Context, _, relation, _ string) (bool, error) {
	if c.down.Load() {
		return false, errors.New("source unavailable")
	}
	return relation == "v_list" && !c.deny.Load(), nil
}

func (l operationLogins) otherPerson(t *testing.T, tag string, base int) codeScene {
	t.Helper()
	pool := l.rig.pool
	ctx := context.Background()
	scene := ceremonyScene(t, ctx, pool, tag)
	user := domain.UserID(scene.UserID)
	seedMembership(t, ctx, pool, user, l.a, "ACTIVE")
	s := hsSession(user, ceremonyPad(tag), time.Now().UTC().Add(-time.Minute))
	s.OperationScope = domain.OperationScope{AccountID: l.a}
	hsIssue(t, pg.NewHumanSessionRepo(pool), s)
	scene.SessionID = string(s.ID)
	return l.rig.exchangeIn(t, scene, base)
}

func TestOperationTarget_ListBeforePagingAndScopeOnEveryRequest(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: PostgreSQL")
	}
	ctx, pool := catalogPool(t)
	l := twoOperationLogins(t, pool)
	other := l.otherPerson(t, "pa19x", 0x6780)
	a, b, another := l.presented(t, l.first), l.presented(t, l.second), l.presented(t, other)
	inner := shared.NewTerminalRefusalRepo(operations.NewRepo(pool, "kaname"))
	repo, err := pg.NewOperationRepo(pool, inner)
	require.NoError(t, err)
	const p = "prj00000000000000021"
	const q = "prj00000000000000022"
	const r = "prj00000000000000023"
	for projectID, account := range map[string]domain.AccountID{p: l.a, q: l.a, r: l.b} {
		_, err := pool.Exec(ctx, "INSERT INTO kaname.projects (id,account_id,name) VALUES ($1,$2,$1)", projectID, string(account))
		require.NoError(t, err)
	}
	tick := time.Now().UTC().Add(-time.Hour)
	issue := func(c context.Context, id string) operations.Operation {
		t.Helper()
		op := operationFor(t, c, &iamv1.UpdateProjectMetadata{ProjectId: id, AccountId: string(l.b)})
		tick = tick.Add(time.Second)
		op.CreatedAt, op.ModifiedAt = tick, tick
		require.NoError(t, repo.Create(c, op))
		cause := status.New(codes.Aborted, "private error").Proto()
		require.NoError(t, repo.MarkError(c, op.ID, cause))
		return op
	}
	first := issue(a, p)
	foreign := issue(another, p)
	second := issue(a, p)
	issue(another, p)
	third := issue(a, p)
	issue(a, q)
	issue(b, r)
	old := operationFor(t, a, &iamv1.UpdateProjectMetadata{ProjectId: p, AccountId: string(l.a)})
	require.NoError(t, inner.Create(a, old))
	checker := &operationListCheck{}
	list := shared.NewResourceOperationsUseCase(repo, "iam.project", checker)
	plans, err := authzmodel.Shared()
	require.NoError(t, err)
	views := pg.NewPrimaryAccountDecisions(pool, plans).PublicViews(pg.New(pool, nil))
	get := project.NewGetProjectUseCase(views).WithRelationStore(checker)
	conn, front := operationWire(t, l, repo, func(s *grpc.Server) {
		iamv1.RegisterProjectServiceServer(s, project.NewHandler(nil, nil, nil, get, nil).WithListOperations(list))
	})
	client := iamv1.NewProjectServiceClient(conn)
	wire := func(scene codeScene, id, token string, want codes.Code, history ...bool) *iamv1.ListProjectOperationsResponse {
		t.Helper()
		c, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		gc := metadata.NewOutgoingContext(c, metadata.Pairs("authorization", "Bearer "+scene.at.Token))
		allAuthors := len(history) > 0 && history[0]
		response, err := client.ListOperations(gc, &iamv1.ListProjectOperationsRequest{AllAuthors: allAuthors, ProjectId: id, PageSize: 2, PageToken: token})
		require.Equal(t, want, status.Code(err), "gRPC %s: %v", id, err)
		rec := httptest.NewRecorder()
		path := "/iam/v1/projects/" + id + "/operations?pageSize=2&pageToken=" + url.QueryEscape(token)
		if allAuthors {
			path += "&allAuthors=true"
		}
		request := httptest.NewRequestWithContext(c, http.MethodGet, path, nil)
		request.Header.Set("Authorization", "Bearer "+scene.at.Token)
		front.ServeHTTP(rec, request)
		require.NotContains(t, rec.Body.String(), "private")
		require.NotContains(t, rec.Body.String(), l.first.ctx.UserID)
		if want != codes.OK {
			require.Equal(t, map[codes.Code]int{codes.PermissionDenied: 403, codes.InvalidArgument: 400, codes.Unavailable: 503}[want], rec.Code)
			if want == codes.InvalidArgument {
				var fields []string
				for _, detail := range status.Convert(err).Details() {
					if bad, ok := detail.(*errdetails.BadRequest); ok {
						for _, v := range bad.GetFieldViolations() {
							fields = append(fields, v.GetField())
						}
					}
				}
				require.Equal(t, []string{"page_token"}, fields)
				require.Contains(t, rec.Body.String(), "google.rpc.BadRequest")
				require.Regexp(t, `"field"\s*:\s*"page_token"`, rec.Body.String())
			}
			return nil
		}
		require.Equal(t, 200, rec.Code)
		var body iamv1.ListProjectOperationsResponse
		require.NoError(t, protojson.Unmarshal(rec.Body.Bytes(), &body))
		require.True(t, proto.Equal(&body, response), "two transports disagree")
		return response
	}
	page := wire(l.first, p, "", codes.OK)
	require.Len(t, page.Operations, 2)
	require.Equal(t, third.ID, page.Operations[0].Id)
	require.Equal(t, second.ID, page.Operations[1].Id)
	token := page.NextPageToken
	require.NotEmpty(t, token)
	last := wire(l.first, p, token, codes.OK)
	require.Len(t, last.Operations, 1)
	require.Equal(t, first.ID, last.Operations[0].Id)
	require.Empty(t, last.NextPageToken)
	t.Run("primary permission and forwarded session", func(t *testing.T) {
		owned := shared.NewResourceOperationsUseCase(repo, "iam.project", shared.OperationListOnSnapshot{})
		handler := project.NewHandler(nil, nil, nil, get, nil).WithListOperations(owned)
		input := &iamv1.ListProjectOperationsRequest{ProjectId: p, PageSize: 2}
		denied := func(c context.Context) {
			t.Helper()
			result, err := handler.ListOperations(c, input)
			require.Equal(t, codes.PermissionDenied, status.Code(err))
			require.Nil(t, result)
		}
		denied(a)
		subject := "user:" + l.first.ctx.UserID
		_, err := pool.Exec(ctx, `INSERT INTO kaname.relation_fact(object_type,object_id,relation,subject)
			VALUES ('project',$1,'v_list',$2)`, p, subject)
		require.NoError(t, err)
		direct, err := handler.ListOperations(a, input)
		require.NoError(t, err)
		// The rows have not changed. The new v_list grant has advanced
		// the owner's revision since the original wire traversal.
		wire(l.first, p, token, codes.InvalidArgument)
		renewed := wire(l.first, p, "", codes.OK)
		require.NotEmpty(t, renewed.NextPageToken)
		require.NotEqual(t, token, renewed.NextPageToken)
		require.True(t, proto.Equal(renewed, direct))
		expected := proto.Clone(page).(*iamv1.ListProjectOperationsResponse)
		expected.NextPageToken = renewed.NextPageToken
		require.True(t, proto.Equal(expected, direct))
		denied(b)

		forwarded := membershipForwardedSession(ctx, l.first)
		proxyPage := func() *iamv1.ListProjectOperationsResponse {
			t.Helper()
			result := callForwardedProjectRead(t, forwarded, iamv1.ProjectService_ListOperations_FullMethodName, input,
				func(c context.Context, v any) (any, error) {
					return handler.ListOperations(c, v.(*iamv1.ListProjectOperationsRequest))
				})
			return result.(*iamv1.ListProjectOperationsResponse)
		}
		via := proxyPage()
		require.True(t, proto.Equal(direct, via))
		input.PageToken = direct.NextPageToken
		require.True(t, proto.Equal(last, proxyPage()))
		input.PageToken = via.NextPageToken
		final, err := handler.ListOperations(a, input)
		require.NoError(t, err)
		require.True(t, proto.Equal(last, final))

		access := shared.PublicOperationHandler(repo.PublicReads())
		req := &operationpb.GetOperationRequest{OperationId: first.ID}
		receipt, err := access.Get(a, req)
		require.NoError(t, err)
		same := callForwardedProjectRead(t, forwarded, operationpb.OperationService_Get_FullMethodName, req,
			func(c context.Context, v any) (any, error) {
				return access.Get(c, v.(*operationpb.GetOperationRequest))
			})
		require.True(t, proto.Equal(receipt, same.(*operationpb.Operation)))
		other, err := access.Get(b, req)
		require.Equal(t, codes.NotFound, status.Code(err))
		require.Nil(t, other)
		tag, err := pool.Exec(ctx, `DELETE FROM kaname.relation_fact WHERE object_type='project'
			AND object_id=$1 AND relation='v_list' AND subject=$2`, p, subject)
		require.NoError(t, err)
		require.EqualValues(t, 1, tag.RowsAffected())
		denied(a)
		wire(l.first, p, direct.NextPageToken, codes.InvalidArgument)
	})
	for _, op := range append(page.Operations, last.Operations...) {
		require.True(t, op.Done)
		require.Equal(t, "Update", op.Description)
		require.Equal(t, int32(codes.Aborted), op.GetError().Code)
		require.Empty(t, op.GetError().Message)
		require.Empty(t, op.GetError().Details)
		require.Empty(t, op.GetPrincipalId())
		require.Empty(t, op.CreatedBy)
		require.Nil(t, op.Metadata)
		require.NotNil(t, op.CreatedAt)
	}
	wire(l.first, q, token, codes.InvalidArgument)
	wire(other, p, token, codes.InvalidArgument)
	wire(l.first, p, token+"x", codes.InvalidArgument)
	wire(l.second, p, "", codes.PermissionDenied)
	wire(l.first, r, "", codes.PermissionDenied)
	require.Len(t, wire(l.second, r, "", codes.OK).Operations, 1)
	checker.deny.Store(true)
	wire(l.first, p, token, codes.PermissionDenied)
	checker.deny.Store(false)
	checker.down.Store(true)
	wire(l.first, p, token, codes.Unavailable)
	checker.down.Store(false)
	// A foreign and an absent operation have the same direct result.
	own := operationpb.NewOperationServiceClient(conn)
	for _, id := range []string{foreign.ID, "iop00000000000000000"} {
		gc := metadata.NewOutgoingContext(ctx, metadata.Pairs("authorization", "Bearer "+l.first.at.Token))
		_, err = own.Get(gc, &operationpb.GetOperationRequest{OperationId: id})
		require.Equal(t, codes.NotFound, status.Code(err))
		_, err = own.Cancel(gc, &operationpb.CancelOperationRequest{OperationId: id})
		require.Equal(t, codes.NotFound, status.Code(err))
	}
	observer := l.otherPerson(t, "pa25xx", 0x6a80)
	operator := historyMaintenance(t, pool, string(l.a))
	history := func(scene codeScene, id, cursor string, want codes.Code) *iamv1.ListProjectOperationsResponse {
		t.Helper()
		return wire(scene, id, cursor, want, true)
	}
	history(l.first, p, "", codes.PermissionDenied)
	history(observer, p, "", codes.PermissionDenied)
	proposal := observerProposal(t, operator, "iam.project", p, observer.ctx.UserID)
	grant := issueObservation(t, operator, proposal)
	checker.deny.Store(true)
	wire(observer, p, "", codes.PermissionDenied)
	observed := history(observer, p, "", codes.OK)
	require.Len(t, observed.Operations, 2)
	require.NotEmpty(t, observed.NextPageToken)
	seen := map[string]bool{}
	for part := observed; ; part = history(observer, p, part.NextPageToken, codes.OK) {
		for _, o := range part.Operations {
			require.False(t, seen[o.Id])
			seen[o.Id] = true
			require.Empty(t, o.GetPrincipalId())
			require.Nil(t, o.Metadata)
			require.Nil(t, o.GetResponse())
			require.Equal(t, "Update", o.Description)
			require.Empty(t, o.GetError().Message)
			require.Equal(t, int32(codes.Aborted), o.GetError().GetCode())
		}
		if part.NextPageToken == "" {
			break
		}
	}
	require.Len(t, seen, 5)
	require.True(t, seen[first.ID] && seen[foreign.ID])
	for _, id := range []string{q, r} {
		history(observer, id, "", codes.PermissionDenied)
	}
	ogc := metadata.NewOutgoingContext(ctx, metadata.Pairs("authorization", "Bearer "+observer.at.Token))
	_, err = client.Get(ogc, &iamv1.GetProjectRequest{ProjectId: p})
	require.Equal(t, codes.NotFound, status.Code(err))
	_, err = own.Get(ogc, &operationpb.GetOperationRequest{OperationId: foreign.ID})
	require.Equal(t, codes.NotFound, status.Code(err))
	_, err = own.Cancel(ogc, &operationpb.CancelOperationRequest{OperationId: foreign.ID})
	require.Equal(t, codes.NotFound, status.Code(err))
	_, err = operator.Exec(ctx, "SELECT kaname_history.withdraw($1::uuid)", grant)
	require.NoError(t, err)
	history(observer, p, observed.NextPageToken, codes.PermissionDenied)
	var audits int
	require.NoError(t, pool.QueryRow(ctx, `SELECT count(DISTINCT event_type) FROM kaname.audit_outbox
 WHERE event_payload->>'grant_id'=$1 AND event_payload->>'actor'= $2 AND tenant_account_id=$3`, grant, operator.Config().ConnConfig.User, string(l.a)).Scan(&audits))
	require.Equal(t, 2, audits)
	issueObservation(t, operator, proposal)
	history(observer, p, observed.NextPageToken, codes.InvalidArgument)
	reissued := history(observer, p, "", codes.OK)
	require.Equal(t, observed.Operations, reissued.Operations)
	require.NotEmpty(t, reissued.NextPageToken)
	require.NotEqual(t, observed.NextPageToken, reissued.NextPageToken)
	history(observer, p, reissued.NextPageToken, codes.OK)
	checker.deny.Store(false)
	// Account authority is granted by the account use case. Its storage
	// still filters by proven account, ignoring the historical index.
	all, next, err := repo.List(a, operations.ListFilter{AccountID: string(l.a)})
	require.NoError(t, err)
	require.Len(t, all, 6)
	require.Empty(t, next)
	_, _, err = repo.List(a, operations.ListFilter{AccountID: string(l.b)})
	require.Equal(t, codes.PermissionDenied, status.Code(err))
	_, _, err = repo.List(a, operations.ListFilter{})
	require.Equal(t, codes.PermissionDenied, status.Code(err))
	_, err = pool.Exec(ctx, "DELETE FROM kaname.projects WHERE id=$1", p)
	require.NoError(t, err)
	_, err = pool.Exec(ctx, "INSERT INTO kaname.projects (id,account_id,name) VALUES ($1,$2,$1)", p, string(l.a))
	require.NoError(t, err)
	require.Empty(t, wire(l.first, p, "", codes.OK).Operations)
	wire(l.first, p, token, codes.InvalidArgument)
	fresh := issue(a, p)
	history(observer, p, "", codes.PermissionDenied)
	_, err = operator.Exec(ctx, "SELECT kaname_history.issue($1::jsonb,now()+interval '1 hour')", proposal)
	requireAccessDefinitionSQLState(t, err, "42501")
	issueObservation(t, operator, observerProposal(t, operator, "iam.project", p, observer.ctx.UserID))
	actual := history(observer, p, "", codes.OK)
	require.Len(t, actual.Operations, 1)
	require.Equal(t, fresh.ID, actual.Operations[0].Id)
	history(observer, p, observed.NextPageToken, codes.InvalidArgument)
}
