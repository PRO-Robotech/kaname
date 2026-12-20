// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"

	operationpb "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/corelib/tokenpolicy"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/group"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/project"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/refusaldomain"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/tokensigner"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

// Two independent credentials for one machine cannot identify the humans
// behind it. Neither caller may cancel on behalf of an unverified person.
func TestOperationTarget_SharedServiceAccount(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: PostgreSQL")
	}
	ctx, pool := catalogPool(t)
	l := twoOperationLogins(t, pool)
	repo, err := pg.NewOperationRepo(pool, shared.NewTerminalRefusalRepo(operations.NewRepo(pool, "kaname")))
	require.NoError(t, err)
	one, two := sharedOperationLogin(t, l, "soc00000000000000011"), sharedOperationLogin(t, l, "soc00000000000000012")
	require.NotEqual(t, one.at.JTI, two.at.JTI)
	writer := l.presented(t, one)
	op := operationFor(t, writer, &iamv1.UpdateAccountMetadata{AccountId: string(l.a)})
	require.NoError(t, repo.Create(writer, op))
	snapshot := &iamv1.Account{Id: string(l.a), Name: "private-name", Description: "internal description"}
	var reads atomic.Int32
	read := func(context.Context, domain.ResourceRef) (proto.Message, error) {
		reads.Add(1)
		return snapshot, nil
	}
	conn, front := operationWireReader(t, l, repo.PublicResultReads(read), nil)
	client := operationpb.NewOperationServiceClient(conn)
	for _, login := range []codeScene{two, one} {
		gc := metadata.NewOutgoingContext(t.Context(), metadata.Pairs("authorization", "Bearer "+login.at.Token))
		response, err := client.Get(gc, &operationpb.GetOperationRequest{OperationId: op.ID})
		require.NoError(t, err)
		require.True(t, proto.Equal(shared.AuthorReceipt(&op), response))
		_, err = client.Cancel(gc, &operationpb.CancelOperationRequest{OperationId: op.ID})
		require.Equal(t, codes.NotFound, status.Code(err))
		rec := httptest.NewRecorder()
		request := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/operations/"+op.ID+":cancel", strings.NewReader(""))
		request.Header.Set("Authorization", "Bearer "+login.at.Token)
		front.ServeHTTP(rec, request)
		require.Equal(t, http.StatusNotFound, rec.Code)
	}
	pending, err := repo.Get(ctx, op.ID)
	require.NoError(t, err)
	require.False(t, pending.Done)
	packed, err := anypb.New(snapshot)
	require.NoError(t, err)
	require.NoError(t, repo.MarkDone(ctx, op.ID, packed))
	op.Done = true
	for _, login := range []codeScene{one, two} {
		gc := metadata.NewOutgoingContext(t.Context(), metadata.Pairs("authorization", "Bearer "+login.at.Token))
		response, err := client.Get(gc, &operationpb.GetOperationRequest{OperationId: op.ID})
		require.NoError(t, err)
		require.True(t, proto.Equal(shared.AuthorReceipt(&op), response))
		rec := httptest.NewRecorder()
		request := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/operations/"+op.ID, nil)
		request.Header.Set("Authorization", "Bearer "+login.at.Token)
		front.ServeHTTP(rec, request)
		require.Equal(t, http.StatusOK, rec.Code)
		var body operationpb.Operation
		require.NoError(t, protojson.Unmarshal(rec.Body.Bytes(), &body))
		require.True(t, proto.Equal(response, &body))
		require.NotContains(t, rec.Body.String(), "private")
	}
	require.Zero(t, reads.Load())
}

func sharedOperationLogin(t *testing.T, l operationLogins, key string) codeScene {
	const sa = "sva00000000000000017"

	t.Helper()
	at, err := l.rig.signer.Sign(t.Context(), tokensigner.Request{Subject: sa, Audience: []string{presentedAudience},
		TokenType: tokenpolicy.TokenTypeAccess, TTL: assertionTokenTTL, Claims: map[string]any{
			domain.ClaimPrincipalType: "service_account", domain.ClaimPrincipalID: sa, domain.ClaimSAKeyID: key, "acr": "2",
		}})
	require.NoError(t, err)
	return codeScene{at: at}
}

// The group in this fixture has no grants. Only this one group may
// reach the membership writer.
type emptyFixtureGroup domain.GroupID

func (g emptyFixtureGroup) RequireForGroup(_ context.Context, id domain.GroupID) error {
	if string(g) != string(id) {
		return status.Error(codes.PermissionDenied, "unexpected group")
	}
	return nil
}

// These are the two reference-error assertions behind project and group
// Newman receipts. Keep checking both the exact private outcome and the
// absence of the private fields on the two public transports.
func TestOperationTarget_SharedReferenceRefusals(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: PostgreSQL")
	}
	ctx, pool := catalogPool(t)
	l := twoOperationLogins(t, pool)
	require.NoError(t, refusaldomain.Declare(refusaldomain.ProductSuffix))
	repo, err := pg.NewOperationRepo(pool, shared.NewTerminalRefusalRepo(operations.NewRepo(pool, "kaname")))
	require.NoError(t, err)
	storage := pg.New(pool, nil)
	l.first = sharedOperationLogin(t, l, "soc00000000000000011")
	writer := l.presented(t, l.first)
	read := readDeletionRefusal(t, l, repo.PublicReads())
	verify := func(id, reason, message string) {
		t.Helper()
		done := awaitOperation(t, ctx, repo, id)
		require.Equal(t, int32(codes.FailedPrecondition), done.Error.GetCode(), "%v", done.Error)
		require.Equal(t, message, done.Error.Message)
		require.Len(t, done.Error.Details, 1)
		var info errdetails.ErrorInfo
		require.NoError(t, done.Error.Details[0].UnmarshalTo(&info))
		require.Equal(t, reason, info.Reason)
		require.Equal(t, refusaldomain.For(refusaldomain.ServiceIAM), info.Domain)
		checkHoldDetail(t, read(id), "")
	}
	projectID := ids.NewID(domain.PrefixProject)
	_, err = pool.Exec(ctx, `INSERT INTO kaname.projects(id,account_id,name) VALUES($1,$2,'test-oh')`, projectID, string(l.a))
	require.NoError(t, err)
	roleID := ids.NewID(domain.PrefixRole)
	_, err = pool.Exec(ctx, `INSERT INTO kaname.roles(id,project_id,name,description,permissions) VALUES($1,$2,'test_oh','private','["iam.project.*.get"]'::jsonb)`, roleID, projectID)
	require.NoError(t, err)
	op, err := project.NewDeleteProjectUseCase(storage, repo).Execute(writer, domain.ProjectID(projectID))
	require.NoError(t, err)
	verify(op.ID, "REFERENCE_IN_USE", "Project "+projectID+" is not empty (iam.role: 1)")
	var intact bool
	require.NoError(t, pool.QueryRow(ctx, `SELECT EXISTS(SELECT FROM kaname.projects p JOIN kaname.roles r ON r.project_id=p.id WHERE p.id=$1 AND r.id=$2)`, projectID, roleID).Scan(&intact))
	require.True(t, intact)
	gid := domain.GroupID(ids.NewID(domain.PrefixGroup))
	_, err = pool.Exec(ctx, `INSERT INTO kaname.groups(id,account_id,name) VALUES($1,$2,'group-oh')`, string(gid), string(l.a))
	require.NoError(t, err)
	op, err = group.NewAddMemberUseCase(storage, repo).WithGrantAuthority(emptyFixtureGroup(gid)).Execute(writer, group.AddMemberInput{
		GroupID: gid, MemberType: domain.SubjectTypeUser, MemberID: "usr0000000000000ghst",
	})
	require.NoError(t, err)
	verify(op.ID, "REFERENCE_MISSING", "referenced resource does not exist; create it or correct the reference before retrying")
	var count int
	require.NoError(t, pool.QueryRow(ctx, "SELECT count(*) FROM kaname.group_members WHERE group_id=$1", string(gid)).Scan(&count))
	require.Zero(t, count)
}
