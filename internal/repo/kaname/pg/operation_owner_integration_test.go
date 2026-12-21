// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	operationpb "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/restfront"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

// The REST front dials the same public gRPC server, with the production
// credential reader. Tokens are issued in two different sessions of one
// user. No test-only scope or principal is attached to either transport.
func operationWire(t *testing.T, l operationLogins, repo *pg.OperationRepo, extra func(*grpc.Server)) (*grpc.ClientConn, http.Handler) {
	t.Helper()
	return operationWireReader(t, l, repo.PublicReads(), extra)
}

func operationWireReader(t *testing.T, l operationLogins, repo operations.Repo, extra func(*grpc.Server)) (*grpc.ClientConn, http.Handler) {
	t.Helper()
	listener := bufconn.Listen(1 << 20)
	t.Cleanup(func() { _ = listener.Close() })
	server := grpc.NewServer(grpc.ChainUnaryInterceptor(l.reader.UnaryOver(nil), shared.OperationReplyUnary(repo)))
	operationpb.RegisterOperationServiceServer(server, shared.PublicOperationHandler(repo))
	if extra != nil {
		extra(server)
	}
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(server.Stop)
	opts := []grpc.DialOption{
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return listener.DialContext(ctx) }),
	}
	const target = "passthrough:///operation-history"
	conn, err := grpc.NewClient(target, opts...)
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	front, err := restfront.NewPublic(t.Context(), target, opts, restfront.Limits{}, restfront.PublicServices{})
	require.NoError(t, err)
	return conn, front
}

func TestOperationTarget_OwnerBothPublicTransports(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: PostgreSQL")
	}
	t.Run("self_delete_grpc", func(t *testing.T) { checkSelfDeleteReply(t, false, false) })
	t.Run("self_delete_rest", func(t *testing.T) { checkSelfDeleteReply(t, true, false) })
	t.Run("self_delete_grpc_drained", func(t *testing.T) { checkSelfDeleteReply(t, false, true) })
	t.Run("self_delete_rest_drained", func(t *testing.T) { checkSelfDeleteReply(t, true, true) })
	ctx, pool := catalogPool(t)
	l := twoOperationLogins(t, pool)
	inner := shared.NewTerminalRefusalRepo(operations.NewRepo(pool, "kaname"))
	repo, err := pg.NewOperationRepo(pool, inner)
	require.NoError(t, err)
	conn, front := operationWire(t, l, repo, nil)
	client := operationpb.NewOperationServiceClient(conn)
	pending := func(scene codeScene, account, project string) operations.Operation {
		t.Helper()
		c := l.presented(t, scene)
		op := operationFor(t, c, &iamv1.CreateProjectMetadata{ProjectId: project, AccountId: account})
		require.NoError(t, repo.Create(c, op))
		return op
	}
	first := pending(l.first, string(l.a), "prj00000000000000019")
	second := pending(l.second, string(l.b), "prj00000000000000020")
	legacy := operationFor(t, l.presented(t, l.first), &iamv1.UpdateAccountMetadata{AccountId: string(l.a)})
	require.NoError(t, inner.Create(ctx, legacy))
	check := func(scene codeScene, id string, doCancel bool, expected *operationpb.Operation) {
		t.Helper()
		timeout, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		c := metadata.NewOutgoingContext(timeout, metadata.Pairs("authorization", "Bearer "+scene.at.Token,
			"x-account-id", string(l.b), "x-session-id", l.second.ctx.SessionID))
		var reply *operationpb.Operation
		var callErr error
		method, path := http.MethodGet, "/operations/"+id
		if doCancel {
			reply, callErr = client.Cancel(c, &operationpb.CancelOperationRequest{OperationId: id})
			method, path = http.MethodPost, path+":cancel"
		} else {
			reply, callErr = client.Get(c, &operationpb.GetOperationRequest{OperationId: id})
		}
		if expected == nil {
			require.Equal(t, codes.NotFound, status.Code(callErr), "gRPC %s %s", method, path)
			require.Nil(t, reply)
		} else {
			require.NoError(t, callErr)
			require.True(t, proto.Equal(expected, reply), "gRPC %s %s: unexpected operation fields", method, path)
		}
		req := httptest.NewRequestWithContext(timeout, method, path, strings.NewReader(""))
		req.Header.Set("Authorization", "Bearer "+scene.at.Token)
		req.Header.Set("X-Account-ID", string(l.b))
		req.Header.Set("X-Session-ID", l.second.ctx.SessionID)
		rec := httptest.NewRecorder()
		front.ServeHTTP(rec, req)
		require.NotContains(t, rec.Body.String(), "private operation description")
		if expected == nil {
			require.Equal(t, http.StatusNotFound, rec.Code, "REST %s %s", method, path)
			require.Contains(t, rec.Body.String(), `"code":5`)
		} else {
			require.Equal(t, http.StatusOK, rec.Code, "REST %s %s", method, path)
			var wire operationpb.Operation
			require.NoError(t, protojson.Unmarshal(rec.Body.Bytes(), &wire))
			require.True(t, proto.Equal(expected, &wire), "REST %s %s: unexpected operation fields", method, path)
		}
	}
	check(l.first, first.ID, false, shared.AuthorReceipt(&first))
	check(l.second, second.ID, false, shared.AuthorReceipt(&second))
	for _, cancel := range []bool{false, true} {
		check(l.first, second.ID, cancel, nil)
		check(l.second, first.ID, cancel, nil)
		check(l.first, legacy.ID, cancel, nil)
		check(l.first, "op-missing", cancel, nil)
	}
	for _, id := range []string{first.ID, second.ID, legacy.ID} {
		existing, err := inner.Get(ctx, id)
		require.NoError(t, err)
		require.False(t, existing.Done)
	}
	// A caller may resubmit only after the exact, confirmed NotApplied
	// outcome. Preserve the outcome without echoing arbitrary stored text.
	for _, tc := range []struct {
		code    codes.Code
		message string
		retry   bool
	}{
		{codes.Aborted, iamerr.SerializationConflictSyncText, true},
		{codes.Aborted, iamerr.SerializationConflictTerminalText, true},
		{codes.Aborted, iamerr.SerializationConflictTerminalText + " private", false},
		{codes.FailedPrecondition, iamerr.SerializationConflictTerminalText, false},
	} {
		cmd := pending(l.first, string(l.a), "prj00000000000000024")
		cmd.Done = true
		cmd.Error = status.New(tc.code, tc.message).Proto()
		require.NoError(t, repo.MarkError(ctx, cmd.ID, cmd.Error))
		expected := shared.AuthorReceipt(&cmd)
		require.Empty(t, expected.GetError().Message)
		if tc.retry {
			expected.GetError().Message = iamerr.SerializationConflictTerminalText
		}
		check(l.first, cmd.ID, false, expected)
		check(l.second, cmd.ID, false, nil)
	}
	first.Done = true
	first.Error = status.New(codes.Canceled, "not for disclosure").Proto()
	check(l.first, first.ID, true, shared.AuthorReceipt(&first))
	check(l.first, first.ID, false, shared.AuthorReceipt(&first))
	_, err = pool.Exec(ctx, "UPDATE kaname.human_sessions SET operation_scope=NULL WHERE id=$1", l.second.ctx.SessionID)
	require.NoError(t, err)
	check(l.second, second.ID, false, nil)
	check(l.second, second.ID, true, nil)
	existing, err := inner.Get(ctx, second.ID)
	require.NoError(t, err)
	require.False(t, existing.Done)
}
