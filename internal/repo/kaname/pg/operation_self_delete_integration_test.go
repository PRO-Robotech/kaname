// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/emptypb"

	operationpb "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/user"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

// Let any deletion already dispatched by the handler finish before the
// reply interceptor sees the ID. No sleep or scheduling assumptions.
type drainBeforeUserReply struct{ iamv1.UserServiceServer }

func (h drainBeforeUserReply) Delete(ctx context.Context, req *iamv1.DeleteUserRequest) (*operationpb.Operation, error) {
	out, err := h.UserServiceServer.Delete(ctx, req)
	if err != nil {
		return nil, err
	}
	wait, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	return out, operations.Wait(wait)
}

func checkSelfDeleteReply(t *testing.T, rest, drain bool) {
	ctx, pool := catalogPool(t)
	l := operationLoginsWithScope(t, pool, true)
	l.first = operationAssuredLogin(t, l.rig, l.first)
	person := l.first.ctx.UserID
	// The person no longer owns an account and has no active grants.
	_, err := pool.Exec(ctx, "UPDATE kaname.accounts SET owner_user_id=(SELECT owner_user_id FROM kaname.accounts WHERE id=$2) WHERE id=$1", string(l.a), string(l.b))
	require.NoError(t, err)
	repo, err := pg.NewOperationRepo(pool, shared.NewTerminalRefusalRepo(operations.NewRepo(pool, "kaname")))
	require.NoError(t, err)
	remove := user.NewDeleteUserUseCase(pg.New(pool, nil), repo)
	var server iamv1.UserServiceServer = user.NewHandler(nil, nil, nil, remove, nil, nil, nil, nil)
	if drain {
		server = drainBeforeUserReply{server}
	}
	conn, front := operationWire(t, l, repo, func(s *grpc.Server) { iamv1.RegisterUserServiceServer(s, server) })
	bearer := "Bearer " + l.first.at.Token
	gc := metadata.NewOutgoingContext(t.Context(), metadata.Pairs("authorization", bearer))
	var reply operationpb.Operation
	if rest {
		rec := httptest.NewRecorder()
		request := httptest.NewRequestWithContext(t.Context(), http.MethodDelete, "/iam/v1/users/"+person, nil)
		request.Header.Set("Authorization", bearer)
		front.ServeHTTP(rec, request)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		require.NoError(t, protojson.Unmarshal(rec.Body.Bytes(), &reply))
	} else {
		result, err := iamv1.NewUserServiceClient(conn).Delete(gc, &iamv1.DeleteUserRequest{UserId: person})
		require.NoError(t, err)
		proto.Merge(&reply, result)
	}
	require.NotEmpty(t, reply.Id)
	require.True(t, proto.Equal(&reply, &operationpb.Operation{Id: reply.Id}))
	// Neither a masked lookup nor a refused bearer proves the worker succeeded.
	stored := awaitOperation(t, ctx, repo, reply.Id)
	require.True(t, stored.Done)
	require.Nil(t, stored.Error)
	require.True(t, stored.Response.MessageIs(&emptypb.Empty{}))
	var target iamv1.DeleteUserMetadata
	require.NoError(t, stored.Metadata.UnmarshalTo(&target))
	require.Equal(t, person, target.UserId)
	require.Equal(t, person, stored.Principal.ID)
	var gone bool
	require.NoError(t, pool.QueryRow(ctx, "SELECT NOT EXISTS (SELECT FROM kaname.users WHERE id=$1)", person).Scan(&gone))
	require.True(t, gone)
	// The warm cache accepts this token at the door, but the live session is gone.
	client := operationpb.NewOperationServiceClient(conn)
	get := &operationpb.GetOperationRequest{OperationId: reply.Id}
	_, err = client.Get(gc, get)
	require.Equal(t, codes.NotFound, status.Code(err))
	require.Equal(t, "operation "+reply.Id+" not found", status.Convert(err).Message())
	rec := httptest.NewRecorder()
	request := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/operations/"+reply.Id, nil)
	request.Header.Set("Authorization", bearer)
	front.ServeHTTP(rec, request)
	require.Equal(t, http.StatusNotFound, rec.Code)
	require.JSONEq(t, `{"code":5,"message":"operation `+reply.Id+` not found","details":[]}`, rec.Body.String())
	// A token never presented to this reader must hit the revocation check.
	cold := metadata.NewOutgoingContext(t.Context(), metadata.Pairs("authorization", "Bearer "+l.second.at.Token))
	_, err = client.Get(cold, get)
	require.Equal(t, codes.Unauthenticated, status.Code(err))
	require.Equal(t, "credential is not accepted", status.Convert(err).Message())
}
