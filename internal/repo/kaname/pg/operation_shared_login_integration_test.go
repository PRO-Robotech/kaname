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
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"

	operationpb "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/corelib/tokenpolicy"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/domain"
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
	const sa = "sva00000000000000017"
	token := func(key string) codeScene {
		t.Helper()
		at, err := l.rig.signer.Sign(t.Context(), tokensigner.Request{Subject: sa, Audience: []string{presentedAudience},
			TokenType: tokenpolicy.TokenTypeAccess, TTL: assertionTokenTTL, Claims: map[string]any{
				domain.ClaimPrincipalType: "service_account", domain.ClaimPrincipalID: sa, domain.ClaimSAKeyID: key, "acr": "2",
			}})
		require.NoError(t, err)
		return codeScene{at: at}
	}
	one, two := token("soc00000000000000011"), token("soc00000000000000012")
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
