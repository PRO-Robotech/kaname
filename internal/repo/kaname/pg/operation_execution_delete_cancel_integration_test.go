// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	operationpb "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/account"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/service"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
	rpcstatus "google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
)

func TestOperationExecutionAccountDeleteOwnerCancellation(t *testing.T) {
	base, primary, runtime := secretSweepDatabase(t)
	ctx, stop := context.WithTimeout(base, 60*time.Second)
	defer stop()
	role := pgx.Identifier{runtime.Config().ConnConfig.User}.Sanitize()
	// The runtime LOGIN is created after the suspension migration.
	_, err := primary.Exec(ctx, "GRANT EXECUTE ON FUNCTION kaname.operation_hold_active_account(text,uuid) TO "+role)
	require.NoError(t, err)
	writer := openSecretSweepReplica(t, primary.Config())
	second := openSecretSweepReplica(t, runtime.Config())
	newRepo := func(pool *pgxpool.Pool) *pg.OperationRepo {
		repo, err := pg.NewOperationRepo(pool, shared.NewTerminalRefusalRepo(operations.NewRepo(pool, "kaname")))
		require.NoError(t, err)
		return repo
	}
	var writerPID, secondPID, version int
	require.NoError(t, writer.QueryRow(ctx, "SELECT pg_backend_pid()").Scan(&writerPID))
	require.NoError(t, second.QueryRow(ctx, "SELECT pg_backend_pid(), current_setting('server_version_num')::integer").Scan(&secondPID, &version))
	require.NotEqual(t, writerPID, secondPID)
	require.Equal(t, 16, version/10000)
	logins := operationLoginsWithScope(t, primary, true)
	foreign := ceremonyScene(t, ctx, primary, "cd19x")
	foreignSession := hsSession(domain.UserID(foreign.UserID), ceremonyPad("cd19x"), time.Now().UTC().Add(-time.Minute))
	foreignSession.OperationScope = domain.OperationScope{Global: true}
	hsIssue(t, pg.NewHumanSessionRepo(primary), foreignSession)
	foreign.SessionID = string(foreignSession.ID)
	stranger := logins.rig.exchangeIn(t, foreign, 0x6799)
	require.NotEqual(t, logins.first.ctx.UserID, stranger.ctx.UserID)
	grpcContext := func(login codeScene) context.Context {
		return metadata.NewOutgoingContext(ctx, metadata.Pairs("authorization", "Bearer "+login.at.Token))
	}

	writeRepo := newRepo(writer)
	// The original RPC runs normally, including the real delete, audit,
	// reconcile event and effect writer. Pause at its two commit boundaries.
	effect, terminal := newAccountDeleteCancelBarrier(ctx), newAccountDeleteCancelBarrier(ctx)
	observed := accountDeleteCancelRepo{OperationRepo: writeRepo, effect: effect, terminal: terminal}
	remove := account.NewDeleteAccountUseCase(pg.New(writer, nil), observed)
	connA, _ := operationWire(t, logins, newRepo(runtime), func(server *grpc.Server) {
		iamv1.RegisterAccountServiceServer(server, account.NewHandler(nil, nil, remove, nil, nil))
	})
	connB, frontB := operationWire(t, logins, newRepo(second), nil)
	clientA := operationpb.NewOperationServiceClient(connA)
	clientB := operationpb.NewOperationServiceClient(connB)
	accountID := string(logins.a)

	// An independently admitted command with the same metadata must not
	// receive credit for the original RPC's commit.
	author := logins.presented(t, logins.first)
	unapplied := operationFor(t, author, &iamv1.DeleteAccountMetadata{AccountId: accountID})
	require.NoError(t, writeRepo.Create(author, unapplied))
	initialUnapplied := readOperationExecution(t, ctx, primary, unapplied.ID)
	require.False(t, initialUnapplied.done)
	require.Nil(t, initialUnapplied.effect)

	op, err := iamv1.NewAccountServiceClient(connA).Delete(grpcContext(logins.first), &iamv1.DeleteAccountRequest{AccountId: accountID})
	require.NoError(t, err)
	require.NotEmpty(t, op.GetId())
	require.False(t, op.GetDone())
	require.NotEqual(t, unapplied.ID, op.GetId())
	request := &operationpb.CancelOperationRequest{OperationId: op.GetId()}
	requireCancel := func(client operationpb.OperationServiceClient, login codeScene, req *operationpb.CancelOperationRequest, want codes.Code) {
		t.Helper()
		reply, err := client.Cancel(grpcContext(login), req)
		require.Equal(t, want, status.Code(err), "%v", err)
		require.Nil(t, reply)
	}
	requireRESTCancel := func(login codeScene, id string, httpCode int, code codes.Code) {
		t.Helper()
		req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/operations/"+id+":cancel", nil)
		req.Header.Set("Authorization", "Bearer "+login.at.Token)
		reply := httptest.NewRecorder()
		frontB.ServeHTTP(reply, req)
		require.Equal(t, httpCode, reply.Code, reply.Body.String())
		var failure rpcstatus.Status
		require.NoError(t, protojson.Unmarshal(reply.Body.Bytes(), &failure))
		require.Equal(t, int32(code), failure.GetCode())
	}
	requireDeleteState := func(wantLive bool, wantEvents int) {
		t.Helper()
		var live bool
		var audit, reconcile int
		require.NoError(t, primary.QueryRow(ctx, `SELECT
		  EXISTS (SELECT FROM ONLY kaname.accounts WHERE id=$1),
		  (SELECT count(*) FROM kaname.audit_outbox WHERE event_type='iam.account.deleted'
		     AND event_payload->>'resource_id'=$1 AND event_payload->>'actor'=$2),
		  (SELECT count(*) FROM kaname.resource_reconcile_outbox WHERE event_type='mirror.delete'
		     AND object_type='iam.account' AND object_id=$1)`, accountID, logins.first.ctx.UserID).Scan(&live, &audit, &reconcile))
		require.Equal(t, wantLive, live)
		require.Equal(t, wantEvents, audit)
		require.Equal(t, wantEvents, reconcile)
	}
	requireGet := func(client operationpb.OperationServiceClient, login codeScene, id string, want *operationpb.Operation) {
		t.Helper()
		receipt, err := client.Get(grpcContext(login), &operationpb.GetOperationRequest{OperationId: id})
		if want == nil {
			require.Equal(t, codes.NotFound, status.Code(err), "%v", err)
			require.Nil(t, receipt)
			return
		}
		require.NoError(t, err)
		require.True(t, proto.Equal(want, receipt), "unexpected receipt: %v", receipt)
	}

	effect.wait(t)
	requireDeleteState(true, 0)
	require.Nil(t, readOperationExecution(t, ctx, primary, op.GetId()).effect)
	requireCancel(clientB, stranger, request, codes.NotFound)
	requireRESTCancel(stranger, op.GetId(), http.StatusNotFound, codes.NotFound)
	racing := asyncOperationExecution(func() (*operationpb.Operation, error) {
		return clientB.Cancel(grpcContext(logins.first), request)
	})
	require.Equal(t, secondPID, awaitBlockedBy(t, ctx, primary, writerPID, "owner Cancel before the account delete COMMIT"))
	close(effect.release)
	terminal.wait(t)
	got := awaitOperationExecution(t, ctx, racing)
	require.Equal(t, codes.FailedPrecondition, status.Code(got.err), "%v", got.err)
	require.Nil(t, got.value)

	requireDeleteState(false, 1)
	pending := readOperationExecution(t, ctx, primary, op.GetId())
	require.False(t, pending.done)
	require.NotNil(t, pending.effect)
	require.Equal(t, "applied", *pending.effect)
	require.Nil(t, pending.responseType)
	require.Nil(t, pending.errorCode)
	requireGet(clientA, logins.first, op.GetId(), &operationpb.Operation{Id: op.GetId()})
	requireGet(clientB, stranger, op.GetId(), nil)
	requireGet(clientB, logins.first, unapplied.ID, &operationpb.Operation{Id: unapplied.ID})
	requireCancel(clientB, logins.first, &operationpb.CancelOperationRequest{OperationId: unapplied.ID}, codes.NotFound)
	requireRESTCancel(logins.first, unapplied.ID, http.StatusNotFound, codes.NotFound)
	assertProtected := func() {
		t.Helper()
		requireCancel(clientA, logins.first, request, codes.FailedPrecondition)
		requireRESTCancel(logins.first, op.GetId(), http.StatusBadRequest, codes.FailedPrecondition)
		requireCancel(clientB, stranger, request, codes.NotFound)
		requireRESTCancel(stranger, op.GetId(), http.StatusNotFound, codes.NotFound)
		requireCancel(clientB, logins.second, request, codes.NotFound)
	}
	assertProtected()
	require.Equal(t, pending, readOperationExecution(t, ctx, primary, op.GetId()))
	close(terminal.release)
	require.NoError(t, operations.Wait(ctx))
	final := readOperationExecution(t, ctx, primary, op.GetId())
	require.True(t, final.done)
	require.Nil(t, final.errorCode)
	require.Equal(t, pending.effect, final.effect)
	empty := &anypb.Any{TypeUrl: "type.googleapis.com/google.protobuf.Empty"}
	require.NotNil(t, final.responseType)
	require.Equal(t, empty.GetTypeUrl(), *final.responseType)
	require.Empty(t, final.response)
	requireGet(clientB, logins.first, op.GetId(), &operationpb.Operation{
		Id: op.GetId(), Done: true, Result: &operationpb.Operation_Response{Response: empty},
	})
	requireGet(clientB, stranger, op.GetId(), nil)
	assertProtected()
	require.Equal(t, final, readOperationExecution(t, ctx, primary, op.GetId()))
	require.Equal(t, initialUnapplied, readOperationExecution(t, ctx, primary, unapplied.ID))
	requireDeleteState(false, 1)
}

type accountDeleteCancelRepo struct {
	*pg.OperationRepo
	effect, terminal accountDeleteCancelBarrier
}

func (r accountDeleteCancelRepo) NewOperationExecution(id string) shared.OperationExecution {
	return accountDeleteCancelAttempt{OperationExecution: r.OperationRepo.NewOperationExecution(id), effect: r.effect, terminal: r.terminal}
}

type accountDeleteCancelAttempt struct {
	shared.OperationExecution
	effect, terminal accountDeleteCancelBarrier
}

func (a accountDeleteCancelAttempt) RecordEffect(ctx context.Context, tx service.Tx) error {
	if err := a.OperationExecution.RecordEffect(ctx, tx); err != nil {
		return err
	}
	return a.effect.pause(ctx)
}

func (a accountDeleteCancelAttempt) MarkDone(ctx context.Context, id string, response *anypb.Any) error {
	if err := a.terminal.pause(ctx); err != nil {
		return err
	}
	return a.OperationExecution.MarkDone(ctx, id, response)
}

type accountDeleteCancelBarrier struct {
	testCtx          context.Context
	reached, release chan struct{}
}

func newAccountDeleteCancelBarrier(ctx context.Context) accountDeleteCancelBarrier {
	return accountDeleteCancelBarrier{testCtx: ctx, reached: make(chan struct{}, 1), release: make(chan struct{})}
}

func (b accountDeleteCancelBarrier) pause(ctx context.Context) error {
	select {
	case b.reached <- struct{}{}:
	default:
	}
	select {
	case <-b.release:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-b.testCtx.Done():
		return b.testCtx.Err()
	}
}

func (b accountDeleteCancelBarrier) wait(t *testing.T) {
	t.Helper()
	select {
	case <-b.reached:
	case <-b.testCtx.Done():
		t.Fatal("account deletion did not reach its commit boundary")
	}
}
