// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	operationpb "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/grpcsrv"
	"github.com/PRO-Robotech/corelib/oauthceremony"
	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/corelib/principalwire"
	interactiveclient "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/interactive_client"
	internaloperations "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/internal_operations"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/authzcascade"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/personmarks"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
)

func icOperations(t *testing.T, pool *pgxpool.Pool) *kanamepg.OperationRepo {
	t.Helper()
	repo, err := kanamepg.NewOperationRepo(pool, shared.NewTerminalRefusalRepo(operations.NewRepo(pool, "kaname")))
	require.NoError(t, err)
	return repo
}

func icPendingCreate(t *testing.T, ctx context.Context, ops operations.Repo, client domain.InteractiveClient) operations.Operation {
	t.Helper()
	op, err := operations.NewFromContext(ctx, domain.PrefixOperationIAM, "Create interactive client "+string(client.Name),
		&iamv1.CreateInteractiveClientMetadata{InteractiveClientId: string(client.ID)})
	require.NoError(t, err)
	require.NoError(t, ops.Create(ctx, op))
	return op
}

func icReceipt(t *testing.T, client domain.InteractiveClient) *anypb.Any {
	t.Helper()
	stored, err := anypb.New(&iamv1.CreateInteractiveClientResponse{InteractiveClient: &iamv1.InteractiveClient{
		Id: string(client.ID), ClientId: client.ClientID, Name: string(client.Name),
	}})
	require.NoError(t, err)
	return stored
}

func icInsertAttempt(ctx context.Context, client domain.InteractiveClient, receipt *anypb.Any) func(interactiveclient.ClientMutations) (*anypb.Any, error) {
	return func(w interactiveclient.ClientMutations) (*anypb.Any, error) {
		_, err := w.Insert(ctx, client, noClientSecret)
		return receipt, err
	}
}

func TestInteractiveClientOperationRejectsSwapsAndReplay(t *testing.T) {
	w := newICSecretWorld(t)
	secondPool, _ := deliveryProtocolRuntime(t, w.ctx, w.pool)
	second := icOperations(t, secondPool)
	client := newInteractiveClient("ic-admitted-client")
	other := newInteractiveClient("ic-other-client")
	op := icPendingCreate(t, w.ctx, w.ops, client)
	independent := icPendingCreate(t, w.ctx, w.ops, client)
	work, stop, err := shared.StartOperation(w.ctx, w.ops, op.ID)
	require.NoError(t, err)
	defer stop()
	_, _, err = shared.StartOperation(w.ctx, second, op.ID)
	require.Equal(t, codes.Unavailable, status.Code(err))

	receipt := icReceipt(t, client)
	otherReceipt := icReceipt(t, other)
	require.ErrorIs(t, w.repo.CommitClientOperation(work, independent, icInsertAttempt(work, client, receipt)), iamerr.ErrUnavailable)
	require.ErrorIs(t, w.repo.CommitClientOperation(work, op, icInsertAttempt(work, other, otherReceipt)), iamerr.ErrUnavailable)
	wrongTarget := op
	wrongTarget.Metadata, err = anypb.New(&iamv1.CreateInteractiveClientMetadata{InteractiveClientId: string(other.ID)})
	require.NoError(t, err)
	require.ErrorIs(t, w.repo.CommitClientOperation(work, wrongTarget, icInsertAttempt(work, other, otherReceipt)), iamerr.ErrUnavailable)
	wrongAuthor := op
	wrongAuthor.Principal = operations.Principal{Type: "user", ID: "usr00000000000000001"}
	otherAuthor := operations.WithPrincipal(work, wrongAuthor.Principal)
	require.ErrorIs(t, w.repo.CommitClientOperation(otherAuthor, wrongAuthor, icInsertAttempt(otherAuthor, client, receipt)), iamerr.ErrUnavailable)
	require.ErrorIs(t, w.repo.CommitClientOperation(work, op, func(w interactiveclient.ClientMutations) (*anypb.Any, error) {
		_, _, err := w.Delete(work, client.ID)
		return receipt, err
	}), iamerr.ErrUnavailable)
	require.ErrorIs(t, w.repo.CommitClientOperation(work, op, func(w interactiveclient.ClientMutations) (*anypb.Any, error) {
		if _, err := w.Insert(work, client, noClientSecret); err != nil {
			return nil, err
		}
		_, err := w.Insert(work, client, noClientSecret)
		return receipt, err
	}), iamerr.ErrUnavailable)
	for _, id := range []domain.InteractiveClientID{client.ID, other.ID} {
		_, err := w.repo.Get(w.ctx, id)
		require.ErrorIs(t, err, iamerr.ErrNotFound)
	}
	require.False(t, readOperationExecution(t, w.ctx, secondPool, op.ID).done)
	require.Nil(t, readOperationExecution(t, w.ctx, secondPool, independent.ID).token)

	require.NoError(t, w.repo.CommitClientOperation(work, op, icInsertAttempt(work, client, receipt)))
	require.NoError(t, shared.ConfirmOperationResult(work, op.Metadata, receipt))
	wrongOAuthID := client
	wrongOAuthID.ClientID = other.ClientID
	require.Error(t, shared.ConfirmOperationResult(work, op.Metadata, icReceipt(t, wrongOAuthID)))
	require.Error(t, shared.ConfirmOperationResult(work, wrongTarget.Metadata, receipt))
	stored, err := second.Get(w.ctx, op.ID)
	require.NoError(t, err)
	require.Equal(t, op.Principal, stored.Principal)
	require.True(t, proto.Equal(op.Metadata, stored.Metadata))
	require.True(t, proto.Equal(receipt, stored.Response))

	removed, err := w.handler.Delete(w.ctx, &iamv1.DeleteInteractiveClientRequest{InteractiveClientId: string(client.ID)})
	require.NoError(t, err)
	require.True(t, removed.GetDone())
	_, _, err = shared.StartOperation(w.ctx, second, op.ID)
	require.Equal(t, codes.Unavailable, status.Code(err))
	late := context.WithoutCancel(work)
	require.ErrorIs(t, w.repo.CommitClientOperation(late, op, icInsertAttempt(late, client, receipt)), iamerr.ErrUnavailable)
	_, err = w.repo.Get(w.ctx, client.ID)
	require.ErrorIs(t, err, iamerr.ErrNotFound)
}

func TestInteractiveClientOperationRecoversAbandonedAdmission(t *testing.T) {
	for _, claimed := range []bool{false, true} {
		name := "before-claim"
		if claimed {
			name = "after-claim-before-effect"
		}
		t.Run(name, func(t *testing.T) {
			w := newICSecretWorld(t)
			secondPool, _ := deliveryProtocolRuntime(t, w.ctx, w.pool)
			second := icOperations(t, secondPool)
			client := newInteractiveClient("ic-abandoned-admission")
			op := icPendingCreate(t, w.ctx, w.ops, client)
			var old context.Context
			if claimed {
				work, stop, err := shared.StartOperation(w.ctx, w.ops, op.ID)
				require.NoError(t, err)
				old = context.WithoutCancel(work)
				stop()
			}
			result, err := second.RecoverOperation(w.ctx)
			require.NoError(t, err)
			require.Equal(t, kanamepg.OperationRecoveryNone, result.Outcome)
			_, err = w.pool.Exec(w.ctx, `UPDATE ONLY kaname.operations
				SET execution_started_at=CASE WHEN execution_token IS NULL THEN NULL ELSE statement_timestamp()-interval '31 seconds' END,
				    execution_due_at=statement_timestamp()-interval '1 second' WHERE id=$1`, op.ID)
			require.NoError(t, err)
			result, err = second.RecoverOperation(w.ctx)
			require.NoError(t, err)
			require.Equal(t, kanamepg.OperationRecoveryInterrupted, result.Outcome)
			if claimed {
				lease, _ := shared.OperationExecutionFromContext(old)
				renewed, err := lease.RenewExecution(old)
				require.NoError(t, err)
				require.False(t, renewed)
				receipt := icReceipt(t, client)
				require.ErrorIs(t, w.repo.CommitClientOperation(old, op, icInsertAttempt(old, client, receipt)), iamerr.ErrUnavailable)
				require.Error(t, shared.ConfirmOperationResult(old, op.Metadata, receipt))
				require.Error(t, w.ops.MarkError(old, op.ID, status.New(codes.Internal, "late worker").Proto()))
			}
			_, err = w.repo.Get(w.ctx, client.ID)
			require.ErrorIs(t, err, iamerr.ErrNotFound)
			stored, err := second.Get(w.ctx, op.ID)
			require.NoError(t, err)
			require.True(t, stored.Done)
			require.NotNil(t, stored.Error)
			require.Nil(t, stored.Response)
		})
	}
}

func TestInteractiveClientOperationCommitRollback(t *testing.T) {
	w := newICSecretWorld(t)
	secondPool, _ := deliveryProtocolRuntime(t, w.ctx, w.pool)
	second := icOperations(t, secondPool)
	const name = "ic-commit-refused"
	_, err := w.pool.Exec(w.ctx, `CREATE FUNCTION kaname.test_refuse_ic_commit() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN RAISE EXCEPTION 'test deferred client constraint' USING ERRCODE='23514'; END; $$;
		CREATE CONSTRAINT TRIGGER test_refuse_ic_commit AFTER INSERT ON kaname.interactive_clients
		DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (NEW.name='ic-commit-refused')
		EXECUTE FUNCTION kaname.test_refuse_ic_commit()`)
	require.NoError(t, err)
	reply, _, err := w.create(w.handler, name)
	require.Error(t, err)
	require.Nil(t, reply)
	var id string
	var active int
	require.NoError(t, w.pool.QueryRow(w.ctx, `SELECT o.id,(SELECT count(*) FROM ONLY kaname.interactive_clients WHERE name=$2)
		FROM ONLY kaname.operations o WHERE o.description=$1`, "Create interactive client "+name, name).Scan(&id, &active))
	require.Zero(t, active)
	failed, err := second.Get(w.ctx, id)
	require.NoError(t, err)
	require.True(t, failed.Done)
	require.NotNil(t, failed.Error)
	require.Nil(t, failed.Response)
	require.Nil(t, readOperationExecution(t, w.ctx, secondPool, id).effect)
}

func TestInteractiveClientOperationLostCommitReply(t *testing.T) {
	for _, mode := range []string{"original-request", "primary-verification-unavailable", "pod-stopped", "oauth-id-swapped"} {
		t.Run(mode, func(t *testing.T) {
			w := newICSecretWorld(t)
			runCtx, cancel := context.WithTimeout(w.ctx, 20*time.Second)
			defer cancel()
			runtimePool, _ := deliveryProtocolRuntime(t, w.ctx, w.pool)
			observer := icOperations(t, runtimePool)
			loss := &operationExecutionReplyLoss{reached: make(chan struct{}), release: make(chan struct{}), ctx: runCtx}
			release := sync.OnceFunc(func() { close(loss.release) })
			defer release()
			fault := new(atomic.Pointer[operationExecutionReplyLoss])
			var unavailable atomic.Bool
			var refusedConnections atomic.Int32
			cfg := runtimePool.Config()
			cfg.ConnConfig.Tracer = &interactiveClientCommitLoss{next: fault, loss: loss}
			dial := cfg.ConnConfig.DialFunc
			cfg.ConnConfig.DialFunc = func(ctx context.Context, network, address string) (net.Conn, error) {
				if unavailable.Load() {
					refusedConnections.Add(1)
					return nil, iamerr.ErrUnavailable
				}
				conn, err := dial(ctx, network, address)
				if err != nil {
					return nil, err
				}
				return operationExecutionFaultConn{Conn: conn, next: fault}, nil
			}
			issuerPool := openSecretSweepReplica(t, cfg)
			issuer := *w
			issuer.pool = issuerPool
			issuer.ops = icOperations(t, issuerPool)
			issuer.repo = kanamepg.NewInteractiveClientRepo(issuerPool)
			issuer.handler = issuer.handlerOver(issuer.repo)
			client, stop, handled := startInteractiveClientListener(t, issuer.handler)
			defer stop()
			p := operations.PrincipalFromContext(w.ctx)
			rpc := metadata.NewOutgoingContext(runCtx, metadata.Pairs(principalwire.MetaPrincipalType, p.Type, principalwire.MetaPrincipalID, p.ID))
			const name = "ic-lost-commit"
			done := asyncOperationExecution(func() (*operationpb.Operation, error) {
				return client.Create(rpc, &iamv1.CreateInteractiveClientRequest{Name: name, RedirectUris: []string{icRedirect}})
			})
			select {
			case <-loss.reached:
			case <-runCtx.Done():
				t.Fatal("issuer did not reach the COMMIT response")
			}
			var id, resourceID, clientID, verifier string
			require.Eventually(t, func() bool {
				err := runtimePool.QueryRow(runCtx, `SELECT o.id,c.id,c.client_id,c.secret_verifier
					FROM ONLY kaname.interactive_clients c JOIN ONLY kaname.operations o ON o.resource_id=c.id
					WHERE c.name=$1 AND o.done AND o.error_code IS NULL AND o.xmin=c.xmin
					AND o.execution_token IS NOT NULL AND o.execution_effect='applied'`, name).Scan(&id, &resourceID, &clientID, &verifier)
				return err == nil
			}, 5*time.Second, 10*time.Millisecond)
			require.True(t, icPHC.MatchString(verifier))
			initial, err := observer.Get(runCtx, id)
			require.NoError(t, err)
			require.Equal(t, p.ID, initial.Principal.ID)
			require.Equal(t, p.Type, initial.Principal.Type)
			require.Equal(t, p.ID, initial.CreatedBy)
			command, err := operations.MetadataFor[*iamv1.CreateInteractiveClientMetadata](initial)
			require.NoError(t, err)
			require.Equal(t, resourceID, command.GetInteractiveClientId())
			var clean iamv1.CreateInteractiveClientResponse
			require.NoError(t, initial.Response.UnmarshalTo(&clean))
			require.Equal(t, resourceID, clean.GetInteractiveClient().GetId())
			require.Equal(t, clientID, clean.GetInteractiveClient().GetClientId())
			require.Empty(t, clean.GetClientSecret())
			switch mode {
			case "primary-verification-unavailable":
				unavailable.Store(true)
			case "pod-stopped":
				stop()
			case "oauth-id-swapped":
				changed := proto.Clone(&clean).(*iamv1.CreateInteractiveClientResponse)
				changed.GetInteractiveClient().ClientId = "oic-00000000000000019"
				body, err := anypb.New(changed)
				require.NoError(t, err)
				_, err = w.pool.Exec(runCtx, `UPDATE ONLY kaname.operations SET response_data=$2 WHERE id=$1`, id, body.Value)
				require.NoError(t, err)
			}
			release()
			result := awaitOperationExecution(t, runCtx, done)
			select {
			case <-handled:
			case <-runCtx.Done():
				t.Fatal("issuer did not leave the operation handler")
			}
			if mode == "primary-verification-unavailable" {
				require.Positive(t, refusedConnections.Load())
			}
			if mode == "original-request" {
				require.NoError(t, result.err)
				require.Equal(t, id, result.value.GetId())
				var shown iamv1.CreateInteractiveClientResponse
				require.NoError(t, result.value.GetResponse().UnmarshalTo(&shown))
				require.True(t, proto.Equal(clean.GetInteractiveClient(), shown.GetInteractiveClient()))
				require.NotEmpty(t, shown.GetClientSecret())
				require.Equal(t, oauthceremony.SecretMatched, w.verdict(clientID, shown.GetClientSecret()))
				w.requireJournalClean(clientID, shown.GetClientSecret())
			} else {
				require.Error(t, result.err)
				require.Nil(t, result.value)
			}
			if mode == "oauth-id-swapped" {
				_, err := w.pool.Exec(runCtx, `UPDATE ONLY kaname.operations SET response_data=$2 WHERE id=$1`, id, initial.Response.Value)
				require.NoError(t, err)
			}
			stayed, err := observer.Get(runCtx, id)
			require.NoError(t, err)
			require.Nil(t, stayed.Error)
			require.True(t, proto.Equal(initial.Response, stayed.Response))
			var unchanged string
			var registrations int
			require.NoError(t, runtimePool.QueryRow(runCtx, `SELECT secret_verifier,
				(SELECT count(*) FROM ONLY kaname.interactive_clients WHERE name=$3)
				FROM ONLY kaname.interactive_clients WHERE id=$1 AND client_id=$2`, resourceID, clientID, name).Scan(&unchanged, &registrations))
			require.True(t, verifier == unchanged)
			require.Equal(t, 1, registrations)
			_, _, err = shared.StartOperation(w.ctx, observer, id)
			require.Equal(t, codes.Unavailable, status.Code(err))
			if mode == "pod-stopped" {
				checkICInternalOperationHistory(t, w, runtimePool, observer, id)
			}
		})
	}
}

type interactiveClientCommitLoss struct {
	next    *atomic.Pointer[operationExecutionReplyLoss]
	loss    *operationExecutionReplyLoss
	backend atomic.Uint32
	armed   atomic.Bool
}

func (l *interactiveClientCommitLoss) TraceQueryStart(ctx context.Context, conn *pgx.Conn, query pgx.TraceQueryStartData) context.Context {
	if _, ok := shared.OperationExecutionFromContext(ctx); !ok {
		return ctx
	}
	pid := conn.PgConn().PID()
	if strings.Contains(query.SQL, "INSERT INTO interactive_clients (") {
		l.backend.Store(pid)
	}
	if strings.EqualFold(query.SQL, "commit") && l.backend.Load() == pid && l.armed.CompareAndSwap(false, true) {
		l.next.Store(l.loss)
	}
	return ctx
}

func (*interactiveClientCommitLoss) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {
}

func startInteractiveClientListener(t *testing.T, handler *interactiveclient.Handler) (iamv1.InternalInteractiveClientServiceClient, func(), <-chan struct{}) {
	t.Helper()
	handled := make(chan struct{})
	finish := sync.OnceFunc(func() { close(handled) })
	interceptors := grpcsrv.PrincipalExtractUnary(grpcsrv.NewTrustDomain(""), grpcsrv.NewTrustedForwarders())
	interceptors = append(interceptors, func(ctx context.Context, req any, _ *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		defer finish()
		return handler(ctx, req)
	})
	server := grpc.NewServer(grpc.ChainUnaryInterceptor(interceptors...))
	iamv1.RegisterInternalInteractiveClientServiceServer(server, handler)
	listener := bufconn.Listen(1 << 20)
	go func() { _ = server.Serve(listener) }()
	stop := sync.OnceFunc(func() {
		server.Stop()
		_ = listener.Close()
	})
	t.Cleanup(stop)
	conn, err := grpc.NewClient("passthrough:///interactive-client-execution",
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return listener.DialContext(ctx) }))
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	return iamv1.NewInternalInteractiveClientServiceClient(conn), stop, handled
}

func checkICInternalOperationHistory(t *testing.T, w *icSecretWorld, pool *pgxpool.Pool, ops operations.Repo, id string) {
	t.Helper()
	checker := authzcascade.WrapAdmitted(relverdict.NewAsker(pool), personmarks.New(pool))
	history := internaloperations.NewHandler(internaloperations.NewListIamOperationsUseCase(ops).WithAdminChecker(checker))
	people := lmPeople(t, w.pool, "ichistory", 2)
	admin := string(people[0])
	_, err := w.pool.Exec(w.ctx, `UPDATE ONLY kaname.users SET email_verified_at=clock_timestamp()
		WHERE id=ANY($1::text[])`, []string{admin, string(people[1])})
	require.NoError(t, err)
	tx, err := w.pool.Begin(w.ctx)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback(context.WithoutCancel(w.ctx)) }()
	_, created, err := kanamepg.NewClusterAdminGrantWriter(w.pool).Grant(w.ctx, tx,
		domain.GrantSubjectTypeUser, domain.SubjectID(admin), admin)
	require.NoError(t, err)
	require.True(t, created)
	require.NoError(t, kanamepg.NewFGAOutboxEmitter().EmitWriteTx(w.ctx, tx, fgaTuplesGrantSystemAdmin(admin)))
	require.NoError(t, tx.Commit(w.ctx))
	r := protocolRig{ctx: w.ctx, admin: w.pool, runtime: pool}
	adminCtx := signedUserTestLogin(t, r, operations.Principal{Type: "user", ID: admin})
	page, err := history.ListIamOperations(adminCtx, &iamv1.ListIamOperationsRequest{PageSize: 20})
	require.NoError(t, err)
	var receipt *operationpb.Operation
	for _, op := range page.GetOperations() {
		if op.GetId() == id {
			receipt = op
		}
	}
	require.NotNil(t, receipt)
	require.True(t, receipt.GetDone())
	require.Nil(t, receipt.GetError())
	require.Equal(t, "type.googleapis.com/google.protobuf.Empty", receipt.GetResponse().GetTypeUrl())
	require.Empty(t, receipt.GetResponse().GetValue())
	outsider := signedUserTestLogin(t, r, operations.Principal{Type: "user", ID: string(people[1])})
	forbidden, err := history.ListIamOperations(outsider, &iamv1.ListIamOperationsRequest{PageSize: 20})
	require.Equal(t, codes.PermissionDenied, status.Code(err))
	require.Nil(t, forbidden)
}
