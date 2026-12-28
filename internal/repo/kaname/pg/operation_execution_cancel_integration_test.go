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
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
	rpcstatus "google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

func TestOperationExecutionOwnerCancellation(t *testing.T) {
	base, owner, runtime := secretSweepDatabase(t)
	ctx, cancel := context.WithTimeout(base, 90*time.Second)
	defer cancel()

	logins := twoOperationLogins(t, owner)
	author := logins.presented(t, logins.first)
	other := logins.otherPerson(t, "ca19x", 0x6790)
	require.NotEqual(t, logins.first.ctx.UserID, other.ctx.UserID)
	machine := sharedOperationLogin(t, logins, "soc00000000000000011")
	machineSibling := sharedOperationLogin(t, logins, "soc00000000000000012")
	require.NotEqual(t, machine.at.JTI, machineSibling.at.JTI)
	authorOwner := operations.OwnerFromPrincipal(operations.PrincipalFromContext(author))

	const project = "prj00000000000000019"
	_, err := owner.Exec(ctx, "INSERT INTO kaname.projects (id,account_id,name) VALUES ($1,$2,'test-cancel-lro')", project, string(logins.a))
	require.NoError(t, err)
	_, err = owner.Exec(ctx, `
		CREATE TABLE kaname.operation_execution_test_facts (
			operation_id text NOT NULL, fact text NOT NULL, PRIMARY KEY (operation_id, fact)
		)`)
	require.NoError(t, err)
	role := pgx.Identifier{runtime.Config().ConnConfig.User}.Sanitize()
	_, err = owner.Exec(ctx, "GRANT SELECT, INSERT ON kaname.operation_execution_test_facts TO "+role)
	require.NoError(t, err)
	// The LOGIN is created after migration. Give it the cancellation gate
	// that the migration grants to enrolled runtime roles.
	_, err = owner.Exec(ctx, "GRANT EXECUTE ON FUNCTION kaname.operation_hold_active_account(text,uuid) TO "+role)
	require.NoError(t, err)

	a := openSecretSweepReplica(t, runtime.Config())
	b := openSecretSweepReplica(t, runtime.Config())
	newRepo := func(pool *pgxpool.Pool) *pg.OperationRepo {
		repo, err := pg.NewOperationRepo(pool, shared.NewTerminalRefusalRepo(operations.NewRepo(pool, "kaname")))
		require.NoError(t, err)
		return repo
	}
	first, second := newRepo(a), newRepo(b)
	owned, ok := operations.AsOwned(second.PublicReads())
	require.True(t, ok)
	connA, _ := operationWire(t, logins, first, nil)
	connB, frontB := operationWire(t, logins, second, nil)
	clientA := operationpb.NewOperationServiceClient(connA)
	clientB := operationpb.NewOperationServiceClient(connB)
	var version int
	require.NoError(t, b.QueryRow(ctx, "SELECT current_setting('server_version_num')::integer").Scan(&version))
	require.Equal(t, 16, version/10000)

	admit := func(t *testing.T, caller context.Context, cmd proto.Message) string {
		t.Helper()
		op := operationFor(t, caller, cmd)
		require.NoError(t, first.Create(caller, op))
		var authorized bool
		require.NoError(t, owner.QueryRow(ctx, `
			SELECT o.execution_due_at IS NOT NULL AND NOT o.done AND a.target_generation IS NOT NULL
			       AND a.principal_id=o.principal_id AND a.principal_type=o.principal_type
			FROM ONLY kaname.operations o JOIN ONLY kaname.operation_admissions a ON a.operation_id=o.id
			WHERE o.id=$1`, op.ID).Scan(&authorized))
		require.True(t, authorized, "the operation must have a live admission under its actual author")
		return op.ID
	}
	projectCommand := &iamv1.UpdateProjectMetadata{ProjectId: project, AccountId: string(logins.a)}
	claim := func(t *testing.T, id string) shared.OperationExecution {
		t.Helper()
		attempt := first.NewOperationExecution(id)
		ok, err := attempt.ClaimForExecution(ctx, id)
		require.NoError(t, err)
		require.True(t, ok)
		return attempt
	}
	grpcContext := func(login codeScene) context.Context {
		return metadata.NewOutgoingContext(ctx, metadata.Pairs("authorization", "Bearer "+login.at.Token))
	}
	cancelGRPC := func(client operationpb.OperationServiceClient, login codeScene, id string) (*operationpb.Operation, error) {
		return client.Cancel(grpcContext(login), &operationpb.CancelOperationRequest{OperationId: id})
	}
	cancelREST := func(t *testing.T, login codeScene, id string, httpCode int) *operationpb.Operation {
		t.Helper()
		request := httptest.NewRequestWithContext(ctx, http.MethodPost, "/operations/"+id+":cancel", nil)
		request.Header.Set("Authorization", "Bearer "+login.at.Token)
		reply := httptest.NewRecorder()
		frontB.ServeHTTP(reply, request)
		require.Equal(t, httpCode, reply.Code, reply.Body.String())
		if httpCode != http.StatusOK {
			var failure rpcstatus.Status
			require.NoError(t, protojson.Unmarshal(reply.Body.Bytes(), &failure))
			want := codes.FailedPrecondition
			if httpCode == http.StatusNotFound {
				want = codes.NotFound
			}
			require.Equal(t, int32(want), failure.GetCode())
			return nil
		}
		var op operationpb.Operation
		require.NoError(t, protojson.Unmarshal(reply.Body.Bytes(), &op))
		return &op
	}
	requireCanceled := func(t *testing.T, id string, op *operationpb.Operation) {
		t.Helper()
		require.Equal(t, id, op.GetId())
		require.True(t, op.GetDone())
		require.Equal(t, int32(codes.Canceled), op.GetError().GetCode())
		require.Nil(t, op.GetResponse())
	}
	requireCanceledRead := func(t *testing.T, id string) {
		t.Helper()
		op, err := clientA.Get(grpcContext(logins.first), &operationpb.GetOperationRequest{OperationId: id})
		require.NoError(t, err)
		requireCanceled(t, id, op)
		row := readOperationExecution(t, ctx, owner, id)
		require.True(t, row.done)
		require.NotNil(t, row.errorCode)
		require.Equal(t, int32(codes.Canceled), *row.errorCode)
		require.Nil(t, row.effect)
		require.Nil(t, row.responseType)
		requireOperationExecutionFacts(t, ctx, owner, id)
	}
	requireForeignDenials := func(t *testing.T, id string, callers ...codeScene) {
		t.Helper()
		for _, caller := range callers {
			reply, err := cancelGRPC(clientA, caller, id)
			require.Equal(t, codes.NotFound, status.Code(err))
			require.Nil(t, reply)
			cancelREST(t, caller, id, http.StatusNotFound)
		}
	}
	rowVersion := func(t *testing.T, id string) string {
		t.Helper()
		var version string
		require.NoError(t, owner.QueryRow(ctx, "SELECT xmin::text FROM ONLY kaname.operations WHERE id=$1", id).Scan(&version))
		return version
	}
	begin := func(t *testing.T, pool *pgxpool.Pool) pgx.Tx {
		t.Helper()
		tx, err := pool.Begin(ctx)
		require.NoError(t, err)
		t.Cleanup(func() { _ = tx.Rollback(context.WithoutCancel(ctx)) })
		return tx
	}
	backend := func(t *testing.T, db operationExecutionQueryer) int {
		t.Helper()
		var pid int
		require.NoError(t, db.QueryRow(ctx, "SELECT pg_backend_pid()").Scan(&pid))
		return pid
	}
	response := secretSweepMessage(t, wrapperspb.String("original synthetic receipt"))

	t.Run("owner-cancels-active-attempt", func(t *testing.T) {
		id := admit(t, author, projectCommand)
		attempt := claim(t, id)
		before := rowVersion(t, id)
		requireForeignDenials(t, id, other, machine, machineSibling, logins.second)
		require.Equal(t, before, rowVersion(t, id))

		reply, err := cancelGRPC(clientA, logins.first, id)
		require.NoError(t, err)
		requireCanceled(t, id, reply)
		canceled := rowVersion(t, id)
		replay := cancelREST(t, logins.first, id, http.StatusOK)
		requireCanceled(t, id, replay)
		require.True(t, proto.Equal(reply, replay))
		replay, err = cancelGRPC(clientB, logins.first, id)
		require.NoError(t, err)
		require.True(t, proto.Equal(reply, replay))
		requireForeignDenials(t, id, other, machine, machineSibling)
		require.Equal(t, canceled, rowVersion(t, id))

		renewed, err := attempt.RenewExecution(ctx)
		require.NoError(t, err)
		require.False(t, renewed)
		tx := begin(t, a)
		writeOperationExecutionFacts(t, ctx, tx, id)
		require.Error(t, attempt.RecordEffect(ctx, tx))
		require.NoError(t, tx.Rollback(ctx))
		require.ErrorIs(t, attempt.MarkDone(ctx, id, response), operations.ErrAlreadyDone)
		requireCanceledRead(t, id)
	})

	t.Run("shared-principal-cannot-cancel-own-receipt", func(t *testing.T) {
		service := logins.presented(t, machine)
		id := admit(t, service, projectCommand)
		claim(t, id)
		before := rowVersion(t, id)
		for _, caller := range []codeScene{machine, machineSibling} {
			visible, err := clientB.Get(grpcContext(caller), &operationpb.GetOperationRequest{OperationId: id})
			require.NoError(t, err)
			require.Equal(t, id, visible.GetId())
			require.False(t, visible.GetDone())
		}
		requireForeignDenials(t, id, machine, machineSibling)
		require.Equal(t, before, rowVersion(t, id))
	})

	t.Run("cancel-wins-while-effect-transaction-is-open", func(t *testing.T) {
		id := admit(t, author, projectCommand)
		attempt := claim(t, id)
		effect := begin(t, a)
		writeOperationExecutionFacts(t, ctx, effect, id)
		gate := begin(t, owner)
		var account string
		require.NoError(t, gate.QueryRow(ctx, `
			SELECT account_id FROM ONLY kaname.authority_account_access_state
			WHERE account_id=$1 FOR UPDATE`, string(logins.a)).Scan(&account))
		require.Equal(t, string(logins.a), account)
		gatePID := backend(t, gate)
		cancelPID := backend(t, b)
		reply := asyncOperationExecution(func() (*operationpb.Operation, error) {
			return cancelGRPC(clientB, logins.first, id)
		})
		require.Equal(t, cancelPID, awaitBlockedBy(t, ctx, owner, gatePID, "owner cancellation after operation lock"))

		// Cancellation already owns the operation row and waits for the
		// account. The effect writer must fail without waiting for that row.
		budget, stop := context.WithTimeout(ctx, 3*time.Second)
		defer stop()
		requireAccessDefinitionSQLState(t, attempt.RecordEffect(budget, effect), "55P03")
		requireOperationExecutionFacts(t, ctx, owner, id)
		require.False(t, readOperationExecution(t, ctx, owner, id).done)
		require.NoError(t, effect.Rollback(ctx))
		require.NoError(t, gate.Commit(ctx))
		got := awaitOperationExecution(t, ctx, reply)
		require.NoError(t, got.err)
		requireCanceled(t, id, got.value)
		requireCanceled(t, id, cancelREST(t, logins.first, id, http.StatusOK))
		requireCanceledRead(t, id)
	})

	t.Run("effect-wins-while-cancel-waits", func(t *testing.T) {
		id := admit(t, author, projectCommand)
		attempt := claim(t, id)
		effect := begin(t, a)
		effectPID := backend(t, effect)
		writeOperationExecutionFacts(t, ctx, effect, id)
		require.NoError(t, attempt.RecordEffect(ctx, effect))
		cancelPID := backend(t, b)
		reply := asyncOperationExecution(func() (*operationpb.Operation, error) {
			return cancelGRPC(clientB, logins.first, id)
		})
		require.Equal(t, cancelPID, awaitBlockedBy(t, ctx, owner, effectPID, "owner cancellation before effect COMMIT"))
		requireOperationExecutionFacts(t, ctx, owner, id)
		uncommitted := readOperationExecution(t, ctx, owner, id)
		require.False(t, uncommitted.done)
		require.Nil(t, uncommitted.effect)

		require.NoError(t, effect.Commit(ctx))
		got := awaitOperationExecution(t, ctx, reply)
		require.Equal(t, codes.FailedPrecondition, status.Code(got.err))
		require.Nil(t, got.value)
		protect := func(t *testing.T) {
			t.Helper()
			before := rowVersion(t, id)
			state := readOperationExecution(t, ctx, owner, id)
			require.NotNil(t, state.effect)
			require.Equal(t, "applied", *state.effect)
			receipt, err := owned.CancelOwned(author, id, authorOwner)
			require.ErrorIs(t, err, operations.ErrAlreadyDone)
			require.Nil(t, receipt)
			cancelREST(t, logins.first, id, http.StatusBadRequest)
			requireForeignDenials(t, id, other, machine, machineSibling)
			require.ErrorIs(t, second.Cancel(ctx, id), operations.ErrAlreadyDone)
			require.Equal(t, before, rowVersion(t, id))
			require.Equal(t, state, readOperationExecution(t, ctx, owner, id))
			requireOperationExecutionFacts(t, ctx, owner, id, "audit", "effect", "outbox")
		}
		protect(t)
		pending, err := clientA.Get(grpcContext(logins.first), &operationpb.GetOperationRequest{OperationId: id})
		require.NoError(t, err)
		require.Equal(t, id, pending.GetId())
		require.False(t, pending.GetDone())
		require.NoError(t, attempt.MarkDone(ctx, id, response))
		protect(t)
		done, err := clientA.Get(grpcContext(logins.first), &operationpb.GetOperationRequest{OperationId: id})
		require.NoError(t, err)
		require.Equal(t, id, done.GetId())
		require.True(t, done.GetDone())
		require.Nil(t, done.GetError())
		final := readOperationExecution(t, ctx, owner, id)
		require.True(t, final.done)
		require.Nil(t, final.errorCode)
		require.NotNil(t, final.responseType)
		require.Equal(t, response.TypeUrl, *final.responseType)
		require.Equal(t, response.Value, final.response)
	})

	t.Run("direct-cancel-active-attempt", func(t *testing.T) {
		id := admit(t, author, projectCommand)
		attempt := claim(t, id)
		require.NoError(t, second.Cancel(ctx, id))
		replay := cancelREST(t, logins.first, id, http.StatusOK)
		requireCanceled(t, id, replay)
		require.ErrorIs(t, attempt.MarkDone(ctx, id, response), operations.ErrAlreadyDone)
		requireCanceledRead(t, id)
	})

	t.Run("legacy-and-review-are-protected", func(t *testing.T) {
		for _, tc := range []struct {
			name, sql string
		}{
			{"legacy", "UPDATE ONLY kaname.operations SET execution_due_at=NULL,execution_instance=NULL,execution_epoch=NULL WHERE id=$1"},
			{"review", "UPDATE ONLY kaname.operations SET execution_review='conflict' WHERE id=$1"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				id := admit(t, author, projectCommand)
				tag, err := owner.Exec(ctx, tc.sql, id)
				require.NoError(t, err)
				require.EqualValues(t, 1, tag.RowsAffected())
				before := rowVersion(t, id)
				receipt, err := owned.CancelOwned(author, id, authorOwner)
				require.ErrorIs(t, err, operations.ErrAlreadyDone)
				require.Nil(t, receipt)
				require.ErrorIs(t, second.Cancel(ctx, id), operations.ErrAlreadyDone)
				require.Equal(t, before, rowVersion(t, id))
				require.False(t, readOperationExecution(t, ctx, owner, id).done)
				requireOperationExecutionFacts(t, ctx, owner, id)
			})
		}
	})

	t.Run("partial-cutoff-is-protected", func(t *testing.T) {
		scene := siblingOf(logins.first.ctx, "ca20x")
		session := hsSession(domain.UserID(scene.UserID), ceremonyPad("ca20x"), time.Now().UTC().Add(-time.Minute))
		session.OperationScope = domain.OperationScope{Global: true}
		hsIssue(t, pg.NewHumanSessionRepo(owner), session)
		scene.SessionID = string(session.ID)
		global := logins.rig.exchangeIn(t, scene, 0x6798)
		caller := logins.presented(t, global)
		id := admit(t, caller, &iamv1.RevokeMetadata{UserId: scene.UserID})
		claim(t, id)
		// The fixture publishes the cutoff witness and a synthetic cutoff
		// audit together. Its separate JTI transaction is still unapplied.
		tx := begin(t, owner)
		_, err := tx.Exec(ctx, "INSERT INTO kaname.operation_execution_test_facts(operation_id,fact) VALUES($1,'cutoff-audit')", id)
		require.NoError(t, err)
		tag, err := tx.Exec(ctx, "UPDATE ONLY kaname.operations SET execution_effect='cutoff' WHERE id=$1", id)
		require.NoError(t, err)
		require.EqualValues(t, 1, tag.RowsAffected())
		require.NoError(t, tx.Commit(ctx))
		before := rowVersion(t, id)

		reply, err := cancelGRPC(clientA, global, id)
		require.Equal(t, codes.FailedPrecondition, status.Code(err))
		require.Nil(t, reply)
		cancelREST(t, global, id, http.StatusBadRequest)
		require.ErrorIs(t, second.Cancel(ctx, id), operations.ErrAlreadyDone)
		require.Equal(t, before, rowVersion(t, id))
		state := readOperationExecution(t, ctx, owner, id)
		require.False(t, state.done)
		require.NotNil(t, state.effect)
		require.Equal(t, "cutoff", *state.effect)
		require.Nil(t, state.errorCode)
		requireOperationExecutionFacts(t, ctx, owner, id, "cutoff-audit")
	})
}
