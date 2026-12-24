// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/operations"
	projectapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/project"
	saapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/service_account"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/service"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"
)

type fullDeleteCommitClockQueryKey struct{}

func TestFullWriterContractChecksDeleteWindow(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	r := writerProtocolRig(t)
	_, _ = fullContractActivate(t, r)
	for _, signature := range []string{
		"kaname.authority_resource_crud_body_values_v3()",
		"kaname._authority_crud_require_completion_v3(jsonb)",
		"kaname._authority_crud_command_plan_v3(jsonb,jsonb)",
	} {
		t.Run(signature, func(t *testing.T) {
			var definition string
			require.NoError(t, r.admin.QueryRow(r.ctx,
				"SELECT pg_catalog.pg_get_functiondef($1::regprocedure)", signature).Scan(&definition))
			changed := strings.Replace(definition, "DECLARE", "DECLARE /* changed owner body */", 1)
			require.NotEqual(t, definition, changed)
			_, err := r.admin.Exec(r.ctx, changed)
			require.NoError(t, err)
			_, err = kanamepg.NewFullWriterContract(r.ctx, r.repo, r.bundle)
			require.Error(t, err)
			_, err = r.admin.Exec(r.ctx, definition)
			require.NoError(t, err)
			_, err = kanamepg.NewFullWriterContract(r.ctx, r.repo, r.bundle)
			require.NoError(t, err)
		})
	}
}

type fullDeleteCommitClockQuery struct {
	resultID string
	clock    bool
	commit   bool
}

type fullDeleteCommitClockWitness struct {
	operation  string
	clockAfter bool
}

type fullDeleteCommitClockTrace struct {
	mu         sync.Mutex
	operation  string
	clockAfter bool
	held       bool
	arrived    chan fullDeleteCommitClockWitness
	release    chan struct{}
	result     chan error
}

func (q *fullDeleteCommitClockTrace) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	sql := strings.TrimSpace(data.SQL)
	switch {
	case strings.HasPrefix(sql, "UPDATE ONLY kaname.operations SET done=true,") && len(data.Args) > 0:
		id, _ := data.Args[0].(string)
		return context.WithValue(ctx, fullDeleteCommitClockQueryKey{}, fullDeleteCommitClockQuery{resultID: id})
	case sql == "SELECT pg_catalog.clock_timestamp()":
		return context.WithValue(ctx, fullDeleteCommitClockQueryKey{}, fullDeleteCommitClockQuery{clock: true})
	case strings.EqualFold(sql, "commit"):
		q.mu.Lock()
		if q.operation == "" || q.held {
			q.mu.Unlock()
			return ctx
		}
		q.held = true
		event := fullDeleteCommitClockWitness{operation: q.operation, clockAfter: q.clockAfter}
		q.mu.Unlock()

		q.arrived <- event
		select {
		case <-q.release:
		case <-ctx.Done():
		}
		return context.WithValue(ctx, fullDeleteCommitClockQueryKey{}, fullDeleteCommitClockQuery{commit: true})
	default:
		return ctx
	}
}

func (q *fullDeleteCommitClockTrace) TraceQueryEnd(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryEndData) {
	event, tracked := ctx.Value(fullDeleteCommitClockQueryKey{}).(fullDeleteCommitClockQuery)
	if !tracked {
		return
	}
	if event.commit {
		q.result <- data.Err
		return
	}
	if data.Err != nil {
		return
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	if event.resultID != "" && data.CommandTag.RowsAffected() == 1 {
		q.operation = event.resultID
		q.clockAfter = false
	}
	if event.clock && q.operation != "" {
		q.clockAfter = true
	}
}

// Hold only pgx's send of COMMIT on the real Full writer connection. The
// terminal result and the last Go-side authority clock have already run.
func TestOperationTarget_FullDeleteExpiresInsideCommit(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	for _, command := range []string{"project.delete", "service_account.delete"} {
		t.Run(command, func(t *testing.T) {
			for _, trial := range []struct {
				name    string
				seconds float64
				expire  bool
			}{
				{name: "expired", seconds: 18, expire: true},
				{name: "live", seconds: 3600},
			} {
				t.Run(trial.name, func(t *testing.T) {
					testFullDeleteCommitClock(t, command, trial.seconds, trial.expire)
				})
			}
		})
	}
}

func testFullDeleteCommitClock(t *testing.T, command string, seconds float64, expire bool) {
	t.Helper()
	var deadline time.Time
	var scoped domain.AccessBindingID
	var sibling string
	w := sevenCRUDPublicFixture(t, command, "", func(w *sevenCRUDPublicWorld) {
		if command == "project.delete" {
			scoped = sevenCRUDSystemRelation(t, w.r, w.owner, "project", string(w.project.ID), "viewer")
		} else {
			owner := lifecycleOwner(w.r)
			neighbor := seedSA(t, w.r.ctx, owner, domain.AccountID(w.r.b), "untouched")
			sibling = "iam_service_account:" + string(neighbor.ID)
			seed, err := owner.Writer(w.r.ctx)
			require.NoError(t, err)
			defer seed.Rollback(context.WithoutCancel(w.r.ctx))
			require.NoError(t, seed.EmitFGARelationWrite(w.r.ctx, []service.RelationTuple{{
				User: "account:" + w.r.b, Relation: "account", Object: sibling,
			}}))
			require.NoError(t, seed.Commit(w.r.ctx))
		}
		require.NoError(t, w.r.admin.QueryRow(w.r.ctx, `UPDATE ONLY kaname.access_bindings
			SET expires_at=clock_timestamp()+make_interval(secs => $2::double precision)
			WHERE id=$1 AND status='ACTIVE' AND revoked_at IS NULL
			RETURNING expires_at`, w.authorityBinding, seconds).Scan(&deadline))
	})
	require.NotEqual(t, w.owner, w.actor)
	require.Equal(t, 1, sevenCRUDCount(t, w, `SELECT count(*) FROM kaname.access_binding_subjects
		WHERE subject_type='user' AND subject_id=$1`, w.actor))
	require.Zero(t, sevenCRUDCount(t, w, `SELECT count(*) FROM kaname.cluster_admin_grants
		WHERE subject_type='user' AND subject_id=$1`, w.actor))

	trace := &fullDeleteCommitClockTrace{arrived: make(chan fullDeleteCommitClockWitness, 1), release: make(chan struct{}), result: make(chan error, 1)}
	release := sync.OnceFunc(func() { close(trace.release) })
	defer release()
	cfg := w.r.runtime.Config()
	cfg.MaxConns = 1
	cfg.ConnConfig.Tracer = trace
	pool, err := pgxpool.NewWithConfig(w.ctx, cfg)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	storage := kanamepg.New(pool, nil)
	contract, err := kanamepg.NewFullWriterContract(w.ctx, storage, w.r.bundle)
	require.NoError(t, err)
	w.full, err = storage.WithFullWriterContract(contract)
	require.NoError(t, err)
	w.ctx = contract.Context(w.r.ctx)
	w.factory, err = kanamepg.NewCRUDWriters(w.ctx, w.full, w.r.bundle)
	require.NoError(t, err)
	client := globalOperationLogin(t, w.ctx, w.r.admin, w.r.runtime, w.actor, "dc23")
	ops, err := kanamepg.NewOperationRepo(w.r.runtime, shared.NewTerminalRefusalRepo(operations.NewRepo(w.r.runtime, "kaname")))
	require.NoError(t, err)

	id, kind, dotted, audit := string(w.project.ID), "project", "iam.project", "iam.project.deleted"
	if command == "service_account.delete" {
		id, kind, dotted, audit = string(w.sa.ID), "iam_service_account", "iam.serviceAccount", "iam.service_account.deleted"
	}
	object := kind + ":" + id
	sevenCRUDFact(t, w, "account:"+w.r.a, "account", object, true)
	if scoped != "" {
		sevenCRUDFact(t, w, "user:"+w.owner, "viewer", object, true)
		require.Equal(t, 2, sevenCRUDCount(t, w, `SELECT count(*) FROM kaname.access_binding_emitted_tuples WHERE binding_id=$1`, scoped))
	} else {
		sevenCRUDFact(t, w, "account:"+w.r.b, "account", sibling, true)
	}
	before := sevenCRUDSnapshot(t, w)
	var pending *operations.Operation
	if command == "project.delete" {
		pending, err = projectapp.NewDeleteProjectUseCase(w.full, ops).WithProjectDeleteWriter(w.factory).Execute(client, w.project.ID)
	} else {
		pending, err = saapp.NewDeleteServiceAccountUseCase(w.full, ops).WithServiceAccountDeleteWriter(w.factory).Execute(client, w.sa.ID)
	}
	require.NoError(t, err)
	require.NotNil(t, pending)
	select {
	case event := <-trace.arrived:
		require.Equal(t, pending.ID, event.operation)
		require.True(t, event.clockAfter, "the terminal receipt must precede the final Go-side PostgreSQL clock")
	case <-time.After(14 * time.Second):
		t.Fatal("the concrete Full writer never reached COMMIT")
	}
	persisted, err := ops.Get(w.ctx, pending.ID)
	require.NoError(t, err)
	require.NotNil(t, persisted)
	require.False(t, persisted.Done, "the marked success is still inside the writer transaction")
	require.Nil(t, persisted.Response)
	require.Equal(t, before, sevenCRUDSnapshot(t, w), "no effects are visible while COMMIT is held")

	var serverAt time.Time
	require.NoError(t, w.r.admin.QueryRow(w.ctx, `SELECT clock_timestamp()`).Scan(&serverAt))
	require.True(t, serverAt.Before(deadline), "the grant must still be live when the writer reaches COMMIT")
	if expire {
		waitCtx, cancel := context.WithTimeout(w.ctx, 21*time.Second)
		_, err = w.r.admin.Exec(waitCtx, `SELECT pg_sleep(greatest(0,
			extract(epoch FROM ($1::timestamptz + interval '1 millisecond' - clock_timestamp())))::double precision)`, deadline)
		cancel()
		require.NoError(t, err)
		require.NoError(t, w.r.admin.QueryRow(w.ctx, `SELECT clock_timestamp()`).Scan(&serverAt))
		require.False(t, serverAt.Before(deadline), "PostgreSQL must reach the grant deadline before COMMIT is sent")
	}
	allowed, err := w.door.Check(w.ctx, "user:"+w.actor, "v_delete", object)
	require.NoError(t, err)
	require.Equal(t, !expire, allowed)
	release()

	var commitErr error
	select {
	case commitErr = <-trace.result:
	case <-w.ctx.Done():
		t.Fatal("PostgreSQL did not answer COMMIT")
	}
	done := awaitDelegatedOperation(t, w.ctx, ops, pending.ID)
	if expire {
		var serverError *pgconn.PgError
		require.ErrorAs(t, commitErr, &serverError, "PostgreSQL must refuse COMMIT once the held grant expires")
		require.Equal(t, "40001", serverError.Code)
		require.Equal(t, "crud_authority_window", serverError.ConstraintName)
		require.NotNil(t, done.Error)
		require.Equal(t, codes.PermissionDenied, status.FromProto(done.Error).Code())
		require.Nil(t, done.Response)
		require.Equal(t, before, sevenCRUDSnapshot(t, w), "the refused COMMIT must roll back the object, grants, facts, audit and queues")
		return
	}

	require.NoError(t, commitErr)
	require.Nil(t, done.Error)
	require.NotNil(t, done.Response)
	require.True(t, done.Response.MessageIs(&emptypb.Empty{}))
	require.Zero(t, sevenCRUDCount(t, w, `SELECT count(*) FROM kaname.operation_live_target($1,$2)`, dotted, id))
	sevenCRUDFact(t, w, "account:"+w.r.a, "account", object, false)
	require.Equal(t, 1, sevenCRUDCount(t, w, `SELECT count(*) FROM kaname.fga_outbox
		WHERE event_type='fga.tuple.delete' AND payload->>'user'=$1
		AND payload->>'relation'='account' AND payload->>'object'=$2`, "account:"+w.r.a, object))
	if scoped != "" {
		sevenCRUDFact(t, w, "user:"+w.owner, "viewer", object, false)
		require.Zero(t, sevenCRUDCount(t, w, `SELECT count(*) FROM kaname.access_bindings WHERE id=$1`, scoped))
		require.Zero(t, sevenCRUDCount(t, w, `SELECT count(*) FROM kaname.access_binding_emitted_tuples WHERE binding_id=$1`, scoped))
	} else {
		sevenCRUDFact(t, w, "account:"+w.r.b, "account", sibling, true)
		require.Zero(t, sevenCRUDCount(t, w, `SELECT count(*) FROM kaname.fga_outbox
			WHERE event_type='fga.tuple.delete' AND payload->>'object'=$1`, sibling))
	}
	sevenCRUDCommitted(t, w, audit, kind, dotted, id)
}
