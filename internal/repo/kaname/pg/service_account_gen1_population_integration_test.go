// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/operations"
	bindingapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding"
	groupapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/group"
	saapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/service_account"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
)

const saGen1PreparedEntry = "SELECT kaname.authority_sa_create_enter_prepared_v1("

type saGen1PopulationQueryKey struct{}

type saGen1PopulationQuery struct {
	phase         string
	pid           uint32
	before, after byte
	tag           string
	err           error
	locks         int
	lockErr       error
	args          []any
}

type saGen1PopulationTrace struct {
	barrier *stageQueryBarrier
	aborted chan uint32
	resume  chan struct{}
	first   sync.Once
	admin   *pgxpool.Pool
	armed   atomic.Bool
	mu      sync.Mutex
	queries []saGen1PopulationQuery
}

func (tr *saGen1PopulationTrace) TraceQueryStart(ctx context.Context, conn *pgx.Conn, event pgx.TraceQueryStartData) context.Context {
	if !tr.armed.Load() {
		return ctx
	}
	ctx = tr.barrier.TraceQueryStart(ctx, conn, event)
	q := saGen1PopulationQuery{pid: conn.PgConn().PID(), before: conn.PgConn().TxStatus()}
	switch {
	case strings.HasPrefix(event.SQL, "begin isolation level repeatable read"):
		q.phase = "snapshot"
		q.locks, q.lockErr = tr.advisoryLocks(ctx, q.pid)
	case strings.HasPrefix(event.SQL, "SELECT generation, row_count, revision_sum FROM kaname.authority_policy_population_read("):
		q.phase = "population"
	case event.SQL == "rollback":
		q.phase = "rollback"
	case strings.HasPrefix(event.SQL, saGen1PreparedEntry):
		q.phase = "signed entry"
	case strings.HasPrefix(event.SQL, "SELECT decision_at, population_rows FROM kaname.authority_policy_epoch_lock_full_v2("):
		q.phase = "protect policy"
	case event.SQL == "SELECT pg_catalog.pg_advisory_xact_lock($1::int, $2::int)":
		q.phase = "wait for writers"
		q.args = append([]any(nil), event.Args...)
	case strings.Contains(event.SQL, "pg_advisory_lock("):
		q.phase = "session reservation"
	case strings.Contains(event.SQL, "kaname.authority_sa_create_prewait_v1("):
		q.phase = "prewait"
	case strings.Contains(event.SQL, "kaname.authority_sa_create_apply_v1("):
		q.phase = "apply"
	case event.SQL == "commit":
		q.phase = "commit"
	default:
		return ctx
	}
	return context.WithValue(ctx, saGen1PopulationQueryKey{}, q)
}

func (tr *saGen1PopulationTrace) TraceQueryEnd(ctx context.Context, conn *pgx.Conn, event pgx.TraceQueryEndData) {
	q, ok := ctx.Value(saGen1PopulationQueryKey{}).(saGen1PopulationQuery)
	if !ok {
		return
	}
	q.after, q.tag, q.err = conn.PgConn().TxStatus(), event.CommandTag.String(), event.Err
	tr.mu.Lock()
	tr.queries = append(tr.queries, q)
	tr.mu.Unlock()
	if q.phase == "rollback" && q.before == 'E' && q.after == 'I' && q.err == nil {
		tr.first.Do(func() {
			tr.aborted <- q.pid
			select {
			case <-tr.resume:
			case <-ctx.Done():
			}
		})
	}
}

func (tr *saGen1PopulationTrace) advisoryLocks(ctx context.Context, pid uint32) (int, error) {
	var locks int
	err := tr.admin.QueryRow(ctx, `SELECT count(*) FROM pg_catalog.pg_locks
		WHERE pid=$1 AND locktype='advisory' AND granted`, pid).Scan(&locks)
	return locks, err
}

func (tr *saGen1PopulationTrace) assertRetry(t *testing.T) uint32 {
	t.Helper()
	tr.mu.Lock()
	defer tr.mu.Unlock()
	phases := make([]string, len(tr.queries))
	for i, q := range tr.queries {
		phases[i] = q.phase
	}
	require.Equal(t, []string{
		"snapshot", "population", "rollback", "signed entry", "protect policy", "rollback",
		"wait for writers",
		"snapshot", "population", "rollback", "signed entry", "protect policy", "prewait", "protect policy", "apply", "commit",
	}, phases)
	pid := tr.queries[0].pid
	for i, q := range tr.queries {
		require.Equal(t, pid, q.pid, "%s backend", q.phase)
		if i == 4 {
			var pgErr *pgconn.PgError
			require.ErrorAs(t, q.err, &pgErr)
			require.Equal(t, "40001", pgErr.Code)
			require.Equal(t, "full policy population changed", pgErr.Message)
			require.Equal(t, byte('E'), q.after)
			continue
		}
		require.NoError(t, q.err, "%s", q.phase)
		if q.phase == "snapshot" {
			require.NoError(t, q.lockErr)
			require.Zero(t, q.locks, "RR starts on an unlocked backend")
			require.Equal(t, byte('I'), q.before)
			require.Equal(t, byte('T'), q.after)
		}
	}
	rolledBack, wait := tr.queries[5], tr.queries[6]
	require.Equal(t, "ROLLBACK", rolledBack.tag)
	require.Equal(t, byte('E'), rolledBack.before)
	require.Equal(t, byte('I'), rolledBack.after)
	require.Equal(t, []any{int32(1262569283), int32(0)}, wait.args)
	require.Equal(t, byte('I'), wait.before, "the root wait starts in autocommit")
	require.Equal(t, byte('I'), wait.after, "the root wait ends in autocommit")
	require.Equal(t, "COMMIT", tr.queries[len(tr.queries)-1].tag)
	return pid
}

func TestGen1ServiceAccountCreateRestagesChangedPopulation(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping PostgreSQL integration test")
	}
	t.Run("writer-commits", func(t *testing.T) { runServiceAccountPopulationRetry(t, false) })
	t.Run("statement-timeout", func(t *testing.T) { runServiceAccountPopulationRetry(t, true) })
}

func runServiceAccountPopulationRetry(t *testing.T, timeout bool) {
	t.Helper()
	r, owner := writerProtocolRigBeforePreparation(t)
	ownerID := groupCreationOwner(t, r, owner)
	actor := domain.Subject{Type: domain.SubjectTypeUser, ID: domain.SubjectID(ownerID)}
	readerID := seedMemberUser(t, r.ctx, r.admin, r.a, "gen1-sa-population-reader")
	allowBindingCreateTestActors(t, r, readerID)
	reader := groupLifecycleBinding(t, r, r.a, readerID, "gen1_sa_population_reader", domain.Rule{
		Module: "iam", Resources: []string{"serviceAccount"}, Verbs: []string{"get"},
		MatchLabels: map[string]string{"team": "blue"},
	})
	foreignActor := policyActor(t, r, r.b)
	seedMembership(t, r.ctx, r.admin, domain.UserID(foreignActor.ID), domain.AccountID(r.b), "ACTIVE")
	foreignGroup := seedGroup(t, r.ctx, owner, domain.AccountID(r.b), "gen1-sa-population-source")
	require.NoError(t, owner.PrepareAuthorityBundle(r.ctx, r.bundle))
	seatPool, seatName, _ := roleActorFiniteLogin(t, r)
	require.NoError(t, owner.EnrollServiceAccountWriters(r.ctx, kanamepg.New(seatPool, nil),
		kanamepg.WriterEnrollment{Bundle: r.bundle, RuntimeRole: r.role, ExecutorRole: seatName}, ""))
	require.NoError(t, owner.ActivateAuthorityBundle(r.ctx, r.bundle))
	r = bindingFunctionalRequestRig(t, r, context.WithoutCancel(r.ctx))

	barrier := stageBarrier(t, saGen1PreparedEntry)
	trace := &saGen1PopulationTrace{
		barrier: barrier, admin: r.admin, aborted: make(chan uint32, 1), resume: make(chan struct{}),
	}
	resume := sync.OnceFunc(func() { close(trace.resume) })
	cfg := seatPool.Config()
	cfg.MaxConns, cfg.MinConns = 1, 0
	if timeout {
		// Only the isolated executor connection has a short server deadline.
		cfg.ConnConfig.RuntimeParams["statement_timeout"] = "2500"
	}
	cfg.ConnConfig.Tracer = trace
	observedSeat, err := pgxpool.NewWithConfig(r.ctx, cfg)
	require.NoError(t, err)
	t.Cleanup(observedSeat.Close)
	defer barrier.releaseStage()
	defer resume()

	writer, err := kanamepg.NewStagedServiceAccountCreation(r.ctx, r.repo, kanamepg.New(observedSeat, nil), r.bundle)
	require.NoError(t, err)
	require.NotNil(t, writer)
	participants, err := kanamepg.NewResourceObjectParticipant(r.ctx, r.repo, r.bundle)
	require.NoError(t, err)
	reconciler, err := participants.NewObjectReconciler(slog.Default())
	require.NoError(t, err)
	sourceOps := operations.NewRepo(r.runtime, "kaname")
	ops, err := kanamepg.NewOperationRepo(r.runtime, shared.NewTerminalRefusalRepo(sourceOps))
	require.NoError(t, err)
	add := groupapp.NewAddMemberUseCase(r.repo, sourceOps).
		WithGrantAuthority(bindingapp.NewScopeGrantAuthority(r.repo, nil)).
		WithMembershipWriter(membershipParticipant(t, r))
	groupHandler := groupapp.NewHandler(nil, nil, nil, nil, nil, add, nil, nil)
	handler := saapp.NewHandler(saapp.NewCreateServiceAccountUseCase(r.repo, ops).
		WithServiceAccountCreateCommand(writer).WithObjectReconciler(reconciler), nil, nil, nil, nil, nil, nil)

	req := &iamv1.CreateServiceAccountRequest{
		AccountId: r.a, Name: "gen1-population-retry-sa", Labels: map[string]string{"team": "blue"},
	}
	trace.armed.Store(true)
	op, err := handler.Create(declarerCtx(r.ctx, ownerID), req)
	require.NoError(t, err)
	meta := new(iamv1.CreateServiceAccountMetadata)
	require.NoError(t, op.GetMetadata().UnmarshalTo(meta))
	require.NotEmpty(t, meta.GetServiceAccountId())

	// The first RR census is complete. Commit a normal write on a different
	// account before the creator can submit its signed entry.
	stageWait(t, r, barrier.reached)
	stageAssertBeforeEntry(t, r, barrier)
	source, err := groupHandler.AddMember(declarerCtx(r.ctx, string(foreignActor.ID)), &iamv1.AddGroupMemberRequest{
		GroupId: string(foreignGroup.ID), MemberType: string(foreignActor.Type), MemberId: string(foreignActor.ID),
	})
	require.NoError(t, err)
	require.NoError(t, awaitOperationOutcome(r.ctx, sourceOps, source.GetId()))
	membershipCounts(t, r, string(foreignGroup.ID), "user:"+string(foreignActor.ID), 1)
	requireNoServiceAccountCreationEffects(t, r, meta.GetServiceAccountId())
	requireResourceOperationEffect(t, r, op.GetId(), false)
	barrier.releaseStage()

	// Start a second, real participant after the failed transaction has
	// rolled back. A stale retry would take its RR snapshot before blocking
	// in signed entry and then encounter the second population change.
	var retryPID uint32
	select {
	case retryPID = <-trace.aborted:
	case <-r.ctx.Done():
		t.Fatal("the first population conflict did not roll back")
	}
	second, err := r.runtime.Begin(r.ctx)
	require.NoError(t, err)
	lifecycleRollback(t, second)
	r.enter(t, second, r.intent(r.b), "participant")
	tag, err := second.Exec(r.ctx, "UPDATE kaname.groups SET labels=jsonb_build_object('tier','second') WHERE id=$1", foreignGroup.ID)
	require.NoError(t, err)
	require.EqualValues(t, 1, tag.RowsAffected())
	resume()
	require.Eventually(t, func() bool {
		var blocked bool
		err := r.admin.QueryRow(r.ctx, `SELECT EXISTS (SELECT FROM pg_catalog.pg_locks
			WHERE pid=$1 AND locktype='advisory' AND classid=1262569283::oid AND objid=0 AND objsubid=2
			  AND NOT granted AND mode='ExclusiveLock' AND $2::integer=ANY(pg_catalog.pg_blocking_pids(pid)))`,
			retryPID, second.Conn().PgConn().PID()).Scan(&blocked)
		return err == nil && blocked
	}, 5*time.Second, 10*time.Millisecond, "the retry must wait for the active foreign writer")
	trace.mu.Lock()
	completed := len(trace.queries)
	trace.mu.Unlock()
	require.Equal(t, 6, completed, "no new snapshot before the foreign commit")
	if timeout {
		// Keep the second writer active until PostgreSQL cancels the wait.
		done := awaitOperation(t, r.ctx, ops, op.GetId())
		require.Equal(t, int32(codes.Unavailable), done.Error.GetCode())
		require.Nil(t, done.Response)
		trace.mu.Lock()
		observed := append([]saGen1PopulationQuery(nil), trace.queries...)
		trace.mu.Unlock()
		require.Len(t, observed, 7, "no attempt after an interrupted wait")
		wait := observed[6]
		require.Equal(t, "wait for writers", wait.phase)
		var interrupted *pgconn.PgError
		require.ErrorAs(t, wait.err, &interrupted)
		require.Equal(t, "57014", interrupted.Code)
		require.Equal(t, byte('I'), wait.after)
		require.NoError(t, second.Commit(r.ctx))
		requireNoServiceAccountCreationEffects(t, r, meta.GetServiceAccountId())
		requireResourceOperationEffect(t, r, op.GetId(), false)
		requireFreeServiceAccountSeat(t, r, observedSeat, trace, retryPID)
		return
	}
	require.NoError(t, second.Commit(r.ctx))

	done := awaitOperation(t, r.ctx, ops, op.GetId())
	pid := trace.assertRetry(t)
	require.Nil(t, done.Error)
	require.NotNil(t, done.Response)
	result := new(iamv1.ServiceAccount)
	require.NoError(t, done.Response.UnmarshalTo(result))
	require.Equal(t, meta.GetServiceAccountId(), result.GetId())
	require.Equal(t, req.GetAccountId(), result.GetAccountId())
	require.Equal(t, req.GetName(), result.GetName())
	require.Equal(t, req.GetLabels(), result.GetLabels())
	require.Empty(t, result.GetAccessLabels())
	requireServiceAccountCreationEffects(t, r, result, actor, reader)
	requireResourceOperationEffect(t, r, op.GetId(), true)
	var count int
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT count(*) FROM ONLY kaname.service_accounts WHERE account_id=$1`, r.a).Scan(&count))
	require.Equal(t, 1, count)
	requireFreeServiceAccountSeat(t, r, observedSeat, trace, pid)
}

func requireFreeServiceAccountSeat(t *testing.T, r protocolRig, observedSeat *pgxpool.Pool, trace *saGen1PopulationTrace, pid uint32) {
	t.Helper()
	conn, err := observedSeat.Acquire(r.ctx)
	require.NoError(t, err, "the only executor slot is available after the retry")
	defer conn.Release()
	require.Equal(t, pid, conn.Conn().PgConn().PID(), "the executor backend was returned to the pool")
	require.Equal(t, byte('I'), conn.Conn().PgConn().TxStatus())
	locks, err := trace.advisoryLocks(r.ctx, pid)
	require.NoError(t, err)
	require.Zero(t, locks, "the returned backend holds no advisory locks")
}
