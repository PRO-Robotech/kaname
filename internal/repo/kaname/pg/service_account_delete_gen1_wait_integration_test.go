// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"encoding/json"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/operations"
	bindingapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding"
	groupapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/group"
	saapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/service_account"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/authzcascade"
	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/personmarks"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	"github.com/PRO-Robotech/kaname/internal/service"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestGen1ServiceAccountDeleteRechecksAuthorityAfterWait(t *testing.T) {
	for _, scenario := range []string{"expires-during-target-wait", "revoked-before-signed-entry"} {
		t.Run(scenario, func(t *testing.T) {
			r, owner := writerProtocolRigBeforePreparation(t)
			account, _ := sevenCRUDSeedAccount(t, r, "review-delete-account")
			r.a = string(account.ID)
			actor := seedMemberUser(t, r.ctx, r.admin, r.a, "review-delete-actor")
			_, err := r.admin.Exec(r.ctx, `UPDATE kaname.users SET email_verified_at=clock_timestamp() WHERE id=$1`, actor)
			require.NoError(t, err)
			for _, user := range []domain.UserID{account.OwnerUserID, domain.UserID(actor)} {
				seedMembership(t, r.ctx, r.admin, user, account.ID, "ACTIVE")
			}
			sa := seedSA(t, r.ctx, owner, account.ID, "review-delete-target")
			carrier := groupLifecycleBinding(t, r, r.a, actor, "review_delete_rule", domain.Rule{
				Module: "iam", Resources: []string{"serviceAccount"}, ResourceNames: []string{string(sa.ID)}, Verbs: []string{"delete"},
			})
			parent, ok := bindingRow(t, r, carrier).StructuralParent()
			require.True(t, ok)
			w, err := owner.Writer(r.ctx)
			require.NoError(t, err)
			defer policyFixtureRollback(w)
			target := "iam_service_account:" + string(sa.ID)
			require.NoError(t, w.EmitFGARelationWrite(r.ctx, []service.RelationTuple{
				shared.MembershipPointer(account.OwnerUserID, account.ID),
				shared.MembershipPointer(domain.UserID(actor), account.ID),
				{User: "account:" + r.a, Relation: "account", Object: target},
				{User: parent.User, Relation: parent.Relation, Object: parent.Object},
			}))
			require.NoError(t, w.Commit(r.ctx))
			require.NoError(t, owner.PrepareAuthorityBundle(r.ctx, r.bundle))
			require.NoError(t, bindingStageEngine(t, r, nil).SweepBinding(r.ctx, carrier))
			if scenario == "expires-during-target-wait" {
				_, err := r.admin.Exec(r.ctx, `UPDATE kaname.access_bindings SET expires_at=clock_timestamp()+interval '7 seconds' WHERE id=$1`, carrier)
				require.NoError(t, err)
			}
			require.NoError(t, owner.ActivateAuthorityBundle(r.ctx, r.bundle))
			r = bindingFunctionalRequestRig(t, r, context.WithoutCancel(r.ctx))

			plans, err := authzmodel.New(r.bundle.ModelSource())
			require.NoError(t, err)
			native := authzcascade.WrapAdmitted(relverdict.NewPreparedAsker(r.runtime, plans), personmarks.New(r.runtime))
			canDelete := func(want bool) {
				t.Helper()
				ok, err := native.Check(r.ctx, "user:"+actor, "v_delete", target)
				require.NoError(t, err)
				require.Equal(t, want, ok)
			}
			canDelete(true)

			var barrier *stageQueryBarrier
			if scenario == "revoked-before-signed-entry" {
				barrier = stageBarrier(t, "SELECT kaname.authority_protocol_enter_full_v2")
			}
			deleteRepo, trace := gen1DeleteObservedRepository(t, r, barrier)
			var release func()
			var observeThenRemoveAuthority func()
			if scenario == "expires-during-target-wait" {
				holder, err := r.runtime.Begin(r.ctx)
				require.NoError(t, err)
				lifecycleRollback(t, holder)
				_, err = holder.Exec(r.ctx, `SELECT id FROM kaname.service_accounts WHERE id=$1 FOR UPDATE`, sa.ID)
				require.NoError(t, err)
				holderPID := int(holder.Conn().PgConn().PID())
				release = func() { require.NoError(t, holder.Rollback(r.ctx)) }
				observeThenRemoveAuthority = func() {
					pid := receiptWaitForBlocker(t, r.ctx, r.admin, holderPID)
					var query string
					var live bool
					require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT a.query,b.expires_at>clock_timestamp()
    FROM pg_stat_activity a CROSS JOIN kaname.access_bindings b WHERE a.pid=$1 AND b.id=$2`, pid, carrier).Scan(&query, &live))
					require.Contains(t, query, "SELECT account_id FROM ONLY kaname.service_accounts")
					require.True(t, live, "the Delete's live grant must expire during real target row contention")
					for _, key := range []string{"user:" + actor, "service_account:" + string(sa.ID)} {
						_, err := r.admin.Exec(r.ctx, `SELECT key FROM kaname.authority_policy_epoch WHERE key=$1 FOR UPDATE NOWAIT`, key)
						var pgErr *pgconn.PgError
						require.ErrorAs(t, err, &pgErr, "the target wait must hold the dependency epoch %s", key)
						require.Equal(t, "55P03", pgErr.Code)
					}
					require.Eventually(t, func() bool {
						var expiredWhileWaiting bool
						err := r.admin.QueryRow(r.ctx, `SELECT expires_at<clock_timestamp()
    AND $3::integer=ANY(pg_blocking_pids($2::integer)) FROM kaname.access_bindings WHERE id=$1`,
							carrier, pid, holderPID).Scan(&expiredWhileWaiting)
						return err == nil && expiredWhileWaiting
					}, 10*time.Second, 20*time.Millisecond)
				}
			} else {
				release = barrier.releaseStage
				observeThenRemoveAuthority = func() {
					stageWait(t, r, barrier.reached)
					stageAssertBeforeEntry(t, r, barrier)
					ops := operations.NewRepo(r.runtime, "kaname")
					revoke := bindingapp.NewRevokeAccessBindingUseCase(r.repo, ops).
						WithRelationStore(native, slog.Default()).WithBindingWithdrawal(withdrawalParticipant(t, r, nil))
					op, err := revoke.Execute(declarerCtx(r.ctx, string(account.OwnerUserID)), carrier)
					require.NoError(t, err)
					ended := awaitDelegatedOperation(t, r.ctx, ops, op.ID)
					require.Nil(t, ended.Error, "%v", ended.Error)
					require.Equal(t, domain.AccessBindingStatusRevoked, bindingRow(t, r, carrier).Status)
				}
			}

			ops := operations.NewRepo(r.runtime, "kaname")
			writers, err := kanamepg.NewGrantPolicyWriters(r.ctx, deleteRepo, r.bundle)
			require.NoError(t, err)
			deleteSA := saapp.NewDeleteServiceAccountUseCase(r.repo, ops).WithServiceAccountDeleteWriter(writers)
			op, err := deleteSA.Execute(declarerCtx(r.ctx, actor), sa.ID)
			require.NoError(t, err)
			observeThenRemoveAuthority()
			canDelete(false)
			release()
			done := awaitOperation(t, r.ctx, ops, op.ID)
			require.NotNil(t, done.Error)
			require.Equal(t, codes.PermissionDenied, status.FromProto(done.Error).Code(), "%v", done.Error)
			observed := trace.take()
			if barrier != nil {
				require.GreaterOrEqual(t, len(observed), 2)
				require.Equal(t, []string{"population", "epochs"}, gen1DeleteQueryPhases(observed[:2]))
				var pgErr *pgconn.PgError
				require.ErrorAs(t, observed[1].err, &pgErr)
				require.Equal(t, "40001", pgErr.Code)
				require.Equal(t, "policy source footprint changed", pgErr.Message)
				observed = observed[2:]
			}
			requireGen1DeleteProtectedAttempt(t, observed)
			world := sevenCRUDPublicWorld{r: r, ctx: r.ctx, actor: string(account.OwnerUserID)}
			require.Equal(t, 1, sevenCRUDCount(t, world, `SELECT count(*) FROM kaname.service_accounts WHERE id=$1`, sa.ID))
			require.Zero(t, sevenCRUDCount(t, world, `SELECT count(*) FROM kaname.audit_outbox WHERE event_type='iam.service_account.deleted' AND event_payload->>'resource_id'=$1`, sa.ID))
			require.Zero(t, sevenCRUDCount(t, world, `SELECT count(*) FROM kaname.resource_reconcile_outbox WHERE object_type='iam.serviceAccount' AND object_id=$1 AND event_type='mirror.delete'`, sa.ID))
			op, err = deleteSA.Execute(declarerCtx(r.ctx, world.actor), sa.ID)
			require.NoError(t, err)
			deleted := awaitOperation(t, r.ctx, ops, op.ID)
			require.Nil(t, deleted.Error, "%v", deleted.Error)
			requireGen1DeleteProtectedAttempt(t, trace.take())
			require.Zero(t, sevenCRUDCount(t, world, `SELECT count(*) FROM kaname.service_accounts WHERE id=$1`, sa.ID))
			sevenCRUDCommitted(t, world, "iam.service_account.deleted", "iam_service_account", "iam.serviceAccount", string(sa.ID))
		})
	}
}

func TestGen1ServiceAccountDeleteRestagesChangedPopulation(t *testing.T) {
	r, owner := writerProtocolRigBeforePreparation(t)
	account, _ := sevenCRUDSeedAccount(t, r, "review-population-target")
	foreign, _ := sevenCRUDSeedAccount(t, r, "review-population-foreign")
	seedMembership(t, r.ctx, r.admin, account.OwnerUserID, account.ID, "ACTIVE")
	seedMembership(t, r.ctx, r.admin, foreign.OwnerUserID, foreign.ID, "ACTIVE")
	sa := seedSA(t, r.ctx, owner, account.ID, "review-population-target")
	group := seedGroup(t, r.ctx, owner, foreign.ID, "review-population-group")
	w, err := owner.Writer(r.ctx)
	require.NoError(t, err)
	defer policyFixtureRollback(w)
	require.NoError(t, w.EmitFGARelationWrite(r.ctx, []service.RelationTuple{
		shared.MembershipPointer(account.OwnerUserID, account.ID),
		shared.MembershipPointer(foreign.OwnerUserID, foreign.ID),
		{User: "account:" + string(account.ID), Relation: "account", Object: "iam_service_account:" + string(sa.ID)},
	}))
	require.NoError(t, w.Commit(r.ctx))
	require.NoError(t, owner.StageAuthorityBundle(r.ctx, r.bundle))
	require.NoError(t, owner.ActivateAuthorityBundle(r.ctx, r.bundle))
	r = bindingFunctionalRequestRig(t, r, context.WithoutCancel(r.ctx))

	barrier := stageBarrier(t, "SELECT kaname.authority_protocol_enter_full_v2")
	deleteRepo, trace := gen1DeleteObservedRepository(t, r, barrier)
	writers, err := kanamepg.NewGrantPolicyWriters(r.ctx, deleteRepo, r.bundle)
	require.NoError(t, err)
	ops := operations.NewRepo(r.runtime, "kaname")
	deleteSA := saapp.NewDeleteServiceAccountUseCase(r.repo, ops).WithServiceAccountDeleteWriter(writers)
	op, err := deleteSA.Execute(declarerCtx(r.ctx, string(account.OwnerUserID)), sa.ID)
	require.NoError(t, err)
	stageWait(t, r, barrier.reached)
	stageAssertBeforeEntry(t, r, barrier)

	add := groupapp.NewAddMemberUseCase(r.repo, ops).WithGrantAuthority(bindingapp.NewScopeGrantAuthority(r.repo, nil)).
		WithMembershipWriter(membershipParticipant(t, r))
	added, err := add.Execute(declarerCtx(r.ctx, string(foreign.OwnerUserID)), groupapp.AddMemberInput{
		GroupID: group.ID, MemberType: domain.SubjectTypeUser, MemberID: domain.SubjectID(foreign.OwnerUserID),
	})
	require.NoError(t, err)
	require.Nil(t, awaitDelegatedOperation(t, r.ctx, ops, added.ID).Error)
	membershipCounts(t, r, string(group.ID), "user:"+string(foreign.OwnerUserID), 1)

	barrier.releaseStage()
	done := awaitOperation(t, r.ctx, ops, op.ID)
	require.Nil(t, done.Error, "%v", done.Error)
	observed := trace.take()
	require.GreaterOrEqual(t, len(observed), 4)
	require.Equal(t, []string{"population", "epochs", "target", "final"}, gen1DeleteQueryPhases(observed[:4]))
	for _, query := range observed[:3] {
		require.NoError(t, query.err, "%s query", query.phase)
	}
	var pgErr *pgconn.PgError
	require.ErrorAs(t, observed[3].err, &pgErr)
	require.Equal(t, "40001", pgErr.Code)
	require.Equal(t, "full policy population changed", pgErr.Message)
	requireGen1DeleteProtectedAttempt(t, observed[4:])
	require.JSONEq(t, observed[1].epochs, observed[5].epochs, "the foreign write changed no exact dependency")
	world := sevenCRUDPublicWorld{r: r, ctx: r.ctx, actor: string(account.OwnerUserID)}
	require.Zero(t, sevenCRUDCount(t, world, `SELECT count(*) FROM kaname.service_accounts WHERE id=$1`, sa.ID))
	sevenCRUDCommitted(t, world, "iam.service_account.deleted", "iam_service_account", "iam.serviceAccount", string(sa.ID))
}

type gen1DeleteQuery struct {
	phase      string
	budget     int
	epochs     string
	writes     []string
	population string
	err        error
}

type gen1DeleteQueryKey struct{}

type gen1DeleteTrace struct {
	barrier *stageQueryBarrier
	mu      sync.Mutex
	queries []gen1DeleteQuery
}

func (tr *gen1DeleteTrace) TraceQueryStart(ctx context.Context, conn *pgx.Conn, event pgx.TraceQueryStartData) context.Context {
	if tr.barrier != nil {
		ctx = tr.barrier.TraceQueryStart(ctx, conn, event)
	}
	var q gen1DeleteQuery
	switch {
	case strings.HasPrefix(event.SQL, "SELECT generation, row_count, revision_sum FROM kaname.authority_policy_population_read("):
		q.phase = "population"
		q.budget = event.Args[0].(int)
	case strings.HasPrefix(event.SQL, "SELECT kaname.authority_policy_epoch_lock_for_write("):
		q.phase = "epochs"
		q.epochs = string(event.Args[0].([]byte))
		q.writes = event.Args[1].([]string)
	case strings.HasPrefix(event.SQL, "SELECT account_id FROM ONLY kaname.service_accounts WHERE id=$1 FOR UPDATE"):
		q.phase = "target"
	case strings.HasPrefix(event.SQL, "SELECT decision_at, population_rows FROM kaname.authority_policy_epoch_lock_full_v2("):
		q.phase = "final"
		q.epochs = string(event.Args[0].([]byte))
		q.writes = event.Args[1].([]string)
		q.population = string(event.Args[2].([]byte))
		q.budget = event.Args[3].(int)
	case strings.HasPrefix(event.SQL, "SELECT (($1::text='user' AND EXISTS(SELECT 1 FROM kaname.users WHERE id=$2::text))"):
		q.phase = "actor"
	default:
		return ctx
	}
	return context.WithValue(ctx, gen1DeleteQueryKey{}, q)
}

func (tr *gen1DeleteTrace) TraceQueryEnd(ctx context.Context, _ *pgx.Conn, event pgx.TraceQueryEndData) {
	q, ok := ctx.Value(gen1DeleteQueryKey{}).(gen1DeleteQuery)
	if ok {
		q.err = event.Err
		tr.mu.Lock()
		tr.queries = append(tr.queries, q)
		tr.mu.Unlock()
	}
}

func (tr *gen1DeleteTrace) take() []gen1DeleteQuery {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	queries := tr.queries
	tr.queries = nil
	return queries
}

func gen1DeleteObservedRepository(t *testing.T, r protocolRig, barrier *stageQueryBarrier) (*kanamepg.Repository, *gen1DeleteTrace) {
	t.Helper()
	trace := &gen1DeleteTrace{barrier: barrier}
	config := r.runtime.Config()
	config.ConnConfig.Tracer = trace
	pool, err := pgxpool.NewWithConfig(r.ctx, config)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	if barrier != nil {
		t.Cleanup(barrier.releaseStage)
	}
	return kanamepg.New(pool, nil), trace
}

func gen1DeleteQueryPhases(queries []gen1DeleteQuery) []string {
	phases := make([]string, len(queries))
	for i, query := range queries {
		phases[i] = query.phase
	}
	return phases
}

func requireGen1DeleteProtectedAttempt(t *testing.T, queries []gen1DeleteQuery) {
	t.Helper()
	require.Equal(t, []string{"population", "epochs", "target", "final", "actor"}, gen1DeleteQueryPhases(queries))
	for _, query := range queries {
		require.NoError(t, query.err, "%s query", query.phase)
	}
	exact, final := queries[1], queries[3]
	require.JSONEq(t, exact.epochs, final.epochs)
	require.Equal(t, exact.writes, final.writes)
	var guards map[string]json.RawMessage
	require.NoError(t, json.Unmarshal([]byte(final.epochs), &guards))
	var population struct {
		Count int `json:"count"`
	}
	require.NoError(t, json.Unmarshal([]byte(final.population), &population))
	require.Positive(t, population.Count)
	require.Equal(t, queries[0].budget-population.Count-2*3*len(guards)-1, final.budget,
		"RR population, both exact lock phases, and target read share the remaining row budget")
	t.Logf("two full population reads instead of three at %d epoch rows, final remaining rows %d", population.Count, final.budget)
}
