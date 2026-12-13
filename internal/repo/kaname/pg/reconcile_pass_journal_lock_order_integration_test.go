// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/pgtest"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
)

// Два полных прохода одного субъекта пересекаются на двух объектах.
// Допуск kaname#1034 ставит второй проход в очередь до захвата строк факта (kaname#617).
func TestReconcilePassesOfOneSubjectWaitForAdmissionAndCommit(t *testing.T) {
	skipShort(t)
	for _, tc := range []struct {
		name, revoked, written string
	}{
		{name: "opposite-order", revoked: "i617a", written: "i617b"},
		{name: "same-order", revoked: "i617b", written: "i617a"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dsn := setupTestDB(t)
			ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
			defer cancel()
			pool, err := pgxpool.New(ctx, dsn)
			require.NoError(t, err)
			pgtest.ClosePoolAtEnd(t, pool)
			fx := setupGamma(t, ctx, pool, "p617")
			rec, _ := newReconciler(pool)

			bind := func(name, label string) domain.AccessBindingID {
				rules := domain.Rules{{
					Module: "compute", Resources: []string{"instance"}, Verbs: []string{"get"},
					MatchLabels: map[string]string{label: "yes"},
				}}
				role := seedRulesRole(t, ctx, pool, fx.repo, fx.prj, name, rules)
				return insertThinBinding(t, ctx, fx.repo, fx.member, role, fx.prj)
			}
			seed := func(object string, labels map[string]string, version time.Time) {
				seedMirrorRow(t, ctx, pool, "compute.instance", object, string(fx.prj), string(fx.accID), labels, version)
			}
			before := time.Now()
			seed(tc.revoked, map[string]string{"pool": "yes", "team": "yes"}, before)
			seed(tc.written, map[string]string{"pool": "yes", "keep": "yes"}, before)

			bindingB := bind("p617b", "team")
			require.NoError(t, rec.ReconcileBinding(ctx, bindingB))
			bindingC := bind("p617c", "keep")
			require.NoError(t, rec.ReconcileBinding(ctx, bindingC))
			require.Equal(t, []string{"compute_instance:" + tc.revoked}, reconcileJournalLedgerObjects(t, ctx, pool, bindingB))
			require.Equal(t, []string{"compute_instance:" + tc.written}, reconcileJournalLedgerObjects(t, ctx, pool, bindingC))

			after := before.Add(time.Second)
			seed(tc.revoked, map[string]string{"pool": "yes"}, after)
			seed(tc.written, map[string]string{"pool": "yes", "keep": "yes", "team": "yes"}, after)
			bindingA := bind("p617a", "pool")

			// A удерживает допуск и ждёт меньшую из двух строк факта.
			holder, err := pool.Begin(ctx)
			require.NoError(t, err)
			lifecycleRollback(t, holder)
			var locked string
			subject := "user:" + string(fx.member)
			require.NoError(t, holder.QueryRow(ctx, `SELECT object_id FROM kaname.relation_fact
WHERE object_type='compute_instance' AND object_id=$1 AND subject=$2
ORDER BY relation LIMIT 1 FOR UPDATE`, min(tc.revoked, tc.written), subject).Scan(&locked))
			require.Equal(t, min(tc.revoked, tc.written), locked)

			doneA := lifecycleAsync(t, ctx, func(ctx context.Context) error { return rec.ReconcileBinding(ctx, bindingA) })
			pidA := receiptWaitForBlocker(t, ctx, pool, int(holder.Conn().PgConn().PID()))
			doneB := lifecycleAsync(t, ctx, func(ctx context.Context) error { return rec.ReconcileBinding(ctx, bindingB) })
			pidB := receiptWaitForBlocker(t, ctx, pool, pidA)
			var waitsForAdmission bool
			require.NoError(t, pool.QueryRow(ctx, `SELECT EXISTS(
 SELECT 1 FROM pg_stat_activity a
 JOIN pg_locks waiter ON waiter.pid=a.pid
 JOIN pg_locks holder USING (locktype,database,classid,objid,objsubid,mode)
 WHERE a.pid=$1 AND a.query='SELECT kaname.authority_reconcile_enter_v3()'
 AND waiter.locktype='advisory' AND waiter.classid=1262569292::oid
 AND waiter.objid=0::oid AND waiter.objsubid=2
 AND waiter.mode='ExclusiveLock' AND NOT waiter.granted
 AND holder.pid=$2 AND holder.granted
)`, pidB, pidA).Scan(&waitsForAdmission))
			require.True(t, waitsForAdmission, "второй проход должен ждать на входе до блокировки строк")

			require.NoError(t, holder.Commit(ctx))
			require.NoError(t, lifecycleResult(t, ctx, doneA))
			require.NoError(t, lifecycleResult(t, ctx, doneB))
			require.Equal(t, []string{"compute_instance:i617a", "compute_instance:i617b"}, reconcileJournalLedgerObjects(t, ctx, pool, bindingA))
			require.Equal(t, []string{"compute_instance:" + tc.written}, reconcileJournalLedgerObjects(t, ctx, pool, bindingB))

			var facts int
			require.NoError(t, pool.QueryRow(ctx, `SELECT count(DISTINCT object_id) FROM kaname.relation_fact
WHERE object_type='compute_instance' AND object_id=ANY($1::text[]) AND subject=$2`,
				[]string{tc.revoked, tc.written}, subject).Scan(&facts))
			require.Equal(t, 2, facts, "живые держатели сохраняют факты обоих объектов")
			t.Logf("второй проход ждал допуска за первым, оба зафиксировались, живых объектов %d", facts)
		})
	}
}

func reconcileJournalLedgerObjects(t *testing.T, ctx context.Context, pool *pgxpool.Pool, binding domain.AccessBindingID) []string {
	t.Helper()
	var objects []string
	require.NoError(t, pool.QueryRow(ctx, `SELECT array_agg(DISTINCT object ORDER BY object)
FROM kaname.access_binding_emitted_tuples WHERE binding_id=$1`, binding).Scan(&objects))
	return objects
}
