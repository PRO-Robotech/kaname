// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"testing"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/stretchr/testify/require"
)

func TestSignedFullReconcilePairWaitsForAdmissionAndCommits(t *testing.T) {
	skipShort(t)
	for _, opposite := range []bool{true, false} {
		name := "same-order"
		if opposite {
			name = "opposite-order"
		}
		t.Run(name, func(t *testing.T) {
			r := writerProtocolRig(t)
			ctx := r.ctx
			id1, id2 := ids.NewID(domain.PrefixGroup), ids.NewID(domain.PrefixGroup)
			old, fresh := min(id1, id2), max(id1, id2)
			if !opposite {
				old, fresh = fresh, old
			}
			uid := seedMemberUser(t, ctx, r.admin, r.a, "signed-pair-recipient")
			subject := "user:" + uid
			bind := func(name, label string) domain.AccessBindingID {
				return groupLifecycleBinding(t, r, r.a, uid, name, domain.Rule{
					Module: "iam", Resources: []string{"group"}, Verbs: []string{"get", "list"},
					MatchLabels: map[string]string{label: "yes"},
				})
			}
			insert := func(id, name string, labels domain.Labels) {
				t.Helper()
				w, err := lifecycleOwner(r).Writer(ctx)
				require.NoError(t, err)
				defer func() { _ = w.Rollback(context.WithoutCancel(ctx)) }()
				_, err = w.GroupsW().Insert(ctx, domain.Group{
					ID: domain.GroupID(id), AccountID: domain.AccountID(r.a), Name: domain.GroupName(name), Labels: labels,
				})
				require.NoError(t, err)
				require.NoError(t, w.Commit(ctx))
			}
			insert(old, "signed-pair-old", domain.Labels{"pool": "yes", "team": "yes"})
			bindingB := bind("signed_pair_b", "team")
			engine := bindingStageEngine(t, r, nil)
			require.NoError(t, engine.ReconcileBinding(ctx, bindingB))
			require.Equal(t, []string{"iam_group:" + old}, reconcileJournalLedgerObjects(t, ctx, r.runtime, bindingB))

			_, err := r.admin.Exec(ctx, `UPDATE kaname.groups SET labels='{"pool":"yes"}'::jsonb WHERE id=$1`, old)
			require.NoError(t, err)
			insert(fresh, "signed-pair-fresh", domain.Labels{"pool": "yes", "team": "yes", "keep": "yes"})
			bindingC := bind("signed_pair_c", "keep")
			require.NoError(t, engine.ReconcileBinding(ctx, bindingC))
			require.Equal(t, []string{"iam_group:" + fresh}, reconcileJournalLedgerObjects(t, ctx, r.runtime, bindingC))
			bindingA := bind("signed_pair_a", "pool")
			full, contract := fullContractActivate(t, r)
			r.repo = full
			r.ctx = contract.Context(ctx)
			ctx = r.ctx
			engine = bindingStageEngine(t, r, nil)

			var cutoff int64
			require.NoError(t, r.admin.QueryRow(ctx, `SELECT coalesce(max(id),0) FROM kaname.fga_outbox`).Scan(&cutoff))
			holder, err := r.admin.Begin(ctx)
			require.NoError(t, err)
			lifecycleRollback(t, holder)
			defer func() { _ = holder.Rollback(ctx) }()
			// The ordinary v_* permissions are evaluated from the ledger. The
			// emitted viewer tier is the corresponding materialized fact.
			var locked string
			require.NoError(t, holder.QueryRow(ctx, `SELECT object_id FROM kaname.relation_fact
WHERE object_type='iam_group' AND object_id=$1 AND subject=$2 AND relation='viewer' FOR UPDATE`,
				min(old, fresh), subject).Scan(&locked))
			require.Equal(t, min(old, fresh), locked)

			doneA := lifecycleAsync(t, ctx, func(ctx context.Context) error { return engine.ReconcileBinding(ctx, bindingA) })
			pidA := receiptWaitForBlocker(t, ctx, r.admin, int(holder.Conn().PgConn().PID()))
			var factPrelock bool
			require.NoError(t, r.admin.QueryRow(ctx, `SELECT query=
'SELECT 1 FROM kaname.relation_fact WHERE object_type=$1 AND object_id=$2 AND relation=$3 AND subject=$4 FOR UPDATE'
FROM pg_stat_activity WHERE pid=$1`, pidA).Scan(&factPrelock))
			require.True(t, factPrelock, "the first signed pass must be in the actual fact prelock")
			doneB := lifecycleAsync(t, ctx, func(ctx context.Context) error { return engine.ReconcileBinding(ctx, bindingB) })
			pidB := receiptWaitForBlocker(t, ctx, r.admin, pidA)
			var waiting bool
			require.NoError(t, r.admin.QueryRow(ctx, `SELECT EXISTS (
 SELECT 1 FROM pg_stat_activity a
 JOIN pg_locks waiter ON waiter.pid=a.pid
 JOIN pg_locks holder USING (locktype,database,classid,objid,objsubid,mode)
 WHERE a.pid=$1 AND a.query LIKE 'SELECT kaname.authority_protocol_enter_typed_v3(%'
 AND waiter.locktype='advisory' AND waiter.objsubid=2
 AND ((waiter.classid=1262569283::oid AND waiter.objid=0::oid)
   OR (waiter.classid=1262569281::oid AND waiter.objid::bigint=(hashtext($3)::bigint & 4294967295)))
 AND waiter.mode='ExclusiveLock' AND NOT waiter.granted
 AND holder.pid=$2 AND holder.granted
)`, pidB, pidA, r.a).Scan(&waiting))
			require.True(t, waiting, "the second signed pass must wait for actual admission")
			require.NoError(t, holder.Commit(ctx))
			require.NoError(t, lifecycleResult(t, ctx, doneA))
			require.NoError(t, lifecycleResult(t, ctx, doneB))
			require.Equal(t, []string{"iam_group:" + min(old, fresh), "iam_group:" + max(old, fresh)}, reconcileJournalLedgerObjects(t, ctx, r.runtime, bindingA))
			require.Equal(t, []string{"iam_group:" + fresh}, reconcileJournalLedgerObjects(t, ctx, r.runtime, bindingB))

			var facts, oldWrites, freshWrites, oldDeletes int
			require.NoError(t, r.admin.QueryRow(ctx, `SELECT count(DISTINCT object_id) FROM kaname.relation_fact
WHERE object_type='iam_group' AND object_id=ANY($1::text[]) AND subject=$2 AND relation='viewer'`,
				[]string{old, fresh}, subject).Scan(&facts))
			require.Equal(t, 2, facts)
			require.NoError(t, r.admin.QueryRow(ctx, `SELECT
 count(*) FILTER(WHERE event_type='fga.tuple.write' AND payload->>'object'=$3),
 count(*) FILTER(WHERE event_type='fga.tuple.write' AND payload->>'object'=$4),
 count(*) FILTER(WHERE event_type='fga.tuple.delete' AND payload->>'object'=$3)
 FROM kaname.fga_outbox WHERE id>$1 AND payload->>'user'=$2`,
				cutoff, subject, "iam_group:"+old, "iam_group:"+fresh).Scan(&oldWrites, &freshWrites, &oldDeletes))
			t.Logf("signed admission waits, both passes commit; old writes=%d, fresh writes=%d, old deletes=%d, live facts=%d", oldWrites, freshWrites, oldDeletes, facts)
			require.Equal(t, 1, oldWrites)
			require.Equal(t, 2, freshWrites)
			require.Equal(t, 1, oldDeletes)
		})
	}
}
