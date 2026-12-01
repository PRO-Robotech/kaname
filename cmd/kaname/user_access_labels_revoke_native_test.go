// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type nativeUserLabelRevocation struct {
	loses, retains                                      nativeUserLabelReader
	selectorBinding, controlBinding, independentBinding string
	beforeLoses, beforeRetains, afterLoses              []string
}

type nativeUserLabelRevocationObservation struct {
	Writer                     string                     `json:"writer"`
	Reader                     string                     `json:"reader"`
	OperationID                string                     `json:"operation_id"`
	Generation                 string                     `json:"generation"`
	BlockedWriterBackendPID    int32                      `json:"blocked_writer_backend_pid"`
	HeldDirtyFacts             int                        `json:"held_dirty_facts"`
	OldPhysicalCandidateFacts  int                        `json:"old_physical_candidate_facts"`
	HeldOldViewerFact          bool                       `json:"held_old_viewer_fact"`
	PhysicalFactFreshWhileHeld bool                       `json:"physical_fact_fresh_while_held"`
	AcknowledgedAt             time.Time                  `json:"acknowledged_at"`
	WriterUnblockedToAckNS     int64                      `json:"writer_unblocked_to_ack_ns"`
	ReadsWhileHeld             nativeUserLabelReadPhase   `json:"held"`
	ReadsAfterReconcile        []nativeUserLabelReadPhase `json:"converged"`
}

type nativeUserLabelCheck struct {
	Action   string                    `json:"action"`
	Relation string                    `json:"required_relation,omitempty"`
	Status   int                       `json:"status"`
	Allowed  bool                      `json:"allowed"`
	Time     nativeAccessLabelReadTime `json:"time"`
}

type nativeUserLabelReadPhase struct {
	Replica              string                 `json:"replica"`
	LosingChecks         []nativeUserLabelCheck `json:"losing_checks"`
	LosingList           nativeAccessLabelList  `json:"losing_list"`
	LosingContinuation   nativeAccessLabelList  `json:"losing_original_continuation"`
	RetainedChecks       []nativeUserLabelCheck `json:"retained_checks"`
	RetainedList         nativeAccessLabelList  `json:"retained_list"`
	RetainedContinuation nativeAccessLabelList  `json:"retained_original_continuation"`
}

func (s nativeUserLabelScene) revoke(t *testing.T, writer, reader *nativeAccessLabelReplica, scene nativeUserLabelRevocation) nativeUserLabelRevocationObservation {
	t.Helper()
	ctx := s.world.given.ctx
	s.awaitReaderGrants(t, scene)
	s.check(t, ctx, writer, scene.loses, "before revoke", true, false, time.Time{})
	s.check(t, ctx, writer, scene.retains, "before revoke", true, false, time.Time{})
	oldLoses, _ := s.list(t, ctx, writer, scene.loses, "before revoke", "", scene.beforeLoses, false, time.Time{})
	oldRetains, _ := s.list(t, ctx, writer, scene.retains, "before revoke", "", scene.beforeRetains, false, time.Time{})
	require.NotEmpty(t, oldLoses)
	require.NotEmpty(t, oldRetains)
	s.list(t, ctx, writer, scene.loses, "original continuation before revoke", oldLoses, scene.beforeLoses[1:], false, time.Time{})
	s.list(t, ctx, writer, scene.retains, "original continuation before revoke", oldRetains, scene.beforeRetains[1:], false, time.Time{})

	after := func(ctx context.Context, replica *nativeAccessLabelReplica, stage string, pending bool, ack time.Time) nativeUserLabelReadPhase {
		t.Helper()
		out := nativeUserLabelReadPhase{Replica: replica.name}
		replica.assertContinuing(t)
		out.LosingChecks = s.check(t, ctx, replica, scene.loses, stage, false, pending, ack)
		_, out.LosingList = s.list(t, ctx, replica, scene.loses, stage, "", scene.afterLoses, pending, ack)
		_, out.LosingContinuation = s.list(t, ctx, replica, scene.loses, stage+" original continuation", oldLoses, scene.afterLoses[1:], pending, ack)
		out.RetainedChecks = s.check(t, ctx, replica, scene.retains, stage, true, false, ack)
		_, out.RetainedList = s.list(t, ctx, replica, scene.retains, stage, "", scene.beforeRetains, false, ack)
		_, out.RetainedContinuation = s.list(t, ctx, replica, scene.retains, stage+" original continuation", oldRetains, scene.beforeRetains[1:], false, ack)
		return out
	}
	result := s.revokeWhileHeld(t, writer, reader, scene, func(ctx context.Context, ack time.Time) nativeUserLabelReadPhase {
		return after(ctx, reader, "held after revoke", true, ack)
	})
	s.awaitReconcile(t, scene)
	for _, replica := range []*nativeAccessLabelReplica{writer, reader} {
		result.ReadsAfterReconcile = append(result.ReadsAfterReconcile, after(ctx, replica, "converged", false, result.AcknowledgedAt))
	}
	result.AcknowledgedAt = result.AcknowledgedAt.UTC()
	return result
}

func (s nativeUserLabelScene) awaitReaderGrants(t *testing.T, scene nativeUserLabelRevocation) {
	t.Helper()
	ctx, pool := s.world.given.ctx, s.world.given.pool
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		var selectorHolders, controlHolders, independentHolders int
		err := pool.QueryRow(ctx, `SELECT
 count(DISTINCT (e.member_object_id,e.fga_user)) FILTER (WHERE e.binding_id=$1 AND e.member_object_id=$4),
 count(DISTINCT (e.member_object_id,e.fga_user)) FILTER (WHERE e.binding_id=$2 AND e.member_object_id=ANY($5::text[])),
 count(DISTINCT (e.member_object_id,e.fga_user)) FILTER (WHERE e.binding_id=$3 AND e.member_object_id=$4 AND e.fga_user=$6)
 FROM ONLY kaname.access_binding_emitted_tuples e
 WHERE e.source='member' AND e.member_object_type='iam.user' AND e.relation='v_get'
  AND e.binding_id=ANY($7::text[]) AND e.fga_user=ANY($8::text[])
  AND e.object='iam_user:'||e.member_object_id`, scene.selectorBinding, scene.controlBinding, scene.independentBinding,
			s.target, []string{s.first, s.last}, "user:"+scene.retains.id,
			[]string{scene.selectorBinding, scene.controlBinding, scene.independentBinding},
			[]string{"user:" + scene.loses.id, "user:" + scene.retains.id}).
			Scan(&selectorHolders, &controlHolders, &independentHolders)
		assert.NoError(c, err)
		assert.Equal(c, 2, selectorHolders)
		assert.Equal(c, 4, controlHolders)
		assert.Equal(c, 1, independentHolders)
	}, 45*time.Second, 50*time.Millisecond, "the two target holders and the control grants must materialize")
}

func (s nativeUserLabelScene) revokeWhileHeld(t *testing.T, writer, reader *nativeAccessLabelReplica, scene nativeUserLabelRevocation,
	observe func(context.Context, time.Time) nativeUserLabelReadPhase) nativeUserLabelRevocationObservation {
	t.Helper()
	ctx, pool := s.world.given.ctx, s.world.given.pool
	pending, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	rollback := func(tx pgx.Tx) {
		t.Helper()
		cleanup, done := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer done()
		_ = tx.Rollback(cleanup)
	}
	staging, err := pool.BeginTx(pending, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	require.NoError(t, err)
	defer rollback(staging)
	_, err = staging.Exec(pending, `SET LOCAL lock_timeout='2s'; SET LOCAL idle_in_transaction_session_timeout='0'`)
	require.NoError(t, err)
	var stagingPID int32
	var locked bool
	// User row and dirty-table holds are NOWAIT. Discovery takes this exact
	// policy key with an actual wait, after acquiring the population latch.
	require.NoError(t, staging.QueryRow(pending, `SELECT pg_backend_pid(),
 pg_try_advisory_xact_lock(1262569296,hashtext('user:'||$1::text))`, s.target).Scan(&stagingPID, &locked))
	require.True(t, locked, "the User preparation barrier must own the exact policy key")

	path, body := s.labelPatchRequest("public")
	op := s.submitMutation(t, pending, writer, http.MethodPatch, path, body)
	require.False(t, op.Done)
	out := nativeUserLabelRevocationObservation{Writer: writer.name, Reader: reader.name, OperationID: op.ID}
	defer func() {
		if t.Failed() {
			recordNativeAccessLabelMutationFailure(t, s.world, "User revoke", op.ID)
		}
	}()
	var done bool
	var statusCode int
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		err := pool.QueryRow(pending, `SELECT coalesce((
 SELECT a.pid FROM pg_catalog.pg_stat_activity a
 JOIN pg_catalog.pg_locks w ON w.pid=a.pid
  AND w.locktype='advisory' AND w.classid=1262569296::oid AND w.objsubid=2
  AND w.objid=(hashtext('user:'||$1::text)::bigint & 4294967295)::oid
  AND w.mode='ExclusiveLock' AND NOT w.granted
 JOIN pg_catalog.pg_locks producer ON producer.pid=a.pid AND producer.database=w.database
  AND producer.locktype='relation' AND producer.relation='kaname.authority_producer_population_latch'::regclass
  AND producer.mode='ShareLock' AND producer.granted
 WHERE a.application_name=$2 AND a.state='active' AND a.wait_event_type='Lock'
  AND a.query LIKE 'SELECT used_rows,used_reads,used_work FROM kaname.authority_metadata_user_prepare_v1(%'
  AND $3::integer=ANY(pg_catalog.pg_blocking_pids(a.pid))
  AND NOT op.done),0), op.done, coalesce(op.error_code,0)
 FROM ONLY kaname.operations op WHERE op.id=$4 AND op.resource_id=$1
  AND op.user_access_labels AND op.principal_type='user' AND op.principal_id=$5`,
			s.target, writer.name, stagingPID, op.ID, s.world.operator.UserID()).Scan(&out.BlockedWriterBackendPID, &done, &statusCode)
		if assert.NoError(c, err) && !done {
			assert.Positive(c, out.BlockedWriterBackendPID)
		}
	}, 15*time.Second, 40*time.Millisecond, "signed User.Update must await the observed policy key while holding the producer latch")
	require.False(t, done, "User.Update completed before reaching the barrier, gRPC %d", statusCode)

	// The blocked writer already keeps the generation worker out of its entry
	// section. Hold the worker's root key before allowing the write to resume.
	barrier, err := pool.BeginTx(pending, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	require.NoError(t, err)
	defer rollback(barrier)
	_, err = barrier.Exec(pending, `SET LOCAL lock_timeout='2s'; SET LOCAL idle_in_transaction_session_timeout='0'`)
	require.NoError(t, err)
	require.NoError(t, barrier.QueryRow(pending, `SELECT pg_try_advisory_xact_lock(
 1262569306,hashtext(jsonb_build_array('iam.user'::text,$1::text)::text COLLATE "C"))`, s.target).Scan(&locked))
	require.True(t, locked, "the worker's exact User generation key must be held")

	losingSubject, retainedSubject := "user:"+scene.loses.id, "user:"+scene.retains.id
	var xmin, ctid string
	var fresh, losingHolder, noPriorGeneration bool
	var retainedHolders int
	require.NoError(t, barrier.QueryRow(pending, `SELECT f.xmin::text,f.ctid::text,
 kaname.authority_access_label_fact_fresh_v1(f.object_type,f.object_id,f.relation,f.subject),
 EXISTS(SELECT FROM ONLY kaname.access_binding_emitted_tuples e WHERE e.binding_id=$3 AND e.source='member'
  AND e.member_object_type='iam.user' AND e.member_object_id=f.object_id
  AND e.object='iam_user:'||f.object_id AND e.relation=f.relation AND e.fga_user=f.subject),
 (SELECT count(DISTINCT e.binding_id) FROM ONLY kaname.access_binding_emitted_tuples e
  WHERE e.binding_id IN ($3,$4) AND e.source='member' AND e.member_object_type='iam.user'
   AND e.member_object_id=f.object_id AND e.object='iam_user:'||f.object_id AND e.relation=f.relation AND e.fga_user=$5),
 NOT EXISTS(SELECT FROM ONLY kaname.authority_access_label_dirty_root
  WHERE root_type='iam.user' AND root_id=f.object_id)
 FROM ONLY kaname.relation_fact f WHERE f.object_type='iam_user' AND f.object_id=$1
  AND f.subject=$2 AND f.relation='viewer' AND f.condition_name='' AND f.condition_params='{}'::jsonb
 FOR KEY SHARE OF f`, s.target, losingSubject, scene.selectorBinding, scene.independentBinding, retainedSubject).
		Scan(&xmin, &ctid, &fresh, &losingHolder, &retainedHolders, &noPriorGeneration))
	require.True(t, fresh, "the losing reader's old physical fact must initially be fresh")
	require.True(t, losingHolder, "the selector must produce that exact fact")
	require.Equal(t, 2, retainedHolders, "both bindings must produce the retained reader's exact viewer tuple")
	require.True(t, noPriorGeneration, "a fresh revoke must start without an unfinished User generation")
	require.NoError(t, barrier.QueryRow(pending, `SELECT count(*) FROM ONLY kaname.relation_fact f WHERE EXISTS (
 SELECT FROM ONLY kaname.access_binding_emitted_tuples e WHERE e.binding_id=$1 AND e.source='member'
  AND e.member_object_type='iam.user' AND e.member_object_id=$2
  AND e.object=f.object_type||':'||f.object_id AND e.relation=f.relation AND e.fga_user=f.subject
 )`, scene.selectorBinding, s.target).Scan(&out.OldPhysicalCandidateFacts))
	require.Positive(t, out.OldPhysicalCandidateFacts)

	unblocked := time.Now()
	require.NoError(t, staging.Rollback(pending))
	op = s.awaitMutation(t, pending, reader, "held User revoke", op)
	ack := time.Now()
	s.requirePatchResult(t, op, "public")
	out.AcknowledgedAt = ack
	out.WriterUnblockedToAckNS = ack.Sub(unblocked).Nanoseconds()

	assertHeld := func() {
		t.Helper()
		var generation string
		var facts int
		var physical, factFresh, retainedHolder bool
		require.NoError(t, barrier.QueryRow(pending, `SELECT r.generation::text,
 (SELECT count(*) FROM ONLY kaname.authority_access_label_dirty_fact d
  WHERE (d.root_type,d.root_id,d.generation)=(r.root_type,r.root_id,r.generation)),
 EXISTS(SELECT FROM ONLY kaname.relation_fact f WHERE f.object_type='iam_user' AND f.object_id=r.root_id
  AND f.subject=$2 AND f.relation='viewer' AND f.xmin::text=$3 AND f.ctid::text=$4),
 kaname.authority_access_label_fact_fresh_v1('iam_user',r.root_id,'viewer',$2),
 EXISTS(SELECT FROM ONLY kaname.access_binding_emitted_tuples e WHERE e.binding_id=$6 AND e.source='member'
  AND e.member_object_type='iam.user' AND e.member_object_id=r.root_id
  AND e.object='iam_user:'||r.root_id AND e.relation='viewer' AND e.fga_user=$7)
 FROM ONLY kaname.authority_access_label_dirty_root r
 JOIN ONLY kaname.users u ON u.id=r.root_id AND u.access_labels=r.new_labels AND u.xmin=r.xmin
 JOIN ONLY kaname.operations op ON op.resource_id=u.id AND op.id=$5 AND op.xmin=r.xmin
  AND op.user_access_labels AND op.done AND op.error_code IS NULL
 WHERE r.root_type='iam.user' AND r.root_id=$1 AND r.new_labels='{"classification":"public"}'::jsonb
  AND EXISTS(SELECT FROM ONLY kaname.authority_access_label_dirty_fact d
   WHERE (d.root_type,d.root_id,d.generation)=(r.root_type,r.root_id,r.generation)
    AND d.xmin=r.xmin AND d.object_type='iam_user' AND d.object_id=r.root_id AND d.relation='viewer' AND d.subject=$2)`,
			s.target, losingSubject, xmin, ctid, op.ID, scene.independentBinding, retainedSubject).
			Scan(&generation, &facts, &physical, &factFresh, &retainedHolder), "must see the exact signed, committed dirty generation")
		require.NotEmpty(t, generation)
		require.Positive(t, facts)
		require.True(t, physical, "the losing reader's original physical viewer row must still exist")
		require.False(t, factFresh, "the acknowledged generation must make that physical row stale")
		require.True(t, retainedHolder, "the retained reader's exact independent holder must survive")
		if out.Generation == "" {
			out.Generation, out.HeldDirtyFacts = generation, facts
		} else {
			require.Equal(t, out.Generation, generation, "the same generation must be held throughout the reads")
			require.Equal(t, out.HeldDirtyFacts, facts)
		}
		out.HeldOldViewerFact, out.PhysicalFactFreshWhileHeld = physical, factFresh
	}
	writer.assertContinuing(t)
	assertHeld()
	out.ReadsWhileHeld = observe(pending, ack)
	assertHeld()
	writer.assertContinuing(t)
	reader.assertContinuing(t)
	require.NoError(t, barrier.Rollback(pending))
	return out
}

func (s nativeUserLabelScene) awaitReconcile(t *testing.T, scene nativeUserLabelRevocation) {
	t.Helper()
	ctx, pool := s.world.given.ctx, s.world.given.pool
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		var converged bool
		err := pool.QueryRow(ctx, `SELECT
 NOT EXISTS(SELECT FROM ONLY kaname.authority_access_label_dirty_root WHERE root_type='iam.user' AND root_id=$1)
 AND NOT EXISTS(SELECT FROM ONLY kaname.access_binding_emitted_tuples WHERE binding_id=$2
  AND member_object_type='iam.user' AND member_object_id=$1)
 AND NOT EXISTS(SELECT FROM ONLY kaname.relation_fact WHERE object_type='iam_user' AND object_id=$1
  AND subject=$4 AND relation IN ('viewer','v_get','v_list'))
 AND EXISTS(SELECT FROM ONLY kaname.access_binding_emitted_tuples WHERE binding_id=$3
  AND member_object_type='iam.user' AND member_object_id=$1 AND relation='v_get' AND fga_user=$5)
 AND EXISTS(SELECT FROM ONLY kaname.relation_fact WHERE object_type='iam_user' AND object_id=$1
  AND subject=$5 AND relation='viewer')`, s.target, scene.selectorBinding, scene.independentBinding,
			"user:"+scene.loses.id, "user:"+scene.retains.id).Scan(&converged)
		assert.NoError(c, err)
		assert.True(c, converged)
	}, 45*time.Second, 50*time.Millisecond, "reconcile must remove the lost holder and keep the independent one")
}
