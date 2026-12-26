// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"fmt"
	"strconv"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/audit"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/reconcile_outbox"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRoleOutputDeliveryOverlap(t *testing.T) {
	for _, queue := range []string{"audit", "reconcile"} {
		t.Run(queue, func(t *testing.T) {
			for _, order := range []string{"ack-first", "role-first"} {
				t.Run(order, func(t *testing.T) {
					r, owner := writerProtocolRigBeforePreparation(t)
					project := kac127SeedProject(t, r.ctx, r.admin, r.a, "gen1-delivery-overlap")
					peerRole := seedCustomRole(t, r.ctx, owner, domain.AccountID(r.b), "gen1_delivery_peer")
					writer, login, _ := roleActorFiniteLogin(t, r)
					installRoleGen1RowProbe(t, r, login)
					require.NoError(t, owner.PrepareAuthorityBundle(r.ctx, r.bundle))
					require.NoError(t, owner.ActivateAuthorityBundle(r.ctx, r.bundle))
					seat := identityLifecycleSingle(t, r)
					if queue == "audit" {
						testRoleAuditDeliveryOverlap(t, r, seat, writer, project, order == "ack-first")
					} else {
						testRoleReconcileDeliveryOverlap(t, r, seat, writer, project, string(peerRole.ID), order == "ack-first")
					}
				})
			}
		})
	}
}

func testRoleAuditDeliveryOverlap(t *testing.T, r, seat protocolRig, writer *pgxpool.Pool, project string, ackFirst bool) {
	t.Helper()
	_, err := r.admin.Exec(r.ctx, `UPDATE kaname.audit_outbox SET next_attempt_at=clock_timestamp()+interval '1 day' WHERE sent_at IS NULL`)
	require.NoError(t, err)
	original := auditEvent(t, r, 701)
	role := newRoleGen1OutputAttempt(t, r, project)
	require.NotEqual(t, original, role.audit)
	var generation string
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT generation::text FROM kaname.delivery_protocol
		WHERE singleton AND leased AND NOT pending`).Scan(&generation))
	type acceptance struct {
		record            audit.Record
		generation, token string
	}
	var accepted []acceptance
	worker := auditWorker(t, seat, func(ctx context.Context, record audit.Record) error {
		got := acceptance{record: record}
		if err := r.admin.QueryRow(ctx, `SELECT generation::text,lease_token::text FROM kaname.audit_delivery
			WHERE event_id=$1 AND lease_until>clock_timestamp()`, record.ID).Scan(&got.generation, &got.token); err != nil {
			return err
		}
		accepted = append(accepted, got)
		return nil
	})
	ack := func(ctx context.Context) error {
		moved, err := worker.DeliverOne(ctx)
		if err == nil && !moved {
			return fmt.Errorf("no audit event delivered")
		}
		return err
	}
	checkOriginal := func(sent bool) {
		if sent {
			auditSentCounts(t, r, []string{original}, 1)
			return
		}
		var pending bool
		require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT a.status='pending' AND a.sent_at IS NULL AND a.attempts=0
			AND d.generation::text=$2 AND d.lease_until>clock_timestamp()
			FROM kaname.audit_outbox a JOIN kaname.audit_delivery d ON d.event_id=a.id WHERE a.id=$1`,
			original, generation).Scan(&pending))
		require.True(t, pending, "original lease must remain visible until ACK commits")
	}
	checkRoleOutputDeliveryOrder(t, r, seat, writer, role, ackFirst, "audit_delivery", original, ack, checkOriginal)
	require.Len(t, accepted, 1)
	require.Equal(t, original, accepted[0].record.ID)
	verifyAuditRecord(t, r, accepted[0].record)
	require.Equal(t, generation, accepted[0].generation)
	require.NotEmpty(t, accepted[0].token)

	requireRoleDeliveryOutputsPending(t, r, role)
	require.NoError(t, ack(r.ctx))
	require.Len(t, accepted, 2)
	require.Equal(t, role.audit, accepted[1].record.ID)
	require.Equal(t, "iam.role.created", accepted[1].record.EventType)
	require.Equal(t, generation, accepted[1].generation)
	require.NotEmpty(t, accepted[1].token)
	require.NotEqual(t, accepted[0].token, accepted[1].token)
	auditSentCounts(t, r, []string{original, role.audit}, 2)
	moved, err := worker.DeliverOne(r.ctx)
	require.NoError(t, err)
	require.False(t, moved)
	require.Len(t, accepted, 2)
}

func testRoleReconcileDeliveryOverlap(t *testing.T, r, seat protocolRig, writer *pgxpool.Pool, project, peerRole string, ackFirst bool) {
	t.Helper()
	_, err := r.admin.Exec(r.ctx, `UPDATE kaname.resource_reconcile_outbox SET sent_at=clock_timestamp() WHERE sent_at IS NULL`)
	require.NoError(t, err)
	var original int64
	require.NoError(t, r.admin.QueryRow(r.ctx, `INSERT INTO kaname.resource_reconcile_outbox(object_type,object_id,event_type)
		VALUES('iam.role',$1,$2) RETURNING id`, peerRole, reconcile_outbox.EventUpsert).Scan(&original))

	runner, err := kanamepg.NewResourceDecisionRunner(r.ctx, r.repo, r.bundle, authzguard.NewRelationWriteGate(delegationNativeDoor{r}))
	require.NoError(t, err)
	engine, err := runner.NewObjectReconciler(nil)
	require.NoError(t, err)
	const holder = "gen1-role-output-delivery"
	queue := kanamepg.NewBindingWorkQueue(seat.runtime, holder)
	apply := func(event reconcile_outbox.Event) seed.ReconcileAttempt {
		t.Helper()
		claim, err := queue.ClaimReconcileAttempt(r.ctx, time.Minute)
		require.NoError(t, err)
		require.Equal(t, event, claim.Event)
		require.NotEmpty(t, claim.Token)
		require.False(t, claim.ObjectApplied)
		require.NoError(t, engine.ReconcileObject(seed.WithReconcileAttempt(r.ctx, claim), event.ObjectType, event.ObjectID))
		requireRoleDeliveryReconcileState(t, r, claim, holder, false)
		return claim
	}
	first := apply(reconcile_outbox.Event{ID: original, ObjectType: "iam.role", ObjectID: peerRole, EventType: reconcile_outbox.EventUpsert})
	// Application can change the policy population. Capture the role decision
	// after it commits so the overlap isolates delivery acknowledgement.
	role := newRoleGen1OutputAttempt(t, r, project)
	require.Greater(t, role.reconcile, original)
	ack := func(ctx context.Context, claim seed.ReconcileAttempt) error {
		attempts, err := queue.FinishReconcileAttempt(ctx, claim, nil, false)
		if err == nil && attempts != 0 {
			return fmt.Errorf("successful reconcile counted %d failed attempts", attempts)
		}
		return err
	}
	checkRoleOutputDeliveryOrder(t, r, seat, writer, role, ackFirst, "resource_reconcile_attempt", strconv.FormatInt(original, 10),
		func(ctx context.Context) error { return ack(ctx, first) },
		func(sent bool) { requireRoleDeliveryReconcileState(t, r, first, holder, sent) })
	requireRoleDeliveryOutputsPending(t, r, role)
	second := apply(reconcile_outbox.Event{ID: role.reconcile, ObjectType: "iam.role", ObjectID: role.role, EventType: reconcile_outbox.EventUpsert})
	require.NotEqual(t, first.Token, second.Token)
	require.ErrorIs(t, ack(r.ctx, first), seed.ErrReconcileAttemptLost)
	requireRoleDeliveryReconcileState(t, r, second, holder, false)
	require.NoError(t, ack(r.ctx, second))
	requireRoleDeliveryReconcileState(t, r, first, holder, true)
	requireRoleDeliveryReconcileState(t, r, second, holder, true)
	claim, err := queue.ClaimReconcileAttempt(r.ctx, time.Minute)
	require.NoError(t, err)
	require.Empty(t, claim.Token)
}

func requireRoleDeliveryReconcileState(t *testing.T, r protocolRig, claim seed.ReconcileAttempt, holder string, sent bool) {
	t.Helper()
	var delivered, receipt, hasAttempt bool
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT o.sent_at IS NOT NULL, coalesce(a.applied AND a.token::text=$5
		AND a.holder=$6 AND a.lease_until>clock_timestamp(),false), a.event_id IS NOT NULL
		FROM kaname.resource_reconcile_outbox o LEFT JOIN kaname.resource_reconcile_attempt a ON a.event_id=o.id
		WHERE o.id=$1 AND (o.object_type,o.object_id,o.event_type)=($2,$3,$4) AND o.attempt_count=0`,
		claim.Event.ID, claim.Event.ObjectType, claim.Event.ObjectID, claim.Event.EventType, claim.Token, holder).
		Scan(&delivered, &receipt, &hasAttempt))
	require.Equal(t, sent, delivered)
	require.Equal(t, !sent, receipt)
	require.Equal(t, !sent, hasAttempt)
}

func requireRoleDeliveryOutputsPending(t *testing.T, r protocolRig, role roleGen1OutputAttempt) {
	t.Helper()
	var auditPending, reconcilePending bool
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT
		EXISTS(SELECT FROM kaname.audit_outbox a JOIN kaname.roles r ON r.id=a.event_payload->>'resource_id'
		 JOIN kaname.projects p ON p.id=r.project_id
		 WHERE a.id=$1 AND a.event_type='iam.role.created' AND r.id=$3 AND p.account_id=$4
		   AND a.tenant_account_id IS NOT DISTINCT FROM r.account_id AND a.event_payload->>'actor'='usr_role_test'
		   AND a.status='pending' AND a.sent_at IS NULL AND a.attempts=0),
		EXISTS(SELECT FROM kaname.resource_reconcile_outbox WHERE id=$2 AND object_type='iam.role' AND object_id=$3
		   AND event_type='mirror.upsert' AND sent_at IS NULL AND attempt_count=0)`,
		role.audit, role.reconcile, role.role, r.a).Scan(&auditPending, &reconcilePending))
	require.True(t, auditPending)
	require.True(t, reconcilePending)
}

func checkRoleOutputDeliveryOrder(t *testing.T, r, seat protocolRig, writer *pgxpool.Pool, role roleGen1OutputAttempt,
	ackFirst bool, attemptRelation, sourceID string, ack func(context.Context) error, checkSource func(bool)) {
	t.Helper()
	ctx, cancel := context.WithTimeout(r.ctx, 8*time.Second)
	defer cancel()
	r.ctx = ctx
	write := func() pgx.Tx {
		t.Helper()
		tx := beginRoleGen1Probe(t, ctx, writer)
		out, err := runRoleGen1RowProbe(ctx, tx, r, role.command, role.audit, true, nil)
		require.NoError(t, err)
		require.NotNil(t, out.Outputs.Audit)
		require.NotNil(t, out.Outputs.Reconcile)
		require.Equal(t, role.audit, out.Outputs.Audit.ID)
		require.Equal(t, role.reconcile, out.Outputs.Reconcile.ID)
		return tx
	}
	if ackFirst {
		// Deletion of the leased attempt queues a test-only deferred trigger.
		// Its wait begins inside COMMIT, after the production ACK has written
		// the outbox and checked its lease. No outbox trigger is changed.
		const gate int64 = 6400900781
		var sourceLiteral string
		require.NoError(t, r.admin.QueryRow(ctx, `SELECT quote_literal($1::text)`, sourceID).Scan(&sourceLiteral))
		_, err := r.admin.Exec(ctx, fmt.Sprintf(`
			CREATE FUNCTION role_gen1_probe.hold_delivery_commit() RETURNS trigger LANGUAGE plpgsql
			AS $$ BEGIN PERFORM pg_catalog.pg_advisory_xact_lock(%d); RETURN NULL; END $$;
			CREATE CONSTRAINT TRIGGER hold_delivery_commit AFTER DELETE ON %s
			DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (OLD.event_id::text = %s)
			EXECUTE FUNCTION role_gen1_probe.hold_delivery_commit()`, gate,
			pgx.Identifier{"kaname", attemptRelation}.Sanitize(), sourceLiteral))
		require.NoError(t, err)
		blocker := beginRoleGen1Probe(t, ctx, r.admin)
		_, err = blocker.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, gate)
		require.NoError(t, err)
		var waiter int32
		require.NoError(t, seat.runtime.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&waiter))
		blockerPID := int32(blocker.Conn().PgConn().PID())
		blocked := func(c require.TestingT) {
			var atCommit bool
			require.NoError(c, r.admin.QueryRow(ctx, `SELECT EXISTS(SELECT FROM pg_stat_activity
				WHERE pid=$1 AND lower(query)='commit' AND $2=ANY(pg_blocking_pids(pid)))`, waiter, blockerPID).Scan(&atCommit))
			require.True(c, atCommit, "the real ACK must be waiting at COMMIT")
		}
		result := make(chan error, 1)
		done := make(chan struct{})
		go func() {
			defer close(done)
			result <- ack(ctx)
		}()
		defer func() { cancel(); <-done }()
		require.EventuallyWithT(t, func(c *assert.CollectT) { blocked(c) }, 2*time.Second, 10*time.Millisecond)
		checkSource(false)
		require.NoError(t, write().Commit(ctx))
		requireRoleGen1Outputs(t, r, role, 1, 1, 1)
		blocked(t)
		require.NoError(t, blocker.Commit(ctx))
		require.NoError(t, <-result)
		checkSource(true)
	} else {
		tx := write()
		requireRoleGen1Outputs(t, r, role, 0, 0, 0)
		require.NoError(t, ack(ctx))
		checkSource(true)
		requireRoleGen1Outputs(t, r, role, 0, 0, 0)
		require.NoError(t, tx.Commit(ctx))
		requireRoleGen1Outputs(t, r, role, 1, 1, 1)
	}
	requireRoleGen1OutputKeysReleased(t, r, role)
}
