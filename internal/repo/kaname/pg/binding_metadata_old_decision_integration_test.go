// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"log/slog"
	"strings"
	"testing"
	"time"

	bindingreconcile "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding/reconcile"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/multitracer"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
)

func TestBindingProtectedUpdateRejectsIncompleteOldBeforeReservation(t *testing.T) {
	for _, profile := range []string{"full", "enrolled_gen1"} {
		t.Run(profile, func(t *testing.T) {
			r, owner := writerProtocolRigBeforePreparation(t)
			base := context.WithoutCancel(r.ctx)
			targets, actor, affected, independent, recipient := seedBindingOldDecision(t, r, owner, 3)
			missingLedger, missingMember, mismatchedMember := targets[0], targets[1], targets[2]

			removeBindingOldLedger(t, r, affected, missingLedger)
			removeBindingOldLedger(t, r, independent, missingLedger)
			removeBindingOldLedger(t, r, affected, missingMember)
			tag, err := r.admin.Exec(r.ctx, `DELETE FROM ONLY kaname.access_binding_target_members
 WHERE binding_id=$1 AND object_type='iam.accessBinding' AND object_id=$2`, independent, missingMember)
			require.NoError(t, err)
			require.Positive(t, tag.RowsAffected())
			require.True(t, ledgerHasTuple(t, r.ctx, r.admin, independent, "user:"+recipient, "v_get", "iam_access_binding:"+string(missingMember)))
			// An ordinary metadata change can leave asynchronous member data
			// behind. Keep the real ACTIVE member and folded fact held by OLD.
			_, err = r.admin.Exec(r.ctx, `UPDATE ONLY kaname.access_bindings
 SET labels='{"selected":"no"}'::jsonb WHERE id=$1`, mismatchedMember)
			require.NoError(t, err)
			for _, target := range targets {
				requireBindingOldRows(t, r, affected, target, recipient)
			}
			r = bindingFunctionalRequestRig(t, r, base)
			run := openBindingOldDecision(t, r, owner, profile)
			for _, tc := range []struct {
				name, next, message string
				target              domain.AccessBindingID
			}{
				{"missing ledger", "no", "binding retention OLD fact lacks held ledger or independent holder", missingLedger},
				{"missing independent member", "no", "binding retention OLD fact lacks held ledger or independent holder", missingMember},
				{"active member outside canonical OLD", "yes", "binding retention OLD active member lacks canonical proof", mismatchedMember},
			} {
				t.Run(tc.name, func(t *testing.T) {
					r := bindingFunctionalRequestRig(t, r, base)
					before := bindingOldDurableState(t, r, tc.target)
					sequences := bindingOldSequences(t, r)
					err := run(r.ctx, actor, bindingOldPatch(tc.target, tc.next))
					var denied *pgconn.PgError
					require.ErrorAs(t, err, &denied)
					require.Equal(t, "42501", denied.Code)
					require.Equal(t, tc.message, denied.Message)
					require.Equal(t, sequences, bindingOldSequences(t, r))
					require.JSONEq(t, before, bindingOldDurableState(t, r, tc.target))
				})
			}
		})
	}
}

func TestBindingProtectedUpdateIndependentOldHolderAtFinalClock(t *testing.T) {
	for _, expiresDuringDecision := range []bool{false, true} {
		name := "live at final decision"
		if expiresDuringDecision {
			name = "expires before final decision"
		}
		t.Run(name, func(t *testing.T) {
			r, owner := writerProtocolRigBeforePreparation(t)
			base := context.WithoutCancel(r.ctx)
			targets, actor, affected, independent, recipient := seedBindingOldDecision(t, r, owner, 1)
			target := targets[0]
			removeBindingOldLedger(t, r, affected, target)
			requireBindingOldRows(t, r, affected, target, recipient)
			require.True(t, ledgerHasTuple(t, r.ctx, r.admin, independent, "user:"+recipient, "v_get", "iam_access_binding:"+string(target)))

			r = bindingFunctionalRequestRig(t, r, base)
			trace := &bindingOldClockDelay{admin: r.admin}
			if expiresDuringDecision {
				require.NoError(t, r.admin.QueryRow(r.ctx, `UPDATE ONLY kaname.access_bindings
 SET expires_at=clock_timestamp()+interval '20 seconds' WHERE id=$1 RETURNING expires_at`, independent).Scan(&trace.expires))
			}
			cfg := r.runtime.Config()
			if cfg.ConnConfig.Tracer == nil {
				cfg.ConnConfig.Tracer = trace
			} else {
				cfg.ConnConfig.Tracer = multitracer.New(cfg.ConnConfig.Tracer, trace)
			}
			pool, err := pgxpool.NewWithConfig(r.ctx, cfg)
			require.NoError(t, err)
			t.Cleanup(pool.Close)
			r.runtime, r.repo = pool, kanamepg.New(pool, nil)
			run := openBindingOldDecision(t, r, owner, "full")
			before := bindingOldDurableState(t, r, target)

			err = run(r.ctx, actor, bindingOldPatch(target, "no"))
			require.True(t, trace.reserved, "the entry must have accepted the held OLD proof and reserved its journal")
			require.NoError(t, trace.waitErr)
			if !expiresDuringDecision {
				require.NoError(t, err)
				require.Equal(t, domain.Labels{"managed": "yes"}, bindingRow(t, r, target).AccessLabels)
				requireManagedBindingRead(t, r, "user:"+recipient, target)
				return
			}
			require.True(t, trace.reservedAt.Before(trace.expires), "the independent holder must still be live after reserve")
			var denied *pgconn.PgError
			require.ErrorAs(t, err, &denied)
			require.Equal(t, "42501", denied.Code)
			require.Equal(t, "binding_retention_old_final", denied.ConstraintName)
			// PostgreSQL sequences can have gaps after a successful reserve.
			// The failed decision must roll back every durable application effect.
			require.JSONEq(t, before, bindingOldDurableState(t, r, target))
		})
	}
}

func TestBindingGen1ProtectedUpdateKeepsReconcileAckAvailableDuringSequenceWait(t *testing.T) {
	r, owner := writerProtocolRigBeforePreparation(t)
	base := context.WithoutCancel(r.ctx)
	targets, actor, _, _, _ := seedBindingOldDecision(t, r, owner, 1)
	target := targets[0]
	var eventID int64
	require.NoError(t, r.admin.QueryRow(r.ctx, `INSERT INTO kaname.resource_reconcile_outbox (object_type,object_id,event_type)
 VALUES('iam.accessBinding',$1,'mirror.upsert') RETURNING id`, target).Scan(&eventID))
	r = bindingFunctionalRequestRig(t, r, base)
	run := openBindingOldDecision(t, r, owner, "enrolled_gen1")
	r = bindingFunctionalRequestRig(t, r, base)

	blocker, err := r.admin.Begin(r.ctx)
	require.NoError(t, err)
	lifecycleRollback(t, blocker)
	_, err = blocker.Exec(r.ctx, `ALTER SEQUENCE kaname.subject_change_outbox_id_seq CACHE 1`)
	require.NoError(t, err)
	blockerPID := blocker.Conn().PgConn().PID()
	ctx, cancel := context.WithCancel(r.ctx)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- run(ctx, actor, bindingOldPatch(target, "no")) }()

	// The backend is waiting for the second sequence lock. The ordinary
	// reconcile worker must still be able to commit an acknowledgement.
	require.Eventually(t, func() bool {
		var waiting bool
		err := r.admin.QueryRow(r.ctx, `SELECT EXISTS(SELECT FROM pg_catalog.pg_locks l
 WHERE l.locktype='relation' AND l.relation='kaname.subject_change_outbox_id_seq'::regclass
   AND l.mode='RowExclusiveLock' AND NOT l.granted AND $1::integer=ANY(pg_blocking_pids(l.pid)))`,
			blockerPID).Scan(&waiting)
		return err == nil && waiting
	}, 5*time.Second, 10*time.Millisecond, "protected UPDATE must reach the exact sequence wait")
	worker := kanamepg.NewReconcileAdapter(r.runtime, rolePolicyCatalog(t, r))
	ackCtx, cancelAck := context.WithTimeout(r.ctx, 2*time.Second)
	defer cancelAck()
	require.NoError(t, worker.MarkReconcileEventSent(ackCtx, eventID))
	var acknowledged bool
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT sent_at IS NOT NULL FROM ONLY kaname.resource_reconcile_outbox
 WHERE id=$1`, eventID).Scan(&acknowledged))
	require.True(t, acknowledged)

	require.NoError(t, blocker.Rollback(r.ctx))
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-ctx.Done():
		require.NoError(t, ctx.Err())
	}
	require.Equal(t, domain.Labels{"managed": "yes"}, bindingRow(t, r, target).AccessLabels)
	var reservedEvents int
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT count(*) FROM ONLY kaname.resource_reconcile_outbox
 WHERE id>$1 AND object_type='iam.accessBinding' AND object_id=$2 AND event_type='mirror.upsert'`,
		eventID, target).Scan(&reservedEvents))
	require.Equal(t, 1, reservedEvents)
}

func seedBindingOldDecision(t *testing.T, r protocolRig, owner *kanamepg.Repository, count int) ([]domain.AccessBindingID, domain.Subject, domain.AccessBindingID, domain.AccessBindingID, string) {
	t.Helper()
	actorID := groupCreationOwner(t, r, owner)
	targets := make([]domain.AccessBindingID, 0, count)
	for range count {
		id := stageBinding(t, r, r.a, false)
		_, err := r.admin.Exec(r.ctx, `UPDATE ONLY kaname.access_bindings SET labels='{"selected":"yes"}'::jsonb WHERE id=$1`, id)
		require.NoError(t, err)
		targets = append(targets, id)
	}
	seedBindingUpdateMethod(t, r, actorID, targets...)
	def, err := owner.AddAccessLabelValues(r.ctx, kanamepg.AccessLabelDeclaration{
		Account: r.a, Module: "iam", Resource: "accessBinding", Key: "managed", Values: []string{"yes"},
	})
	require.NoError(t, err)
	seedMetadataActualApplySource(t, r, actorID, def.ID)
	recipient := seedMemberUser(t, r.ctx, r.admin, r.a, "binding-old-independent-reader")
	_, err = r.admin.Exec(r.ctx, `UPDATE ONLY kaname.users SET email_verified_at=clock_timestamp() WHERE id=$1`, recipient)
	require.NoError(t, err)
	affected := groupLifecycleBinding(t, r, r.a, recipient, "binding_old_affected", domain.Rule{
		Module: "iam", Resources: []string{"accessBinding"}, Verbs: []string{"get"},
		MatchLabels: map[string]string{"selected": "yes"},
	})
	names := make([]string, 0, len(targets))
	for _, target := range targets {
		names = append(names, string(target))
	}
	independent := groupLifecycleBinding(t, r, r.a, recipient, "binding_old_independent", domain.Rule{
		Module: "iam", Resources: []string{"accessBinding"}, ResourceNames: names, Verbs: []string{"get"},
	})
	source := rolePolicyCatalog(t, r)
	engine := bindingreconcile.New(kanamepg.NewReconcileAdapter(r.admin, source), slog.Default(), source)
	for _, carrier := range []domain.AccessBindingID{affected, independent} {
		require.NoError(t, engine.ReconcileBinding(r.ctx, carrier))
		for _, target := range targets {
			object := "iam_access_binding:" + string(target)
			for _, relation := range []string{"viewer", "v_get"} {
				require.True(t, ledgerHasTuple(t, r.ctx, r.admin, carrier, "user:"+recipient, relation, object),
					"the ordinary binding projection must emit %s", relation)
			}
		}
	}
	return targets, domain.Subject{Type: domain.SubjectTypeUser, ID: domain.SubjectID(actorID)}, affected, independent, recipient
}

func removeBindingOldLedger(t *testing.T, r protocolRig, carrier, target domain.AccessBindingID) {
	t.Helper()
	tag, err := r.admin.Exec(r.ctx, `DELETE FROM ONLY kaname.access_binding_emitted_tuples
 WHERE binding_id=$1 AND member_object_type='iam.accessBinding' AND member_object_id=$2`, carrier, target)
	require.NoError(t, err)
	require.Positive(t, tag.RowsAffected())
}

func requireBindingOldRows(t *testing.T, r protocolRig, carrier, target domain.AccessBindingID, recipient string) {
	t.Helper()
	// The journal folds the access tier. The exact verb is derived from the
	// binding ledger and is not written to relation_fact by this producer.
	var active, fact bool
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT
 EXISTS(SELECT FROM ONLY kaname.access_binding_target_members WHERE binding_id=$1
  AND object_type='iam.accessBinding' AND object_id=$2 AND verification_status='ACTIVE'),
 EXISTS(SELECT FROM ONLY kaname.relation_fact WHERE object_type='iam_access_binding'
  AND object_id=$2 AND relation='viewer' AND subject=$3)`, carrier, target, "user:"+recipient).Scan(&active, &fact))
	require.True(t, active, "the exact OLD member must remain ACTIVE")
	require.True(t, fact, "the OLD access tier must already be folded")
}

func bindingOldPatch(target domain.AccessBindingID, next string) kaname.BindingMetadataDecision {
	return kaname.BindingMetadataDecision{
		ID: target, ApplyLabels: true, Labels: domain.Labels{"selected": domain.LabelVal(next)},
		ApplyAccessLabels: true, AccessLabels: domain.Labels{"managed": "yes"},
	}
}

func openBindingOldDecision(t *testing.T, r protocolRig, owner *kanamepg.Repository, profile string) func(context.Context, domain.Subject, kaname.BindingMetadataDecision) error {
	t.Helper()
	if profile == "enrolled_gen1" {
		pool, _, _ := roleActorFiniteLogin(t, r)
		tx, err := r.admin.Begin(r.ctx)
		require.NoError(t, err)
		lifecycleRollback(t, tx)
		_, err = tx.Exec(r.ctx, `SELECT kaname.authority_protocol_drain()`)
		require.NoError(t, err)
		_, err = tx.Exec(r.ctx, `SELECT kaname.authority_binding_gen1_metadata_install_v1()`)
		require.NoError(t, err)
		require.NoError(t, tx.Commit(r.ctx))
		require.NoError(t, owner.PrepareAuthorityBundle(r.ctx, r.bundle))
		writer, err := kanamepg.NewEnrolledBindingMetadataWriter(r.ctx, r.repo, kanamepg.New(pool, nil), r.bundle)
		require.NoError(t, err)
		require.NoError(t, owner.ActivateAuthorityBundle(r.ctx, r.bundle))
		return func(ctx context.Context, actor domain.Subject, in kaname.BindingMetadataDecision) error {
			_, _, err := writer.UpdateBindingMetadata(ctx, actor, in)
			return err
		}
	}
	require.NoError(t, owner.PrepareAuthorityBundle(r.ctx, r.bundle))
	repo, contract := fullContractActivate(t, r)
	writers, err := kanamepg.NewGrantPolicyWriters(r.ctx, repo, r.bundle)
	require.NoError(t, err)
	return func(ctx context.Context, actor domain.Subject, in kaname.BindingMetadataDecision) error {
		return writers.RunBindingMetadataDecision(contract.Context(ctx), actor, in,
			func(ctx context.Context, w kaname.SemanticAuthorityWriter, _ domain.AccessBinding, _ domain.Role) error {
				port, ok := w.AccessBindingsW().(kaname.ProtectedBindingMetadataWriter)
				if !ok {
					return kaname.ErrSourceUnconfirmed
				}
				if _, err := port.UpdateProtectedBindingMetadata(ctx, in); err != nil {
					return err
				}
				return w.EmitReconcileEvent(ctx, shared.ReconcileEventUpsert, "iam.accessBinding", string(in.ID))
			})
	}
}

type bindingOldClockQuery struct{}

type bindingOldClockDelay struct {
	admin      *pgxpool.Pool
	expires    time.Time
	reserved   bool
	reservedAt time.Time
	waitErr    error
}

func (*bindingOldClockDelay) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	if strings.HasPrefix(data.SQL, "SELECT kaname.authority_binding_update_labels_reserve_v1(") {
		return context.WithValue(ctx, bindingOldClockQuery{}, true)
	}
	return ctx
}

func (delay *bindingOldClockDelay) TraceQueryEnd(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryEndData) {
	if ctx.Value(bindingOldClockQuery{}) != true || data.Err != nil {
		return
	}
	delay.reserved = true
	if !delay.expires.IsZero() {
		delay.waitErr = delay.admin.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&delay.reservedAt)
		if delay.waitErr == nil {
			_, delay.waitErr = delay.admin.Exec(ctx, `SELECT pg_sleep_until($1::timestamptz)`, delay.expires)
		}
	}
}

func bindingOldDurableState(t *testing.T, r protocolRig, target domain.AccessBindingID) string {
	t.Helper()
	var snapshot string
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT jsonb_build_array(
 (SELECT to_jsonb(b) FROM ONLY kaname.access_bindings b WHERE id=$1),
 (SELECT jsonb_agg(to_jsonb(m) ORDER BY m.binding_id,m.role_id,m.rule_fp) FROM ONLY kaname.access_binding_target_members m
  WHERE m.object_type='iam.accessBinding' AND m.object_id=$1),
 (SELECT jsonb_agg(to_jsonb(e) ORDER BY e.binding_id,e.fga_user,e.relation,e.object) FROM ONLY kaname.access_binding_emitted_tuples e
  WHERE e.member_object_type='iam.accessBinding' AND e.member_object_id=$1),
 (SELECT jsonb_agg(to_jsonb(f) ORDER BY f.relation,f.subject) FROM ONLY kaname.relation_fact f
  WHERE f.object_type='iam_access_binding' AND f.object_id=$1),
 (SELECT count(*) FROM ONLY kaname.authority_access_label_dirty_root),
 (SELECT count(*) FROM ONLY kaname.authority_access_label_dirty_fact),
 (SELECT count(*) FROM ONLY kaname.audit_outbox),
 (SELECT count(*) FROM ONLY kaname.resource_journal),
 (SELECT count(*) FROM ONLY kaname.resource_reconcile_outbox),
 (SELECT count(*) FROM ONLY kaname.subject_change_outbox),
 (SELECT count(*) FROM ONLY kaname.fga_outbox))::text`, target).Scan(&snapshot))
	return snapshot
}

func bindingOldSequences(t *testing.T, r protocolRig) string {
	t.Helper()
	var snapshot string
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT jsonb_build_array(
 (SELECT jsonb_build_array(last_value,is_called) FROM kaname.resource_reconcile_outbox_id_seq),
 (SELECT jsonb_build_array(last_value,is_called) FROM kaname.subject_change_outbox_id_seq),
 (SELECT jsonb_build_array(last_value,is_called) FROM kaname.resource_journal_sequence_no_seq),
 (SELECT jsonb_build_array(last_value,is_called) FROM kaname.fga_outbox_id_seq))::text`).Scan(&snapshot))
	return snapshot
}
