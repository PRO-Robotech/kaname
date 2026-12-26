// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"log/slog"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/operations"
	bindingapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/PRO-Robotech/kaname/internal/authzcascade"
	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/domain"
	ab "github.com/PRO-Robotech/kaname/internal/repo/kaname/access_binding"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/personmarks"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	"github.com/PRO-Robotech/kaname/internal/service"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
)

func TestBindingRejectionLocksetCancelAcrossAudit(t *testing.T) {
	for _, tc := range []struct {
		name   string
		revoke bool
	}{
		{name: "retry"},
		{name: "revoke", revoke: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := writerProtocolRig(t)
			target := seedBindingPublicationTarget(t, r, r.a, "rejection_cancel", "project")
			engine := bindingStageEngine(t, r, nil)
			var owner string
			if tc.revoke {
				owner = bindingPublicOwner(t, r)
				// The fixture creates the binding outside public Create. Publish the
				// same parent pointer and a real delete method for the account owner.
				parent, ok := bindingRow(t, r, target.binding).StructuralParent()
				require.True(t, ok)
				w, err := lifecycleOwner(r).Writer(r.ctx)
				require.NoError(t, err)
				defer policyFixtureRollback(w)
				require.NoError(t, w.EmitFGARelationWrite(r.ctx, []service.RelationTuple{{User: parent.User, Relation: parent.Relation, Object: parent.Object}}))
				require.NoError(t, w.Commit(r.ctx))
				method := scopedGroupLifecycleBinding(t, r, domain.ScopeAnchor{Type: "project", ID: string(target.project)},
					owner, "rejection_cancel_revoke", domain.Rule{
						Module: "iam", Resources: []string{"accessBinding"}, ResourceNames: []string{string(target.binding)}, Verbs: []string{"delete"},
					})
				require.NoError(t, engine.SweepBinding(r.ctx, method))
				require.True(t, ledgerHasTuple(t, r.ctx, r.runtime, method, "user:"+owner, "v_delete", "iam_access_binding:"+string(target.binding)))
			}
			// Commit the ordinary grant before adding a new out-of-scope match.
			require.NoError(t, engine.SweepBinding(r.ctx, target.binding))
			foreign := seedProject(t, r.ctx, lifecycleOwner(r), domain.AccountID(r.b), "foreign-rejection-cancel")
			require.NoError(t, lifecycleOwner(r).ActivateAuthorityBundle(r.ctx, r.bundle))
			r = bindingFunctionalRequestRig(t, r, context.WithoutCancel(r.ctx))

			plans, err := authzmodel.New(r.bundle.ModelSource())
			require.NoError(t, err)
			primary := kanamepg.NewPrimaryAccountDecisions(r.runtime, plans)
			checkAccess := func(project domain.ProjectID, want bool) {
				t.Helper()
				allowed, err := primary.Check(r.ctx, "user:"+target.user, "v_get", "project:"+string(project))
				require.NoError(t, err)
				require.Equal(t, want, allowed, project)
			}
			checkNoRejections := func() {
				t.Helper()
				members, audits := bindingRejectionEffects(t, r, target.binding)
				require.Empty(t, members)
				require.Empty(t, audits)
			}
			checkAccess(target.project, true)
			checkAccess(foreign.ID, false)
			checkNoRejections()

			// Stop the audit INSERT before it writes a row. The same backend
			// must already see the REJECTED row from the first INSERT.
			_, err = r.admin.Exec(r.ctx, `CREATE FUNCTION kaname.test_binding_rejection_audit_barrier() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    IF NOT EXISTS(SELECT FROM ONLY kaname.access_binding_target_members m
       WHERE m.binding_id=NEW.event_payload->>'binding_id' AND m.object_type=NEW.event_payload->>'object_type'
         AND m.object_id=NEW.event_payload->>'object_id' AND m.verification_status='REJECTED') THEN
        RAISE EXCEPTION 'audit reached before its rejected member';
    END IF;
    PERFORM pg_advisory_xact_lock(-20261226,hashtext(NEW.event_payload->>'binding_id'));
    RETURN NEW;
END $$;
CREATE TRIGGER test_binding_rejection_audit_barrier BEFORE INSERT ON kaname.audit_outbox FOR EACH ROW
WHEN (NEW.event_type='iam.access_binding.containment_rejected')
EXECUTE FUNCTION kaname.test_binding_rejection_audit_barrier();`)
			require.NoError(t, err)
			barrier, err := r.admin.Begin(r.ctx)
			require.NoError(t, err)
			lifecycleRollback(t, barrier)
			_, err = barrier.Exec(r.ctx, `SELECT pg_advisory_xact_lock(-20261226,hashtext($1))`, target.binding)
			require.NoError(t, err)
			barrierPID := barrier.Conn().PgConn().PID()

			queue := kanamepg.NewBindingWorkQueue(r.runtime, "rejection-cancel")
			require.NoError(t, queue.RequestBinding(r.ctx, target.binding, 1))
			claim, err := queue.ClaimBinding(r.ctx, time.Minute)
			require.NoError(t, err)
			require.Equal(t, target.binding, claim.ID)
			require.Positive(t, claim.Generation)
			checkReceipt := func(want bool) {
				t.Helper()
				var recorded, converged bool
				require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT
    coalesce(bool_or(applied_generation=$2 OR completed>=$2),false),
    coalesce(bool_or(applied_generation=$2 AND applied_result='converged'),false)
    FROM kaname.binding_reconcile_work WHERE binding_id=$1`, claim.ID, claim.Generation).Scan(&recorded, &converged))
				require.Equal(t, want, recorded, "receipt or completion for generation %d", claim.Generation)
				require.Equal(t, want, converged, "successful receipt for generation %d", claim.Generation)
			}

			cfg := r.runtime.Config()
			cfg.MaxConns = 1
			pool, err := pgxpool.NewWithConfig(r.ctx, cfg)
			require.NoError(t, err)
			t.Cleanup(pool.Close)
			sweepRig := r
			sweepRig.runtime, sweepRig.repo = pool, kanamepg.New(pool, nil)
			sweep := bindingStageEngine(t, sweepRig, nil)
			ctx, cancel := context.WithCancel(seed.WithBindingClaim(r.ctx, claim))
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- sweep.SweepBinding(ctx, target.binding) }()

			var sweepPID uint32
			require.Eventually(t, func() bool {
				return r.admin.QueryRow(r.ctx, `SELECT pid FROM pg_stat_activity
    WHERE datname=current_database() AND wait_event_type='Lock' AND $1::integer=ANY(pg_blocking_pids(pid))
      AND position('FROM kaname.authority_binding_stage_apply_rejections_v2(' in query)>0`, barrierPID).Scan(&sweepPID) == nil
			}, 5*time.Second, 10*time.Millisecond, "v2 must reach its audit INSERT with REJECTED already written")

			var revokeOp *operations.Operation
			var ops operations.Repo
			if tc.revoke {
				native := authzcascade.WrapAdmitted(relverdict.NewPreparedAsker(r.runtime, plans), personmarks.New(r.runtime))
				ops = operations.NewRepo(r.runtime, "kaname")
				revoke := bindingapp.NewRevokeAccessBindingUseCase(r.repo, ops).
					WithRelationStore(native, slog.Default()).WithBindingWithdrawal(withdrawalParticipant(t, r, nil))
				revokeOp, err = revoke.Execute(declarerCtx(r.ctx, owner), target.binding)
				require.NoError(t, err)
				require.Eventually(t, func() bool {
					var blocked bool
					err := r.admin.QueryRow(r.ctx, `SELECT EXISTS(SELECT FROM pg_stat_activity
    WHERE datname=current_database() AND wait_event_type='Lock' AND $1::integer=ANY(pg_blocking_pids(pid)))`, sweepPID).Scan(&blocked)
					return err == nil && blocked
				}, 5*time.Second, 10*time.Millisecond, "the revocation must wait for the sweep's transaction")
			}

			checkNoRejections()
			checkReceipt(false)
			checkAccess(target.project, true)
			cancel()
			select {
			case err := <-done:
				require.ErrorIs(t, err, context.Canceled)
			case <-r.ctx.Done():
				t.Fatal(r.ctx.Err())
			}
			authorityWaitReleased(t, pool)
			require.Eventually(t, func() bool {
				var closed bool
				err := r.admin.QueryRow(r.ctx, `SELECT NOT EXISTS(SELECT FROM pg_stat_activity WHERE pid=$1)`, sweepPID).Scan(&closed)
				return err == nil && closed
			}, 2*time.Second, 10*time.Millisecond, "the cancelled backend must leave PostgreSQL")
			require.NoError(t, pool.Ping(r.ctx))
			require.NoError(t, barrier.Rollback(r.ctx))
			checkNoRejections()
			checkReceipt(false)

			if tc.revoke {
				require.Nil(t, awaitOperation(t, r.ctx, ops, revokeOp.ID).Error)
				require.Equal(t, domain.AccessBindingStatusRevoked, bindingRow(t, r, target.binding).Status)
				require.NoError(t, sweep.SweepBinding(seed.WithBindingClaim(r.ctx, claim), target.binding))
				checkAccess(target.project, false)
				checkAccess(foreign.ID, false)
				checkNoRejections()
				checkReceipt(false)
				var audits int
				require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT count(*) FROM kaname.audit_outbox
    WHERE event_type=$2 AND event_payload->>'binding_id'=$1 AND event_payload->>'actor'=$3`,
					target.binding, ab.AuditEventTypeRevoked, owner).Scan(&audits))
				require.Equal(t, 1, audits)
				return
			}

			checkAccess(target.project, true)
			require.NoError(t, sweep.SweepBinding(seed.WithBindingClaim(r.ctx, claim), target.binding))
			checkReceipt(true)
			acked, err := queue.FinishBinding(r.ctx, claim, seed.BindingConvergeOutcomeConverged)
			require.NoError(t, err)
			require.True(t, acked)
			members, audits := bindingRejectionEffects(t, r, target.binding)
			require.Len(t, members, 1)
			require.Len(t, audits, 1)
			require.Equal(t, string(foreign.ID), members[0].Key[3])
			require.Equal(t, string(foreign.ID), audits[0].Payload["object_id"])
			require.Equal(t, r.a, audits[0].Tenant)
			require.NoError(t, sweep.SweepBinding(r.ctx, target.binding))
			again, repeated := bindingRejectionEffects(t, r, target.binding)
			require.ElementsMatch(t, members, again)
			require.ElementsMatch(t, audits, repeated)
			checkAccess(target.project, true)
			checkAccess(foreign.ID, false)
		})
	}
}
