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
	saapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/service_account"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/authzcascade"
	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/personmarks"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	"github.com/PRO-Robotech/kaname/internal/service"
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

			var release func()
			var observeThenRemoveAuthority func()
			deleteRepo := r.repo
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
					require.Eventually(t, func() bool {
						var expiredWhileWaiting bool
						err := r.admin.QueryRow(r.ctx, `SELECT expires_at<clock_timestamp()
    AND $3::integer=ANY(pg_blocking_pids($2::integer)) FROM kaname.access_bindings WHERE id=$1`,
							carrier, pid, holderPID).Scan(&expiredWhileWaiting)
						return err == nil && expiredWhileWaiting
					}, 10*time.Second, 20*time.Millisecond)
				}
			} else {
				trace := stageBarrier(t, "SELECT kaname.authority_protocol_enter_full_v2")
				config := r.runtime.Config()
				config.ConnConfig.Tracer = trace
				pool, err := pgxpool.NewWithConfig(r.ctx, config)
				require.NoError(t, err)
				t.Cleanup(pool.Close)
				t.Cleanup(trace.releaseStage)
				deleteRepo = kanamepg.New(pool, nil)
				release = trace.releaseStage
				observeThenRemoveAuthority = func() {
					stageWait(t, r, trace.reached)
					stageAssertBeforeEntry(t, r, trace)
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
			world := sevenCRUDPublicWorld{r: r, ctx: r.ctx, actor: string(account.OwnerUserID)}
			require.Equal(t, 1, sevenCRUDCount(t, world, `SELECT count(*) FROM kaname.service_accounts WHERE id=$1`, sa.ID))
			require.Zero(t, sevenCRUDCount(t, world, `SELECT count(*) FROM kaname.audit_outbox WHERE event_type='iam.service_account.deleted' AND event_payload->>'resource_id'=$1`, sa.ID))
			require.Zero(t, sevenCRUDCount(t, world, `SELECT count(*) FROM kaname.resource_reconcile_outbox WHERE object_type='iam.serviceAccount' AND object_id=$1 AND event_type='mirror.delete'`, sa.ID))
			op, err = deleteSA.Execute(declarerCtx(r.ctx, world.actor), sa.ID)
			require.NoError(t, err)
			deleted := awaitOperation(t, r.ctx, ops, op.ID)
			require.Nil(t, deleted.Error, "%v", deleted.Error)
			require.Zero(t, sevenCRUDCount(t, world, `SELECT count(*) FROM kaname.service_accounts WHERE id=$1`, sa.ID))
			sevenCRUDCommitted(t, world, "iam.service_account.deleted", "iam_service_account", "iam.serviceAccount", string(sa.ID))
		})
	}
}
