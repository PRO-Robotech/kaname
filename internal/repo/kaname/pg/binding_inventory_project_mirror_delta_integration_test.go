// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/registration"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/service"
	"github.com/stretchr/testify/require"
)

func TestBindingRegistrationDeltaKeepsProjectMirrorIndependent(t *testing.T) {
	var binding domain.AccessBindingID
	var user string
	network := ids.NewID("net")
	world, seat, _ := personalBootstrapTestRig(t, "active", false, func(r protocolRig, owner *kanamepg.Repository) {
		user = seedMemberUser(t, r.ctx, r.admin, r.a, "project-mirror-delta-user")
		_, err := r.admin.Exec(r.ctx, `UPDATE kaname.users SET email_verified_at=clock_timestamp() WHERE id=$1`, user)
		require.NoError(t, err)
		project := seedProject(t, r.ctx, owner, domain.AccountID(r.a), "project-mirror-delta")
		binding = scopedGroupLifecycleBinding(t, r, domain.ScopeAnchor{Type: "project", ID: string(project.ID)}, user,
			"project_mirror_delta", domain.Rule{Module: "vpc", Resources: []string{"network"}, Verbs: []string{"get"}})
		tag, err := r.admin.Exec(r.ctx, `UPDATE kaname.access_bindings SET target='{"allInScope":true}'::jsonb,target_digest='all' WHERE id=$1`, binding)
		require.NoError(t, err)
		require.EqualValues(t, 1, tag.RowsAffected())
		tx, err := r.admin.Begin(r.ctx)
		require.NoError(t, err)
		defer mirrorLocalityRollback(t, tx)
		inserted, _, err := kanamepg.NewResourceMirrorEmitter().UpsertTx(r.ctx, tx, service.ResourceMirrorRow{
			ObjectType: "vpc.network", ObjectID: network, ParentProjectID: string(project.ID), ParentAccountID: r.a,
			ParentChain: []string{"project:" + string(project.ID), "account:" + r.a},
		})
		require.NoError(t, err)
		require.True(t, inserted)
		require.NoError(t, tx.Commit(r.ctx))
	})
	r := bindingFunctionalRequestRig(t, world.r, context.WithoutCancel(world.r.ctx))
	store := &personalBootstrapRegistrationObserver{regStore: regStore{inner: personalBootstrapRegistrationStore(t, r, seat)}}
	registrar, _, _ := admissionRegistrar(t, r, store)
	queue := kanamepg.NewBindingWorkQueue(r.runtime, "project-mirror-registration-delta")
	require.NoError(t, queue.RequestBinding(r.ctx, binding, 1))
	claim, err := queue.ClaimBinding(r.ctx, time.Minute)
	require.NoError(t, err)
	require.Equal(t, binding, claim.ID)
	trace, resume := pauseBindingDeltaSweep(t, r, claim)
	register := func(email string) {
		t.Helper()
		out, err := registrar.Execute(r.ctx, registration.Input{Email: email, Password: "correct-horse-battery-staple-9"})
		require.NoError(t, store.err)
		require.NoError(t, err)
		require.False(t, out.Invited)
	}
	register("delta-project-mirror-fresh@example.invalid")
	resume()
	require.EqualValues(t, 1, trace.censuses.Load())
	require.EqualValues(t, 1, trace.rebases.Load())
	require.Zero(t, trace.refusedRebases.Load())
	require.True(t, ledgerHasTuple(t, r.ctx, r.runtime, binding, "user:"+user, "v_get", "vpc_network:"+network))
	var requested, applied int64
	require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT requested,applied_generation FROM kaname.binding_reconcile_work WHERE binding_id=$1`, binding).Scan(&requested, &applied))
	require.Equal(t, claim.Generation, applied)
	require.Equal(t, claim.Generation+1, requested)
	ack, err := queue.FinishBinding(r.ctx, claim, seed.BindingConvergeOutcomeConverged)
	require.NoError(t, err)
	require.True(t, ack)
	follow, err := claimDeltaTarget(t, r, queue, binding, time.Minute)
	require.NoError(t, err)
	require.Equal(t, binding, follow.ID)
	require.Equal(t, claim.Generation+1, follow.Generation)
	trace, resume = pauseBindingDeltaSweep(t, r, follow)
	var before int64
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT revision FROM kaname.authority_binding_epoch WHERE scope=''`).Scan(&before))
	register("delta-project-mirror-overlap@example.invalid")
	// Only in this owner fixture, make a genuine registration interval
	// claim a key used by the old positive mirror member.
	tag, err := r.admin.Exec(r.ctx, `UPDATE kaname_reconcile.binding_registration_delta SET keys[5]=$2 WHERE previous_revision=$1`, before, network)
	require.NoError(t, err)
	require.EqualValues(t, 1, tag.RowsAffected())
	resume()
	require.EqualValues(t, 2, trace.censuses.Load())
	require.EqualValues(t, 1, trace.refusedRebases.Load())
	require.EqualValues(t, 1, trace.prepares.Load(), "only a fresh verified mirror census may apply")
	require.True(t, ledgerHasTuple(t, r.ctx, r.runtime, binding, "user:"+user, "v_get", "vpc_network:"+network))
}
