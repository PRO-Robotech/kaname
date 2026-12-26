// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/registration"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/stretchr/testify/require"
)

type bindingPublicationTarget struct {
	binding domain.AccessBindingID
	project domain.ProjectID
	user    string
}

func seedBindingPublicationTarget(t *testing.T, r protocolRig, account, name string, resources ...string) bindingPublicationTarget {
	t.Helper()
	user := seedMemberUser(t, r.ctx, r.admin, account, "publication-delta-"+strings.ReplaceAll(name, "_", "-"))
	_, err := r.admin.Exec(r.ctx, `UPDATE kaname.users SET email_verified_at=clock_timestamp() WHERE id=$1`, user)
	require.NoError(t, err)
	project := seedProject(t, r.ctx, lifecycleOwner(r), domain.AccountID(account), "publication-delta-"+strings.ReplaceAll(name, "_", "-"))
	id := scopedGroupLifecycleBinding(t, r, domain.ScopeAnchor{Type: "project", ID: string(project.ID)},
		user, "publication_delta_"+name, domain.Rule{Module: "iam", Resources: resources, Verbs: []string{"get"}})
	_, err = r.admin.Exec(r.ctx, `UPDATE kaname.access_bindings SET target='{"allInScope":true}'::jsonb,target_digest='all' WHERE id=$1`, id)
	require.NoError(t, err)
	return bindingPublicationTarget{binding: id, project: project.ID, user: user}
}

func TestBindingPublicationDeltaKeepsIndependentProjectCensuses(t *testing.T) {
	r := writerProtocolRig(t)
	first := seedBindingPublicationTarget(t, r, r.a, "first", "project")
	second := seedBindingPublicationTarget(t, r, r.b, "second", "project")
	require.NoError(t, lifecycleOwner(r).ActivateAuthorityBundle(r.ctx, r.bundle))
	r = bindingFunctionalRequestRig(t, r, context.WithoutCancel(r.ctx))

	queue := kanamepg.NewBindingWorkQueue(r.runtime, "independent-publications")
	require.NoError(t, queue.RequestBinding(r.ctx, first.binding, 1))
	claim, err := queue.ClaimBinding(r.ctx, time.Minute)
	require.NoError(t, err)
	require.Equal(t, first.binding, claim.ID)
	trace, resume := pauseBindingDeltaSweep(t, r, claim)
	var before, after int64
	const epochSum = `SELECT (kaname.authority_binding_epoch_read(NULL::text[])->>'$sum')::bigint`
	require.NoError(t, r.runtime.QueryRow(r.ctx, epochSum).Scan(&before))
	require.NoError(t, bindingStageEngine(t, r, nil).SweepBinding(r.ctx, second.binding))
	require.NoError(t, r.runtime.QueryRow(r.ctx, epochSum).Scan(&after))
	require.Greater(t, after, before, "the other signed publication really advanced the existing epoch")
	resume()
	require.EqualValues(t, 1, trace.censuses.Load(), "publication by another binding must not discard the owner-verified census")
	require.EqualValues(t, 1, trace.prepares.Load())
	require.Zero(t, trace.refusedRebases.Load())
	for _, pair := range [][2]bindingPublicationTarget{{first, second}, {second, first}} {
		own, foreign := pair[0], pair[1]
		require.True(t, ledgerHasTuple(t, r.ctx, r.runtime, own.binding, "user:"+own.user, "v_get", "project:"+string(own.project)))
		require.False(t, ledgerHasTuple(t, r.ctx, r.runtime, own.binding, "user:"+own.user, "v_get", "project:"+string(foreign.project)))
		var rejected int
		require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT count(*) FROM kaname.access_binding_target_members
    WHERE binding_id=$1 AND object_type='iam.project' AND object_id=$2 AND verification_status='REJECTED'`, own.binding, foreign.project).Scan(&rejected))
		require.Equal(t, 1, rejected)
	}
	var requested, applied int64
	require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT requested,applied_generation FROM kaname.binding_reconcile_work WHERE binding_id=$1`, first.binding).Scan(&requested, &applied))
	require.Equal(t, claim.Generation, applied)
	require.Equal(t, claim.Generation, requested, "a publication cannot create census debt for another binding")
	ack, err := queue.FinishBinding(r.ctx, claim, seed.BindingConvergeOutcomeConverged)
	require.NoError(t, err)
	require.True(t, ack)
}

func TestBindingPublicationDeltaCombinesRegistrationsAndPublications(t *testing.T) {
	var first bindingPublicationTarget
	world, seat, _ := personalBootstrapTestRig(t, "active", false, func(r protocolRig, _ *kanamepg.Repository) {
		stageSeedGroups(t, r, r.a, 1, "publication-delta-shared")
		first = seedBindingPublicationTarget(t, r, r.a, "mixed_first", "project", "group")
	})
	r := bindingFunctionalRequestRig(t, world.r, context.WithoutCancel(world.r.ctx))
	store := &personalBootstrapRegistrationObserver{regStore: regStore{inner: personalBootstrapRegistrationStore(t, r, seat)}}
	registrar, _, _ := admissionRegistrar(t, r, store)
	queue := kanamepg.NewBindingWorkQueue(r.runtime, "mixed-binding-publications")
	require.NoError(t, queue.RequestBinding(r.ctx, first.binding, 1))
	claim, err := queue.ClaimBinding(r.ctx, time.Minute)
	require.NoError(t, err)
	require.Equal(t, first.binding, claim.ID)
	trace, resume := pauseBindingDeltaSweep(t, r, claim)
	var newProjects []string
	var publisher domain.AccessBindingID
	for i := range 2 {
		out, err := registrar.Execute(r.ctx, registration.Input{Email: fmt.Sprintf("publication-plus-fresh-%d@example.invalid", i), Password: "correct-horse-battery-staple-9"})
		require.NoError(t, store.err)
		require.NoError(t, err)
		require.False(t, out.Invited)
		var id string
		require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT id FROM kaname.projects WHERE account_id=$1 AND name='default'`, out.View.User.AccountID).Scan(&id))
		newProjects = append(newProjects, id)
		if i == 0 {
			require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT id FROM kaname.access_bindings
    WHERE resource_type='project' AND resource_id=$1 AND subject_id=$2 AND role_id=$3`, id, out.View.User.ID, domain.ClusterAdminRoleID).Scan(&publisher))
			require.NoError(t, bindingStageEngine(t, r, nil).SweepBinding(r.ctx, publisher))
		}
	}
	var rejectedRootRecords int
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT count(*) FROM kaname_reconcile.binding_publication_delta
    WHERE binding_id=$1 AND scope='' AND cardinality(group_ids)>0 AND cardinality(effective_group_ids)=0`, publisher).Scan(&rejectedRootRecords))
	require.Positive(t, rejectedRootRecords, "the shared group rejection truly advanced ROOT between registrations")
	resume()
	require.EqualValues(t, 1, trace.censuses.Load())
	require.EqualValues(t, 1, trace.prepares.Load())
	require.Zero(t, trace.refusedRebases.Load())
	ack, err := queue.FinishBinding(r.ctx, claim, seed.BindingConvergeOutcomeConverged)
	require.NoError(t, err)
	require.True(t, ack)
	follow, err := claimDeltaTarget(t, r, queue, first.binding, time.Minute)
	require.NoError(t, err)
	require.Equal(t, first.binding, follow.ID)
	require.Equal(t, claim.Generation+1, follow.Generation)
	require.NoError(t, bindingStageEngine(t, r, nil).SweepBinding(seed.WithBindingClaim(r.ctx, follow), first.binding))
	var rejected, audited int
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT
    (SELECT count(*) FROM kaname.access_binding_target_members WHERE binding_id=$1 AND object_type='iam.project'
        AND object_id=ANY($2::text[]) AND verification_status='REJECTED'),
    (SELECT count(*) FROM kaname.audit_outbox WHERE event_type='iam.access_binding.containment_rejected'
       AND event_payload->>'binding_id'=$1 AND event_payload->>'object_type'='iam.project'
       AND event_payload->>'object_id'=ANY($2::text[]))`, first.binding, newProjects).Scan(&rejected, &audited))
	require.Equal(t, len(newProjects), rejected)
	require.Equal(t, len(newProjects), audited)
}

func TestBindingPublicationDeltaRefusesMissingEpochRecord(t *testing.T) {
	r := writerProtocolRig(t)
	first := seedBindingPublicationTarget(t, r, r.a, "missing_first", "project")
	second := seedBindingPublicationTarget(t, r, r.b, "missing_second", "project")
	require.NoError(t, lifecycleOwner(r).ActivateAuthorityBundle(r.ctx, r.bundle))
	r = bindingFunctionalRequestRig(t, r, context.WithoutCancel(r.ctx))
	queue := kanamepg.NewBindingWorkQueue(r.runtime, "missing-binding-publication")
	require.NoError(t, queue.RequestBinding(r.ctx, first.binding, 1))
	claim, err := queue.ClaimBinding(r.ctx, time.Minute)
	require.NoError(t, err)
	require.Equal(t, first.binding, claim.ID)
	trace, resume := pauseBindingDeltaSweep(t, r, claim)
	require.NoError(t, bindingStageEngine(t, r, nil).SweepBinding(r.ctx, second.binding))
	// Simulate retention of all but one record in the disposable owner's journal.
	tag, err := r.admin.Exec(r.ctx, `DELETE FROM kaname_reconcile.binding_publication_delta d WHERE (d.scope,d.slot)=(
    SELECT scope,slot FROM kaname_reconcile.binding_publication_delta WHERE binding_id=$1 ORDER BY event_xid,scope,revision LIMIT 1)`, second.binding)
	require.NoError(t, err)
	require.EqualValues(t, 1, tag.RowsAffected())
	resume()
	require.EqualValues(t, 2, trace.censuses.Load())
	require.EqualValues(t, 1, trace.prepares.Load())
	require.EqualValues(t, 1, trace.refusedRebases.Load())
}

func TestBindingPublicationDeltaRefusesChangedSharedGroupFootprint(t *testing.T) {
	r := writerProtocolRig(t)
	stageSeedGroups(t, r, r.a, 1, "publication-delta-shared-footprint")
	account := stageBinding(t, r, r.a, false)
	project := seedBindingPublicationTarget(t, r, r.b, "foreign_group", "group")
	require.NoError(t, lifecycleOwner(r).ActivateAuthorityBundle(r.ctx, r.bundle))
	r = bindingFunctionalRequestRig(t, r, context.WithoutCancel(r.ctx))
	queue := kanamepg.NewBindingWorkQueue(r.runtime, "shared-group-publication")
	require.NoError(t, queue.RequestBinding(r.ctx, account, 1))
	claim, err := queue.ClaimBinding(r.ctx, time.Minute)
	require.NoError(t, err)
	require.Equal(t, account, claim.ID)
	trace, resume := pauseBindingDeltaSweep(t, r, claim)
	require.NoError(t, bindingStageEngine(t, r, nil).SweepBinding(r.ctx, project.binding))
	var shared int
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT count(*) FROM kaname_reconcile.binding_publication_delta
    WHERE binding_id=$1 AND scope='' AND cardinality(group_ids)>0`, project.binding).Scan(&shared))
	require.Positive(t, shared)
	resume()
	require.EqualValues(t, 2, trace.censuses.Load())
	require.EqualValues(t, 1, trace.prepares.Load())
	require.EqualValues(t, 1, trace.refusedRebases.Load())
}
