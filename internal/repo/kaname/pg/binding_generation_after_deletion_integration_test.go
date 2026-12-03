// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"log/slog"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/corelib/operations"
	bindingapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding/reconcile"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/service"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/fieldmaskpb"
)

func TestEnrolledGen1BindingUpdateDeleteDrainsPendingGeneration(t *testing.T) {
	r, owner := writerProtocolRigBeforePreparation(t)
	base := context.WithoutCancel(r.ctx)
	actor := groupCreationOwner(t, r, owner)
	recipient := seedMemberUser(t, r.ctx, r.admin, r.a, "dirty-binding-deletion-recipient")
	protectedReader := seedMemberUser(t, r.ctx, r.admin, r.a, "dirty-binding-deletion-protected")
	ordinaryReader := seedMemberUser(t, r.ctx, r.admin, r.a, "dirty-binding-deletion-ordinary")
	_, err := r.admin.Exec(r.ctx, `UPDATE ONLY kaname.users SET email_verified_at=clock_timestamp()
 WHERE id=ANY($1::text[])`, []string{actor, recipient, protectedReader, ordinaryReader})
	require.NoError(t, err)
	scope := domain.ScopeAnchor{Type: "account", ID: r.a}
	makeTarget := func(name string) domain.AccessBindingID {
		t.Helper()
		return scopedGroupLifecycleBinding(t, r, scope, recipient, name, domain.Rule{
			Module: "iam", Resources: []string{"account"}, ResourceNames: []string{r.a}, Verbs: []string{"get"},
		})
	}
	target, peer := makeTarget("binding_delete_target"), makeTarget("binding_delete_peer")
	parentWriter, err := owner.Writer(r.ctx)
	require.NoError(t, err)
	defer policyFixtureRollback(parentWriter)
	for _, id := range []domain.AccessBindingID{target, peer} {
		parent, ok := bindingRow(t, r, id).StructuralParent()
		require.True(t, ok)
		require.NoError(t, parentWriter.EmitFGARelationWrite(r.ctx, []service.RelationTuple{
			{User: parent.User, Relation: parent.Relation, Object: parent.Object},
		}))
	}
	require.NoError(t, parentWriter.Commit(r.ctx))
	_, err = r.admin.Exec(r.ctx, `UPDATE ONLY kaname.access_bindings SET labels='{"ordinary":"yes"}'
 WHERE id=ANY($1::text[])`, []string{string(target), string(peer)})
	require.NoError(t, err)
	seedBindingUpdateMethod(t, r, actor, target)
	deleteMethod := scopedGroupLifecycleBinding(t, r, scope, actor, "binding_delete_method", domain.Rule{
		Module: "iam", Resources: []string{"accessBinding"}, ResourceNames: []string{string(target)}, Verbs: []string{"delete"},
	})
	definition := seedBindingAccessLabelAtScope(t, r, scope, "managed", "yes", "no")
	seedMetadataActualApplySourceInScope(t, r, actor, scope, definition)
	protectedCarrier := scopedGroupLifecycleBinding(t, r, scope, protectedReader, "binding_delete_protected", domain.Rule{
		Module: "iam", Resources: []string{"accessBinding"}, Verbs: []string{"get"},
		MatchAccessLabels: map[string]string{"managed": "yes"},
	})
	independentCarrier := scopedGroupLifecycleBinding(t, r, scope, ordinaryReader, "binding_delete_independent", domain.Rule{
		Module: "iam", Resources: []string{"accessBinding"}, Verbs: []string{"get"},
		MatchLabels: map[string]string{"ordinary": "yes"},
	})

	// A pending coordinate without a source deletion stays guarded.
	orphan := ids.NewID(domain.PrefixAccessBinding)
	_, err = r.admin.Exec(r.ctx, `WITH root AS (
 INSERT INTO kaname.authority_access_label_dirty_root(root_type,root_id,generation,new_labels)
 VALUES ('iam.accessBinding',$1,gen_random_uuid(),'{}') RETURNING root_type,root_id,generation
 ) INSERT INTO kaname.authority_access_label_dirty_fact(root_type,root_id,generation,object_type,object_id,relation,subject)
 SELECT root_type,root_id,generation,'iam_access_binding',root_id,'viewer',$2 FROM root`,
		orphan, "user:"+protectedReader)
	require.NoError(t, err)
	_, err = r.admin.Exec(r.ctx, `INSERT INTO kaname.resource_journal(resource_kind,resource_id,event_type,payload)
 VALUES ('iam_access_binding',$1::text,'DELETED',jsonb_build_object('id',$1::text))`, orphan)
	require.NoError(t, err)

	r = bindingFunctionalRequestRig(t, r, base)
	pool, _, _ := roleActorFiniteLogin(t, r)
	install, err := r.admin.Begin(r.ctx)
	require.NoError(t, err)
	defer policyFixtureRollback(install)
	_, err = install.Exec(r.ctx, `SELECT kaname.authority_protocol_drain();
 SELECT kaname.authority_binding_gen1_metadata_install_v1()`)
	require.NoError(t, err)
	require.NoError(t, install.Commit(r.ctx))
	require.NoError(t, owner.PrepareAuthorityBundle(r.ctx, r.bundle))
	writer, err := kanamepg.NewEnrolledBindingMetadataWriter(r.ctx, r.repo, kanamepg.New(pool, nil), r.bundle)
	require.NoError(t, err)
	require.NoError(t, owner.ActivateAuthorityBundle(r.ctx, r.bundle))
	ops := operations.NewRepo(r.runtime, "kaname")
	door := delegationNativeDoor{r: r}
	staged := withdrawalParticipant(t, r, nil)
	update := bindingapp.NewUpdateAccessBindingUseCase(r.repo, ops).WithEnrolledBindingMetadata(writer)
	remove := bindingapp.NewDeleteAccessBindingUseCase(r.repo, ops).WithBindingWithdrawal(staged).
		WithRelationStore(door, slog.Default())
	api := bindingapp.NewHandler(nil, remove, nil, nil, nil, nil, nil).WithUpdate(update)
	apply := func(value string) {
		t.Helper()
		op, err := api.Update(declarerCtx(r.ctx, actor), &iamv1.UpdateAccessBindingRequest{
			AccessBindingId: string(target),
			UpdateMask:      &fieldmaskpb.FieldMask{Paths: []string{"accessLabels"}},
			AccessLabels:    map[string]string{"managed": value},
		})
		require.NoError(t, err)
		require.Nil(t, awaitOperation(t, r.ctx, ops, op.GetId()).Error)
	}

	source := rolePolicyCatalog(t, r)
	queue := kanamepg.NewReconcileAdapter(r.runtime, source)
	engine := reconcile.New(queue, slog.Default(), source)
	require.NoError(t, engine.WithStagedBindingReconciler(staged))
	resources, err := kanamepg.NewResourceObjectParticipant(r.ctx, r.repo, r.bundle)
	require.NoError(t, err)
	ordinary, err := resources.NewObjectReconciler(slog.Default())
	require.NoError(t, err)
	require.NoError(t, engine.WithObjectReconciler(ordinary))
	runner, err := kanamepg.NewResourceDecisionRunner(r.ctx, r.repo, r.bundle, authzguard.NewRelationWriteGate(door))
	require.NoError(t, err)
	require.NoError(t, engine.WithBackgroundRoleOrBindingGenerationReconciler(runner))
	_, handled, err := runner.RunPendingRoleOrBindingGeneration(r.ctx, "iam.accessBinding", orphan)
	require.True(t, handled)
	require.Error(t, err)
	require.Contains(t, resourcePublicErrorDetails(err), "absent binding generation lacks its deletion witness")

	apply("yes")
	for _, carrier := range []domain.AccessBindingID{deleteMethod, protectedCarrier, independentCarrier} {
		require.NoError(t, engine.ReconcileBinding(r.ctx, carrier))
	}
	require.True(t, factExists(t, r.ctx, r.admin, "iam_access_binding", string(target), "viewer", "user:"+protectedReader))
	require.True(t, factExists(t, r.ctx, r.admin, "iam_access_binding", string(peer), "viewer", "user:"+ordinaryReader))
	apply("no")
	var generation string
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT generation::text FROM ONLY kaname.authority_access_label_dirty_root
 WHERE root_type='iam.accessBinding' AND root_id=$1`, target).Scan(&generation))
	var markers int
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT count(*) FROM ONLY kaname.authority_binding_generation_deletion WHERE root_id=$1`,
		target).Scan(&markers))
	require.Zero(t, markers, "live protected update cannot produce a deletion witness")

	op, err := api.Delete(declarerCtx(r.ctx, actor), &iamv1.DeleteAccessBindingRequest{AccessBindingId: string(target)})
	require.NoError(t, err)
	require.Nil(t, awaitOperation(t, r.ctx, ops, op.GetId()).Error)
	var present bool
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT EXISTS(SELECT FROM ONLY kaname.access_bindings WHERE id=$1),
 (SELECT count(*) FROM ONLY kaname.authority_binding_generation_deletion d
  JOIN ONLY kaname.resource_journal j ON j.sequence_no=d.journal_id
  WHERE d.root_id=$1 AND d.generation=$2::uuid AND j.resource_id=$1 AND j.event_type='DELETED')`,
		target, generation).Scan(&present, &markers))
	require.False(t, present)
	require.Equal(t, 1, markers)
	// Retention may remove a delivered journal row before a downed worker
	// resumes. The owner-only generation witness must still carry the proof.
	pruned, err := r.admin.Exec(r.ctx, `DELETE FROM ONLY kaname.resource_journal j
 USING ONLY kaname.authority_binding_generation_deletion d
 WHERE j.sequence_no=d.journal_id AND d.root_id=$1 AND d.generation=$2::uuid`, target, generation)
	require.NoError(t, err)
	require.EqualValues(t, 1, pruned.RowsAffected())

	workerCtx, stop := context.WithCancel(r.ctx)
	defer stop()
	done := make(chan error, 1)
	worker := seed.NewReconcileWorker(engine, queue, seed.ReconcileWorkerConfig{DrainInterval: 20 * time.Millisecond})
	go func() { done <- worker.Run(workerCtx) }()
	require.EventuallyWithT(t, func(check *assert.CollectT) {
		var dirty, witnesses, drained, queued, orphanDirty, staleFacts int
		require.NoError(check, r.admin.QueryRow(r.ctx, `SELECT
 (SELECT count(*) FROM ONLY kaname.authority_access_label_dirty_root WHERE root_type='iam.accessBinding' AND root_id=$1),
 (SELECT count(*) FROM ONLY kaname.authority_binding_generation_deletion WHERE root_id=$1),
 (SELECT count(*) FROM ONLY kaname.resource_reconcile_outbox WHERE object_type='iam.accessBinding' AND object_id=$1
   AND sent_at IS NOT NULL AND attempt_count=0),
 (SELECT count(*) FROM ONLY kaname.resource_reconcile_outbox WHERE object_type='iam.accessBinding' AND object_id=$1),
 (SELECT count(*) FROM ONLY kaname.authority_access_label_dirty_root WHERE root_type='iam.accessBinding' AND root_id=$2),
 (SELECT count(*) FROM ONLY kaname.relation_fact WHERE object_type='iam_access_binding' AND object_id=$1 AND relation='viewer')`,
			target, orphan).Scan(&dirty, &witnesses, &drained, &queued, &orphanDirty, &staleFacts))
		require.Zero(check, dirty)
		require.Zero(check, witnesses)
		require.GreaterOrEqual(check, queued, 3)
		require.Equal(check, queued, drained)
		require.Equal(check, 1, orphanDirty)
		require.Zero(check, staleFacts)
	}, 10*time.Second, 50*time.Millisecond)
	stop()
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(time.Second):
		t.Fatal("Binding generation worker did not stop")
	}
	require.True(t, factExists(t, r.ctx, r.admin, "iam_access_binding", string(peer), "viewer", "user:"+ordinaryReader))
	authorityWaitReleased(t, r.runtime)
}
