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
	accessbinding "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding/reconcile"
	roleapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/role"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/testsupport/bindingset"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/types/known/fieldmaskpb"
)

func TestRoleOwnAccessLabelUpdateRevokesOnlyLostMaterializedFacts(t *testing.T) {
	testRoleOwnAccessLabelUpdateRevocation(t, false, false)
}

func TestRoleOwnAccessLabelUpdateAppliesRulesAndSelfCarrier(t *testing.T) {
	testRoleOwnAccessLabelUpdateRevocation(t, true, false)
}

func TestRoleOwnAccessLabelUpdateRevokesSecondaryFacts(t *testing.T) {
	testRoleOwnAccessLabelUpdateRevocation(t, true, true)
}

func testRoleOwnAccessLabelUpdateRevocation(t *testing.T, selfCarrier, secondary bool) {
	t.Helper()
	for _, profile := range []string{"enrolled_gen1", "full"} {
		t.Run(profile, func(t *testing.T) {
			r, _, actor := setupInitialRoleAccessLabels(t)
			lost := seedMemberUser(t, r.ctx, r.admin, r.a, "role-revocation-lost")
			kept := seedMemberUser(t, r.ctx, r.admin, r.a, "role-revocation-kept")
			scope := domain.ScopeAnchor{Type: "account", ID: r.a}
			resource, dotted, model := "role", "iam.role", "iam_role"
			var outputID string
			if secondary {
				resource, dotted, model = "group", "iam.group", "iam_group"
				outputID = seedNativeGroup(t, r.ctx, r.admin, domain.AccountID(r.a), "role-secondary-output")
			}
			ordinary := domain.Rule{Module: "iam", Resources: []string{resource}, Verbs: []string{"list"}}
			protected := ordinary
			protected.MatchAccessLabels = map[string]string{"team": "protected"}
			var id string
			lostRule := protected
			if selfCarrier {
				lostRule = ordinary
			}
			lostBinding := scopedGroupLifecycleBinding(t, r, scope, lost, "role_label_lost", lostRule)
			if selfCarrier {
				require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT role_id FROM ONLY kaname.access_bindings WHERE id=$1`, lostBinding).Scan(&id))
			}
			sharedRule := protected
			var sharedBinding domain.AccessBindingID
			if secondary {
				sharedRule = ordinary
				w, err := lifecycleOwner(r).Writer(r.ctx)
				require.NoError(t, err)
				defer policyFixtureRollback(w)
				b, err := bindingset.Insert(r.ctx, w.AccessBindingsW(), domain.AccessBinding{
					ID: domain.AccessBindingID(ids.NewID("acb")), RoleID: domain.RoleID(id),
					SubjectType: domain.SubjectTypeUser, SubjectID: domain.SubjectID(kept),
					ResourceType: "account", ResourceID: r.a, Scope: domain.ScopeAccount,
					Status: domain.AccessBindingStatusActive,
				})
				require.NoError(t, err)
				require.NoError(t, w.Commit(r.ctx))
				sharedBinding = b.ID
			} else {
				sharedBinding = scopedGroupLifecycleBinding(t, r, scope, kept, "role_label_shared", sharedRule)
			}
			independentBinding := scopedGroupLifecycleBinding(t, r, scope, kept, "role_label_independent", ordinary)
			grants := []struct {
				binding   domain.AccessBindingID
				recipient string
				ruleFP    string
			}{
				{lostBinding, lost, lostRule.Fingerprint()},
				{sharedBinding, kept, sharedRule.Fingerprint()},
				{independentBinding, kept, ordinary.Fingerprint()},
			}

			pool, _, diagnostic := roleActorFiniteLogin(t, r)
			ops := operations.NewRepo(r.runtime, "kaname")
			ctx := declarerCtx(r.ctx, actor)
			var handler *roleapp.Handler
			repo := r.repo
			newHandler := func(repo *kanamepg.Repository) *roleapp.Handler {
				update := roleapp.NewUpdateRoleUseCase(repo, ops, rolePolicyCatalog(t, r)).
					WithTupleReconciler(accessbinding.NewRoleTupleReconciler())
				return roleapp.NewHandler(roleapp.NewCreateRoleUseCase(repo, ops, rolePolicyCatalog(t, r)),
					update, nil, nil, nil)
			}
			if profile == "enrolled_gen1" {
				install, err := r.admin.Begin(r.ctx)
				require.NoError(t, err)
				lifecycleRollback(t, install)
				_, err = install.Exec(r.ctx, `SELECT kaname.authority_protocol_drain();
					SELECT kaname.authority_binding_gen1_metadata_install_v1();
					SELECT kaname.authority_role_gen1_install_v1()`)
				require.NoError(t, err)
				require.NoError(t, install.Commit(r.ctx))
				base, err := kanamepg.NewEnrolledBindingMetadataWriter(r.ctx, r.repo, kanamepg.New(pool, nil), r.bundle)
				require.NoError(t, err)
				command, err := kanamepg.NewEnrolledRoleMutationWriter(r.ctx, base)
				require.NoError(t, err)
				handler = newHandler(r.repo).WithRoleMutationCommand(command)
			} else {
				full, contract := fullContractActivate(t, r)
				repo = full
				handler = newHandler(full).WithRoleAuthorityWriter(groupCreationRoleWriters(t, r, full, pool))
				ctx = contract.Context(ctx)
			}
			if selfCarrier {
				op, err := handler.Update(ctx, &iamv1.UpdateRoleRequest{RoleId: id,
					AccessLabels: map[string]string{"team": "protected"}, UpdateMask: &fieldmaskpb.FieldMask{Paths: []string{"accessLabels"}}})
				require.NoError(t, err)
				require.Nil(t, awaitOperation(t, r.ctx, ops, op.GetId()).Error, "%s", diagnostic.snapshot())
			} else {
				id = checkInitialRoleAccessLabels(t, ctx, r, handler, ops, "role_revoke_materialized", "team", codes.OK, diagnostic.snapshot)
			}
			if !secondary {
				outputID = id
			}

			if profile == "full" {
				// FULL checks the materialization transaction independently of the
				// Role writer. Build the OLD graph with the installed signed pass.
				rig := r
				rig.repo = repo
				engine := bindingStageEngine(t, rig, nil)
				for _, grant := range grants {
					resourcePublicRequireNoError(t, engine.ReconcileBinding(r.ctx, grant.binding))
				}
			} else {
				// The enrolled fixture prepares one materialized permission per source. These are the
				// physical member, ledger and fact inputs consumed by the verifier.
				seed, err := r.admin.Begin(r.ctx)
				require.NoError(t, err)
				defer func() { _ = seed.Rollback(context.WithoutCancel(r.ctx)) }()
				for _, grant := range grants {
					_, err = seed.Exec(r.ctx, `INSERT INTO kaname.access_binding_target_members
						(binding_id,object_type,object_id,verification_status,role_id,rule_fp)
						SELECT b.id,$2,$3,'ACTIVE',b.role_id,$4 FROM ONLY kaname.access_bindings b WHERE b.id=$1`,
						grant.binding, dotted, outputID, grant.ruleFP)
					require.NoError(t, err)
					_, err = seed.Exec(r.ctx, `INSERT INTO kaname.access_binding_emitted_tuples
						(binding_id,fga_user,relation,object,source,member_object_type,member_object_id)
						SELECT $1,'user:'||$2::text,r,$3,'member',$4,$5 FROM unnest(ARRAY['v_list','viewer']) r`,
						grant.binding, grant.recipient, model+":"+outputID, dotted, outputID)
					require.NoError(t, err)
				}
				_, err = seed.Exec(r.ctx, `INSERT INTO kaname.relation_fact(object_type,object_id,relation,subject)
					VALUES ($1,$2,'viewer','user:'||$3::text),($1,$2,'viewer','user:'||$4::text)`, model, outputID, lost, kept)
				require.NoError(t, err)
				require.NoError(t, seed.Commit(r.ctx))
			}
			lostOutputIDs := []string{outputID}
			fullSelfCarrier := profile == "full" && selfCarrier && !secondary
			if fullSelfCarrier {
				// The old unfiltered account rule grants viewer on every Role in
				// the fixture. Name the independently seeded targets so a missed
				// materialization cannot shrink the expected revocation set.
				roleNames := []string{"role_label_lost", "role_label_shared", "role_label_independent", "metadata_actual_apply"}
				require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT ARRAY(SELECT id FROM ONLY kaname.roles
					WHERE account_id=$1 AND live AND name=ANY($2::text[]))`, r.a, roleNames).Scan(&lostOutputIDs))
				require.Len(t, lostOutputIDs, len(roleNames))
				require.Contains(t, lostOutputIDs, outputID)
			}
			for _, grant := range grants {
				targetIDs := []string{outputID}
				if grant.binding == lostBinding || (fullSelfCarrier && grant.binding == independentBinding) {
					targetIDs = lostOutputIDs
				}
				for _, targetID := range targetIDs {
					var materialized bool
					require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT EXISTS(SELECT
					FROM ONLY kaname.access_binding_target_members m
					JOIN ONLY kaname.access_binding_emitted_tuples l ON (l.binding_id,l.member_object_type,l.member_object_id)=(m.binding_id,m.object_type,m.object_id)
					JOIN ONLY kaname.relation_fact f ON (f.object_type||':'||f.object_id,f.relation,f.subject)=(l.object,l.relation,l.fga_user)
					WHERE (m.binding_id,m.object_type,m.object_id,m.rule_fp)=($1,$2,$3,$4) AND m.verification_status='ACTIVE'
					  AND l.source='member' AND l.relation='viewer' AND l.object=$5 AND l.fga_user=$6)`,
						grant.binding, dotted, targetID, grant.ruleFP, model+":"+targetID, "user:"+grant.recipient).Scan(&materialized))
					require.True(t, materialized, "the intended OLD holder emitted the materialized viewer fact for %s", targetID)
					if fullSelfCarrier && (grant.binding == lostBinding || grant.binding == independentBinding) {
						require.True(t, ledgerHasTuple(t, r.ctx, r.admin, grant.binding, "user:"+grant.recipient, "v_list", model+":"+targetID),
							"the OLD holder emitted v_list for %s", targetID)
					}
				}
			}

			request := &iamv1.UpdateRoleRequest{RoleId: id,
				AccessLabels: map[string]string{"team": "changed"}, UpdateMask: &fieldmaskpb.FieldMask{Paths: []string{"accessLabels"}}}
			replacement := domain.Rule{Module: "iam", Resources: []string{"group"}, Verbs: []string{"get"}}
			if secondary {
				// Both list and get are viewer actions. Change the selected type
				// so that the authored role loses its held Group viewer fact.
				replacement = domain.Rule{Module: "iam", Resources: []string{"role"}, Verbs: []string{"list"}}
			}
			if selfCarrier {
				request.UpdateMask.Paths = append(request.UpdateMask.Paths, "rules")
				request.Rules = []*iamv1.Rule{{Module: replacement.Module, Resources: replacement.Resources, Verbs: replacement.Verbs}}
			}
			var queueBefore int64
			if fullSelfCarrier {
				require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT coalesce(max(id),0) FROM ONLY kaname.resource_reconcile_outbox`).Scan(&queueBefore))
			}
			op, err := handler.Update(ctx, request)
			require.NoError(t, err)
			done := awaitOperation(t, r.ctx, ops, op.GetId())
			require.Nil(t, done.Error, "%s", diagnostic.snapshot())
			var labels string
			var blocked []string
			require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT new_labels::text,
				ARRAY(SELECT f.object_type||':'||f.object_id||'/'||f.relation||'/'||f.subject FROM ONLY kaname.authority_access_label_dirty_fact f
				  WHERE (f.root_type,f.root_id,f.generation)=(d.root_type,d.root_id,d.generation))
				FROM ONLY kaname.authority_access_label_dirty_root d WHERE root_type='iam.role' AND root_id=$1`, id).Scan(&labels, &blocked))
			require.JSONEq(t, `{"team":"changed"}`, labels)
			expectedBlocked := make([]string, 0, len(lostOutputIDs))
			for _, targetID := range lostOutputIDs {
				expectedBlocked = append(expectedBlocked, model+":"+targetID+"/viewer/user:"+lost)
			}
			require.ElementsMatch(t, expectedBlocked, blocked)
			if selfCarrier {
				var selectors []string
				require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT ARRAY(SELECT rule_fp FROM ONLY kaname.role_rule_selectors WHERE role_id=$1)`, id).Scan(&selectors))
				require.Equal(t, []string{replacement.Fingerprint()}, selectors)
			}
			if fullSelfCarrier {
				workerRig := bindingFunctionalRequestRig(t, r, context.WithoutCancel(r.ctx))
				workerRig.repo = repo
				requireFullRoleFanoutDrained(t, workerRig, id, lostOutputIDs, queueBefore, lost, kept, independentBinding)
			}
			if secondary {
				var queued bool
				require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT EXISTS(SELECT FROM ONLY kaname.resource_reconcile_outbox
					WHERE object_type=$1 AND object_id=$2 AND event_type='mirror.upsert' AND sent_at IS NULL)`, dotted, outputID).Scan(&queued))
				require.True(t, queued)
				runner, err := kanamepg.NewResourceDecisionRunner(r.ctx, repo, r.bundle, authzguard.NewRelationWriteGate(delegationNativeDoor{r}))
				require.NoError(t, err)
				_, handled, err := runner.RunPendingGroupGeneration(r.ctx, outputID)
				resourcePublicRequireNoError(t, err)
				require.True(t, handled)
				var pending, lostVerb bool
				var holders []string
				require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT EXISTS(SELECT FROM ONLY kaname.authority_access_label_dirty_root
					WHERE root_type='iam.role' AND root_id=$1),ARRAY(SELECT subject FROM ONLY kaname.relation_fact
					WHERE object_type=$2 AND object_id=$3 AND relation='viewer'),
					EXISTS(SELECT FROM ONLY kaname.access_binding_emitted_tuples
					WHERE object=$2||':'||$3 AND relation='v_list' AND fga_user=$4)`,
					id, model, outputID, "user:"+lost).Scan(&pending, &holders, &lostVerb))
				require.False(t, pending)
				require.Equal(t, []string{"user:" + kept}, holders)
				require.False(t, lostVerb)
			}
		})
	}
}

func requireFullRoleFanoutDrained(t *testing.T, r protocolRig, rootID string, outputs []string, queueBefore int64,
	lost, kept string, independent domain.AccessBindingID) {
	t.Helper()
	var events []int64
	var queuedOutputs []string
	require.NoError(t, r.admin.QueryRow(r.ctx, `WITH queued AS (
		SELECT id,object_id FROM ONLY kaname.resource_reconcile_outbox
		WHERE id>$1 AND object_type='iam.role' AND object_id=ANY($2::text[])
		  AND event_type='mirror.upsert' AND sent_at IS NULL
	) SELECT ARRAY(SELECT id FROM queued ORDER BY id),ARRAY(SELECT DISTINCT object_id FROM queued)`,
		queueBefore, outputs).Scan(&events, &queuedOutputs))
	require.ElementsMatch(t, outputs, queuedOutputs, "the Role update must enqueue its root and each affected native Role output")

	logger := slog.Default()
	membership, err := kanamepg.NewGroupMembershipParticipant(r.ctx, r.repo, r.bundle)
	require.NoError(t, err)
	staged, err := membership.NewBindingStageParticipant(r.ctx, logger)
	require.NoError(t, err)
	groups, err := membership.NewGroupObjectReconciler(logger)
	require.NoError(t, err)
	runner, err := kanamepg.NewResourceDecisionRunner(r.ctx, r.repo, r.bundle, authzguard.NewRelationWriteGate(delegationNativeDoor{r}))
	require.NoError(t, err)
	objects, err := runner.NewObjectReconciler(logger)
	require.NoError(t, err)
	source := rolePolicyCatalog(t, r)
	queue := kanamepg.NewReconcileAdapter(r.runtime, source)
	engine := reconcile.New(queue, logger, source)
	require.NoError(t, engine.WithStagedBindingReconciler(staged))
	require.NoError(t, engine.WithObjectReconciler(objects))
	require.NoError(t, engine.WithBackgroundGroupObjectReconciler(groups))

	worker := seed.NewReconcileWorker(engine, queue, seed.ReconcileWorkerConfig{DrainInterval: 25 * time.Millisecond, Logger: logger})
	workerCtx, cancel := context.WithCancel(r.ctx)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- worker.Run(workerCtx) }()
	require.EventuallyWithT(t, func(check *assert.CollectT) {
		var acknowledged, pendingRoots, pendingFacts int
		require.NoError(check, r.admin.QueryRow(r.ctx, `SELECT
			(SELECT count(*) FROM ONLY kaname.resource_reconcile_outbox
			  WHERE id=ANY($1::bigint[]) AND sent_at IS NOT NULL AND attempt_count=0),
			(SELECT count(*) FROM ONLY kaname.authority_access_label_dirty_root
			  WHERE root_type='iam.role' AND root_id=$2),
			(SELECT count(*) FROM ONLY kaname.authority_access_label_dirty_fact
			  WHERE root_type='iam.role' AND root_id=$2)`,
			events, rootID).Scan(&acknowledged, &pendingRoots, &pendingFacts))
		require.Equal(check, len(events), acknowledged)
		require.Zero(check, pendingRoots)
		require.Zero(check, pendingFacts)
	}, 10*time.Second, 50*time.Millisecond)
	cancel()
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(time.Second):
		t.Fatal("Role generation worker did not stop")
	}

	for _, id := range outputs {
		var lostVerb bool
		object := "iam_role:" + id
		require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT EXISTS(SELECT FROM ONLY kaname.access_binding_emitted_tuples
			WHERE object=$1 AND relation='v_list' AND fga_user=$2)`, object, "user:"+lost).Scan(&lostVerb))
		require.False(t, lostVerb, "lost v_list ledger for %s", id)
		require.False(t, factExists(t, r.ctx, r.admin, "iam_role", id, "viewer", "user:"+lost), "lost physical viewer for %s", id)
		require.True(t, factExists(t, r.ctx, r.admin, "iam_role", id, "viewer", "user:"+kept), "retained physical viewer for %s", id)
		require.True(t, ledgerHasTuple(t, r.ctx, r.admin, independent, "user:"+kept, "v_list", object),
			"independent v_list ledger for %s", id)
	}
}
