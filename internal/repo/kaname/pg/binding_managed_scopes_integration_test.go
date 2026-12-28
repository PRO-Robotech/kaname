// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/PRO-Robotech/corelib/ids"
	bindingapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	"github.com/PRO-Robotech/kaname/internal/service"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5/multitracer"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/fieldmaskpb"
)

func seedManagedBindingTestScope(t *testing.T, r protocolRig, scopeType, actor string) (scope, sibling domain.ScopeAnchor) {
	t.Helper()
	sibling = domain.ScopeAnchor{Type: "account", ID: r.a}
	if scopeType == "project" {
		// The fixture holds both native project pointers before bundle preparation.
		p := seedMetadataActualProject(t, r, "binding-managed-project")
		q := seedMetadataActualProject(t, r, "binding-managed-sibling")
		return domain.ScopeAnchor{Type: "project", ID: string(p.ID)}, domain.ScopeAnchor{Type: "project", ID: string(q.ID)}
	}
	require.Equal(t, "cluster", scopeType)
	tx, err := r.admin.Begin(r.ctx)
	require.NoError(t, err)
	lifecycleRollback(t, tx)
	_, created, err := kanamepg.NewClusterAdminGrantWriter(r.admin).Grant(r.ctx, tx, domain.GrantSubjectTypeUser, domain.SubjectID(actor), actor)
	require.NoError(t, err)
	require.True(t, created)
	require.NoError(t, kanamepg.NewFGAOutboxEmitter().EmitWriteTx(r.ctx, tx, fgaTuplesGrantSystemAdmin(actor)))
	require.NoError(t, tx.Commit(r.ctx))
	return domain.ScopeAnchor{Type: "cluster", ID: domain.ClusterSingletonID}, sibling
}

func seedBindingAccessLabelAtScope(t *testing.T, r protocolRig, scope domain.ScopeAnchor, key string, values ...string) string {
	t.Helper()
	var id string
	require.NoError(t, r.admin.QueryRow(r.ctx, `INSERT INTO kaname.authority_access_label_definition
 (scope_kind,scope_id,module,resource,label_key) VALUES($1,$2,'iam','accessBinding',$3) RETURNING id::text`, scope.Type, scope.ID, key).Scan(&id))
	for _, value := range values {
		_, err := r.admin.Exec(r.ctx, `INSERT INTO kaname.authority_access_label_value(definition_id,label_value)
 VALUES($1::uuid,$2)`, id, value)
		require.NoError(t, err)
	}
	return id
}

func TestFullBindingProtectedCreateUsesExactNativeScope(t *testing.T) {
	for _, kind := range []string{"project", "cluster"} {
		t.Run(kind, func(t *testing.T) {
			r, owner := writerProtocolRigBeforePreparation(t)
			base := context.WithoutCancel(r.ctx)
			actor := groupCreationOwner(t, r, owner)
			recipient := seedMemberUser(t, r.ctx, r.admin, r.a, "binding-native-create-recipient")
			holder := seedMemberUser(t, r.ctx, r.admin, r.a, "binding-native-create-holder")
			_, err := r.admin.Exec(r.ctx, `UPDATE ONLY kaname.users SET email_verified_at=clock_timestamp() WHERE id=ANY($1::text[])`,
				[]string{actor, recipient, holder})
			require.NoError(t, err)
			scope, sibling := seedManagedBindingTestScope(t, r, kind, actor)
			local := seedBindingAccessLabelAtScope(t, r, scope, "local", "yes")
			seedBindingAccessLabelAtScope(t, r, scope, "wrong", "yes")
			foreign := seedBindingAccessLabelAtScope(t, r, sibling, "wrong", "yes")
			seedMetadataActualApplySourceInScope(t, r, actor, scope, local)
			seedMetadataActualApplyForSubject(t, r, domain.Subject{Type: domain.SubjectTypeUser, ID: domain.SubjectID(actor)},
				sibling, "binding_wrong_scope_apply", nil, foreign)
			roleCarrier := scopedGroupLifecycleBinding(t, r, scope, holder, "binding_created_native_role", domain.Rule{
				Module: "iam", Resources: []string{"accessBinding"}, Verbs: []string{"get"},
				MatchAccessLabels: map[string]string{"local": "yes"},
			})
			role := bindingRow(t, r, roleCarrier).RoleID
			require.NoError(t, owner.PrepareAuthorityBundle(r.ctx, r.bundle))
			r = bindingFunctionalRequestRig(t, r, base)
			r.repo, _ = fullContractActivate(t, r)
			writers, err := kanamepg.NewGrantPolicyWriters(r.ctx, r.repo, r.bundle)
			require.NoError(t, err)
			ops := bindingOperationRepo(t, r)
			create := bindingapp.NewCreateAccessBindingUseCase(r.repo, ops, rolePolicyCatalog(t, r)).WithBindingDecisions(writers)
			input := domain.AccessBinding{RoleID: role, ResourceType: domain.ResourceType(scope.Type), ResourceID: scope.ID,
				Scope: domain.DeriveFromResourceType(scope.Type), Target: domain.AccessTarget{AllInScope: true},
				Subjects: []domain.Subject{{Type: domain.SubjectTypeUser, ID: domain.SubjectID(recipient)}},
				Labels:   domain.Labels{"local": "display"}, AccessLabels: domain.Labels{"wrong": "yes"}}
			if kind == "project" {
				t.Run("missing_project_source", func(t *testing.T) {
					check := bindingFunctionalRequestRig(t, r, base)
					missing := input
					missing.ResourceID = ids.NewID(domain.PrefixProject)
					missing.AccessLabels = nil

					var before, after int
					require.NoError(t, check.admin.QueryRow(check.ctx, "SELECT count(*) FROM kaname.operations").Scan(&before))
					op, err := create.Execute(declarerCtx(check.ctx, actor), missing)
					require.Nil(t, op)
					require.Equal(t, codes.PermissionDenied, status.Code(err))
					require.Equal(t, "permission denied", status.Convert(err).Message())
					require.NoError(t, check.admin.QueryRow(check.ctx, "SELECT count(*) FROM kaname.operations").Scan(&after))
					require.Equal(t, before, after)
				})
			}
			op, err := create.Execute(declarerCtx(r.ctx, actor), input)
			require.NoError(t, err)
			failed := awaitOperation(t, r.ctx, ops, op.ID)
			require.NotNil(t, failed.Error)
			require.Equal(t, int32(codes.PermissionDenied), failed.Error.Code, failed.Error.Message)
			var inserted int
			require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT count(*) FROM ONLY kaname.access_bindings
 WHERE role_id=$1 AND subject_id=$2`, role, recipient).Scan(&inserted))
			require.Zero(t, inserted)

			r = bindingFunctionalRequestRig(t, r, base)
			input.AccessLabels = domain.Labels{"local": "yes"}
			op, err = create.Execute(declarerCtx(r.ctx, actor), input)
			require.NoError(t, err)
			created := awaitOperation(t, r.ctx, ops, op.ID)
			var id domain.AccessBindingID
			require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT id FROM ONLY kaname.access_bindings
 WHERE role_id=$1 AND subject_id=$2`, role, recipient).Scan(&id))
			requireBindingOperationApplied(t, r, created, string(id))
			row := bindingRow(t, r, id)
			require.Equal(t, scope, domain.ScopeAnchor{Type: string(row.ResourceType), ID: row.ResourceID})
			require.Equal(t, input.Labels, row.Labels)
			require.Equal(t, input.AccessLabels, row.AccessLabels)
			require.Equal(t, input.Subjects, row.Subjects)
		})
	}
}

func TestFullBindingProtectedUpdateNativeScopeRetainsThenRevokesOnCommit(t *testing.T) {
	testProtectedBindingUpdateNativeScopeRetainsThenRevokesOnCommit(t, false)
}

func TestEnrolledGen1BindingProtectedUpdateNativeScopeRetainsThenRevokesOnCommit(t *testing.T) {
	testProtectedBindingUpdateNativeScopeRetainsThenRevokesOnCommit(t, true)
}

type bindingMetadataFixtureRunner struct {
	*kanamepg.GrantPolicyWriters
	diagnostic *roleMutationDiagnostic
}

func (w *bindingMetadataFixtureRunner) RunBindingMetadataDecision(ctx context.Context, actor domain.Subject,
	request kaname.BindingMetadataDecision,
	mutate func(context.Context, kaname.SemanticAuthorityWriter, domain.AccessBinding, domain.Role) error) error {
	err := w.GrantPolicyWriters.RunBindingMetadataDecision(ctx, actor, request, mutate)
	if err != nil {
		w.diagnostic.record("binding_metadata", "", err)
	}
	return err
}

func testProtectedBindingUpdateNativeScopeRetainsThenRevokesOnCommit(t *testing.T, gen1 bool) {
	t.Helper()
	for _, kind := range []string{"project", "cluster"} {
		t.Run(kind, func(t *testing.T) {
			r, owner := writerProtocolRigBeforePreparation(t)
			base := context.WithoutCancel(r.ctx)
			actor := groupCreationOwner(t, r, owner)
			holder := seedMemberUser(t, r.ctx, r.admin, r.a, "binding-native-update-holder")
			recipient := seedMemberUser(t, r.ctx, r.admin, r.a, "binding-native-update-recipient")
			_, err := r.admin.Exec(r.ctx, `UPDATE ONLY kaname.users SET email_verified_at=clock_timestamp() WHERE id=ANY($1::text[])`,
				[]string{actor, recipient, holder})
			require.NoError(t, err)
			scope, _ := seedManagedBindingTestScope(t, r, kind, actor)
			var ownResource, ownID string
			if kind == "project" {
				ownResource, ownID = "project", scope.ID
			} else {
				ownResource, ownID = "account", r.a
			}
			target := scopedGroupLifecycleBinding(t, r, scope, recipient, "binding_target_native_role", domain.Rule{
				Module: "iam", Resources: []string{ownResource}, ResourceNames: []string{ownID}, Verbs: []string{"get"},
			})
			before := bindingRow(t, r, target)
			parent, ok := before.StructuralParent()
			require.True(t, ok)
			seed, err := owner.Writer(r.ctx)
			require.NoError(t, err)
			defer policyFixtureRollback(seed)
			require.NoError(t, seed.EmitFGARelationWrite(r.ctx, []service.RelationTuple{{User: parent.User, Relation: parent.Relation, Object: parent.Object}}))
			require.NoError(t, seed.Commit(r.ctx))
			seedBindingUpdateMethod(t, r, actor, target)
			managed := seedBindingAccessLabelAtScope(t, r, scope, "managed", "yes", "no")
			seedBindingAccessLabelAtScope(t, r, scope, "missing", "yes")
			seedMetadataActualApplySourceInScope(t, r, actor, scope, managed)

			losing := scopedGroupLifecycleBinding(t, r, scope, holder, "binding_nested_protected_reader", domain.Rule{
				Module: "iam", Resources: []string{"accessBinding"}, Verbs: []string{"get"},
				MatchAccessLabels: map[string]string{"managed": "yes"},
			})
			independent := scopedGroupLifecycleBinding(t, r, scope, holder, "binding_nested_ordinary_reader", domain.Rule{
				Module: "iam", Resources: []string{"accessBinding"}, Verbs: []string{"get"},
				MatchLabels: map[string]string{"ordinary": "yes"},
			})
			r = bindingFunctionalRequestRig(t, r, base)
			ops := bindingOperationRepo(t, r)
			var useCase *bindingapp.UpdateAccessBindingUseCase
			var noOpBarrier *bindingNoopPrepareBarrier
			if gen1 {
				seat, _, _ := roleActorFiniteLogin(t, r)
				noOpBarrier = &bindingNoopPrepareBarrier{started: make(chan struct{}), release: make(chan struct{}, 1)}
				cfg := seat.Config()
				cfg.ConnConfig.Tracer = multitracer.New(cfg.ConnConfig.Tracer, noOpBarrier)
				pool, err := pgxpool.NewWithConfig(r.ctx, cfg)
				require.NoError(t, err)
				t.Cleanup(pool.Close)
				install, err := r.admin.Begin(r.ctx)
				require.NoError(t, err)
				defer policyFixtureRollback(install)
				_, err = install.Exec(r.ctx, `SELECT kaname.authority_protocol_drain(); SELECT kaname.authority_binding_gen1_metadata_install_v1()`)
				require.NoError(t, err)
				require.NoError(t, install.Commit(r.ctx))
				require.NoError(t, owner.PrepareAuthorityBundle(r.ctx, r.bundle))
				writer, err := kanamepg.NewEnrolledBindingMetadataWriter(r.ctx, r.repo, kanamepg.New(pool, nil), r.bundle)
				require.NoError(t, err)
				require.NoError(t, owner.ActivateAuthorityBundle(r.ctx, r.bundle))
				_, err = pool.Exec(r.ctx, `UPDATE ONLY kaname.access_bindings SET access_labels='{"managed":"yes"}' WHERE id=$1`, target)
				requireAccessDefinitionSQLState(t, err, "42501")
				useCase = bindingapp.NewUpdateAccessBindingUseCase(r.repo, ops).WithEnrolledBindingMetadata(writer)
			} else {
				require.NoError(t, owner.PrepareAuthorityBundle(r.ctx, r.bundle))
				r.repo, _ = fullContractActivate(t, r)
				writers, err := kanamepg.NewGrantPolicyWriters(r.ctx, r.repo, r.bundle)
				require.NoError(t, err)
				diagnostic := &roleMutationDiagnostic{}
				t.Cleanup(func() {
					if t.Failed() {
						t.Logf("Binding.Update storage diagnostics: %s", diagnostic.snapshot())
					}
				})
				useCase = bindingapp.NewUpdateAccessBindingUseCase(r.repo, ops).
					WithBindingDecisions(&bindingMetadataFixtureRunner{GrantPolicyWriters: writers, diagnostic: diagnostic})
			}
			h := bindingapp.NewHandler(nil, nil, nil, nil, nil, nil, nil).WithUpdate(useCase)
			update := func(mask []string, ordinary, access map[string]string, want codes.Code) {
				t.Helper()
				r = bindingFunctionalRequestRig(t, r, base)
				op, err := h.Update(declarerCtx(r.ctx, actor), &iamv1.UpdateAccessBindingRequest{
					AccessBindingId: string(target), UpdateMask: &fieldmaskpb.FieldMask{Paths: mask},
					Labels: ordinary, AccessLabels: access,
				})
				require.NoError(t, err)
				done := awaitOperation(t, r.ctx, ops, op.GetId())
				if want == codes.OK {
					requireBindingOperationApplied(t, r, done, string(target))
				} else {
					require.NotNil(t, done.Error)
					require.Equal(t, int32(want), done.Error.Code, done.Error.Message)
				}
			}

			mixed := []string{"labels", "accessLabels"}
			update(mixed, map[string]string{"ordinary": "yes"}, map[string]string{"missing": "yes"}, codes.PermissionDenied)
			require.Empty(t, bindingRow(t, r, target).Labels)
			require.Empty(t, bindingRow(t, r, target).AccessLabels)
			update(mixed, map[string]string{"ordinary": "yes"}, map[string]string{"managed": "yes"}, codes.OK)
			readPhysicalState := func() string {
				t.Helper()
				var image string
				require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT jsonb_build_array(b.xmin::text,b.ctid::text,to_jsonb(b),
					(SELECT count(*) FROM ONLY kaname.audit_outbox WHERE event_payload->>'binding_id'=b.id),
					(SELECT count(*) FROM ONLY kaname.resource_reconcile_outbox WHERE object_type='iam.accessBinding' AND object_id=b.id))::text
					FROM ONLY kaname.access_bindings b WHERE b.id=$1`, target).Scan(&image))
				return image
			}
			beforeNoop := readPhysicalState()
			update([]string{"accessLabels"}, nil, map[string]string{"managed": "yes"}, codes.OK)
			require.Equal(t, beforeNoop, readPhysicalState())
			if noOpBarrier != nil {
				r = bindingFunctionalRequestRig(t, r, base)
				requireBindingNoopPreservesConcurrentProtection(t, r, h, declarerCtx(r.ctx, actor), ops, target, noOpBarrier)
			}
			engine := bindingStageEngine(t, r, nil)
			subject := "user:" + holder
			object := "iam_access_binding:" + string(target)
			for _, carrier := range []domain.AccessBindingID{target, losing, independent} {
				require.NoError(t, engine.ReconcileBinding(r.ctx, carrier))
			}
			require.True(t, ledgerHasTuple(t, r.ctx, r.runtime, losing, subject, "v_get", object),
				"protected selector must materialize the target in its native scope")
			require.True(t, ledgerHasTuple(t, r.ctx, r.runtime, independent, subject, "v_get", object),
				"ordinary selector must materialize the same target independently")
			for _, carrier := range []domain.AccessBindingID{losing, independent} {
				require.True(t, ledgerHasTuple(t, r.ctx, r.runtime, carrier, subject, "viewer", object))
			}
			require.True(t, factExists(t, r.ctx, r.admin, "iam_access_binding", string(target), "viewer", subject))
			var ownBefore string
			const ledger = `SELECT coalesce(jsonb_agg(to_jsonb(t) ORDER BY to_jsonb(t)::text),'[]'::jsonb)::text
 FROM ONLY kaname.access_binding_emitted_tuples t WHERE t.binding_id=$1`
			require.NoError(t, r.runtime.QueryRow(r.ctx, ledger, target).Scan(&ownBefore))
			var held []json.RawMessage
			require.NoError(t, json.Unmarshal([]byte(ownBefore), &held))
			require.NotEmpty(t, held)
			requireManagedBindingRead(t, r, subject, target)

			update([]string{"accessLabels"}, nil, nil, codes.OK)
			require.Equal(t, domain.Labels{"ordinary": "yes"}, bindingRow(t, r, target).Labels)
			requireManagedBindingRead(t, r, subject, target)
			requireBindingProjectionRead(t, r, subject, target, "viewer", relverdict.Allow, false)

			update(mixed, nil, map[string]string{"managed": "no"}, codes.OK)
			requireBindingProjectionRead(t, r, subject, target, "v_get", relverdict.Deny, false)
			requireBindingProjectionRead(t, r, subject, target, "viewer", relverdict.Deny, true)
			var pending bool
			require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT EXISTS(SELECT FROM ONLY kaname.authority_access_label_dirty_fact
 WHERE root_type='iam.accessBinding' AND root_id=$1 AND object_type='iam_access_binding' AND object_id=$1
   AND relation='viewer' AND subject=$2)`, target, subject).Scan(&pending))
			require.True(t, pending, "the committed generation must guard the exact physical tier")
			after := bindingRow(t, r, target)
			require.Equal(t, before.Subjects, after.Subjects)
			require.Equal(t, before.RoleID, after.RoleID)
			require.Equal(t, before.Target, after.Target)
			var ownAfter string
			require.NoError(t, r.runtime.QueryRow(r.ctx, ledger, target).Scan(&ownAfter))
			require.JSONEq(t, ownBefore, ownAfter)

			runner, err := kanamepg.NewResourceDecisionRunner(r.ctx, r.repo, r.bundle, authzguard.NewRelationWriteGate(delegationNativeDoor{r}))
			require.NoError(t, err)
			worker, err := runner.NewObjectReconciler(nil)
			require.NoError(t, err)
			resourcePublicRequireNoError(t, worker.ReconcileObject(r.ctx, "iam.accessBinding", string(target)))
			require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT EXISTS(SELECT FROM ONLY kaname.authority_access_label_dirty_root
 WHERE root_type='iam.accessBinding' AND root_id=$1)`, target).Scan(&pending))
			require.False(t, pending)
			requireBindingProjectionRead(t, r, subject, target, "v_get", relverdict.Deny, false)
			requireBindingProjectionRead(t, r, subject, target, "viewer", relverdict.Deny, false)
			require.False(t, ledgerHasTuple(t, r.ctx, r.runtime, losing, subject, "v_get", object))
			require.False(t, ledgerHasTuple(t, r.ctx, r.runtime, independent, subject, "v_get", object))
		})
	}
}
