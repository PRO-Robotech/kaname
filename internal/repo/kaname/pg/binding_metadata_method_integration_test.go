// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"log/slog"
	"testing"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/corelib/operations"
	bindingapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding/reconcile"
	"github.com/PRO-Robotech/kaname/internal/clients"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/service"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func seedBindingUpdateMethod(t *testing.T, r protocolRig, actor string, targets ...domain.AccessBindingID) domain.AccessBindingID {
	t.Helper()
	require.NotEmpty(t, targets)
	first := bindingRow(t, r, targets[0])
	scope := domain.ScopeAnchor{Type: string(first.ResourceType), ID: first.ResourceID}
	names := make([]string, 0, len(targets))
	for _, target := range targets {
		names = append(names, string(target))
	}
	method := scopedGroupLifecycleBinding(t, r, scope, actor, "binding_update_"+ids.NewID("rol"),
		domain.Rule{Module: "iam", Resources: []string{"accessBinding"}, ResourceNames: names, Verbs: []string{"update"}})
	source := rolePolicyCatalog(t, r)
	engine := reconcile.New(kanamepg.NewReconcileAdapter(r.admin, source), slog.Default(), source)
	require.NoError(t, engine.ReconcileBinding(r.ctx, method))
	// A durable role alone does not make the method visible on a binding object.
	for _, target := range targets {
		require.True(t, ledgerHasTuple(t, r.ctx, r.admin, method, "user:"+actor, "v_update", "iam_access_binding:"+string(target)))
	}
	return method
}

func TestBindingMetadataRequiresHeldTargetUpdateMethod(t *testing.T) {
	for _, profile := range []string{"enrolled_gen1", "static_full", "published_full"} {
		t.Run(profile, func(t *testing.T) {
			r, owner := writerProtocolRigBeforePreparation(t)
			base := context.WithoutCancel(r.ctx)
			actorID := seedMemberUser(t, r.ctx, r.admin, r.a, "binding-method-project-admin")
			holder := seedMemberUser(t, r.ctx, r.admin, r.a, "binding-method-holder")
			_, err := r.admin.Exec(r.ctx, `UPDATE kaname.users SET email_verified_at=clock_timestamp() WHERE id=ANY($1::text[])`, []string{actorID, holder})
			require.NoError(t, err)
			actor := domain.Subject{Type: domain.SubjectTypeUser, ID: domain.SubjectID(actorID)}
			project := kac127SeedProject(t, r.ctx, r.admin, r.a, "bind-edit")
			scope := domain.ScopeAnchor{Type: "project", ID: project}
			makeBinding := func(name string) domain.AccessBindingID {
				return scopedGroupLifecycleBinding(t, r, scope, holder, name,
					domain.Rule{Module: "iam", Resources: []string{"group"}, Verbs: []string{"get"}})
			}
			target, sibling := makeBinding("binding_method_target"), makeBinding("binding_method_sibling")
			// Fixture inserts bypass public Create. Emit its structural parent facts
			// so the negative method check observes the real hierarchy of each target.
			w, err := owner.Writer(r.ctx)
			require.NoError(t, err)
			defer policyFixtureRollback(w)
			parents := make([]service.RelationTuple, 0, 2)
			for _, id := range []domain.AccessBindingID{target, sibling} {
				parent, ok := bindingRow(t, r, id).StructuralParent()
				require.True(t, ok)
				parents = append(parents, service.RelationTuple{User: parent.User, Relation: parent.Relation, Object: parent.Object})
			}
			require.NoError(t, w.EmitFGARelationWrite(r.ctx, parents))
			require.NoError(t, w.Commit(r.ctx))

			adminBinding := scopedGroupLifecycleBinding(t, r, scope, actorID, "binding_method_scope_admin",
				domain.Rule{Module: "iam", Resources: []string{"project"}, Verbs: []string{"*"}})
			source := rolePolicyCatalog(t, r)
			engine := reconcile.New(kanamepg.NewReconcileAdapter(r.admin, source), slog.Default(), source)
			require.NoError(t, engine.ReconcileBinding(r.ctx, adminBinding))
			require.True(t, ledgerHasTuple(t, r.ctx, r.admin, adminBinding, "user:"+actorID, "admin", "project:"+project))
			method := seedBindingUpdateMethod(t, r, actorID, target)
			door := delegationNativeDoor{r: r}
			check := func(relation, object string, want bool) {
				t.Helper()
				allowed, err := door.Check(r.ctx, "user:"+actorID, relation, object)
				require.NoError(t, err)
				require.Equal(t, want, allowed)
			}
			check("admin", "project:"+project, true)
			check("v_update", "iam_access_binding:"+string(target), true)
			check("v_update", "iam_access_binding:"+string(sibling), false)

			ops := operations.NewRepo(r.runtime, "kaname")
			update := bindingapp.NewUpdateAccessBindingUseCase(r.repo, ops)
			var tryMutation func(context.Context) error
			if profile != "enrolled_gen1" {
				var contract *kanamepg.FullWriterContract
				if profile == "published_full" {
					publication, err := owner.BootstrapCatalogPublication(r.ctx, r.bundle, nil)
					require.NoError(t, err)
					contract, err = kanamepg.NewPublishedFullWriterContract(r.ctx, r.repo, publication)
					require.NoError(t, err)
					r.repo, err = r.repo.WithFullWriterContract(contract)
					require.NoError(t, err)
					r.bundle = publication.Bundle
				} else {
					require.NoError(t, owner.PrepareAuthorityBundle(r.ctx, r.bundle))
					r.repo, contract = fullContractActivate(t, r)
				}
				r.ctx = contract.Context(r.ctx)
				base = context.WithoutCancel(r.ctx)
				writers, err := kanamepg.NewGrantPolicyWriters(r.ctx, r.repo, r.bundle)
				require.NoError(t, err)
				update = bindingapp.NewUpdateAccessBindingUseCase(r.repo, ops).WithBindingDecisions(writers)
				tryMutation = func(ctx context.Context) error {
					return writers.RunBindingMetadataDecision(ctx, actor, kaname.BindingMetadataDecision{ID: target, ApplyDeletionProtection: true},
						func(context.Context, kaname.SemanticAuthorityWriter, domain.AccessBinding, domain.Role) error {
							t.Error("the protected body must not run after withdrawal of the target method")
							return kaname.ErrInvalidAuthorityFencePlan
						})
				}
			} else {
				pool, _, _ := roleActorFiniteLogin(t, r)
				tx, err := r.admin.Begin(r.ctx)
				require.NoError(t, err)
				defer policyFixtureRollback(tx)
				_, err = tx.Exec(r.ctx, `SELECT kaname.authority_protocol_drain()`)
				require.NoError(t, err)
				_, err = tx.Exec(r.ctx, `SELECT kaname.authority_binding_gen1_metadata_install_v1()`)
				require.NoError(t, err)
				require.NoError(t, tx.Commit(r.ctx))
				require.NoError(t, owner.PrepareAuthorityBundle(r.ctx, r.bundle))
				writer, err := kanamepg.NewEnrolledBindingMetadataWriter(r.ctx, r.repo, kanamepg.New(pool, nil), r.bundle)
				require.NoError(t, err)
				update.WithEnrolledBindingMetadata(writer)
				tryMutation = func(ctx context.Context) error {
					_, _, err := writer.UpdateBindingMetadata(ctx, actor, kaname.BindingMetadataDecision{ID: target, ApplyDeletionProtection: true})
					return err
				}
				require.NoError(t, owner.ActivateAuthorityBundle(r.ctx, r.bundle))
			}

			r = bindingFunctionalRequestRig(t, r, base)
			ctx := declarerCtx(r.ctx, actorID)
			op, err := update.Execute(ctx, sibling, []string{"deletion_protection"}, true, nil)
			require.Nil(t, op)
			require.Equal(t, codes.PermissionDenied, status.Code(err))
			require.False(t, bindingRow(t, r, sibling).DeletionProtection)
			op, err = update.Execute(ctx, target, []string{"deletion_protection"}, true, nil)
			require.NoError(t, err)
			require.Nil(t, awaitOperation(t, r.ctx, ops, op.ID).Error)
			require.True(t, bindingRow(t, r, target).DeletionProtection)

			r = bindingFunctionalRequestRig(t, r, base)
			participant := withdrawalParticipant(t, r, nil)
			revoker := bindingPublicOwner(t, r)
			withdrawn, err := participant.WithdrawBinding(declarerCtx(r.ctx, revoker), method, kaname.BindingWithdrawalRevoke, revoker,
				func(context.Context, kaname.Writer, clients.RelationStore, domain.AccessBinding) error { return nil },
				func(context.Context, kaname.Writer, domain.AccessBinding) error { return nil })
			require.NoError(t, err)
			require.Equal(t, domain.AccessBindingStatusRevoked, withdrawn.Status)
			check("admin", "project:"+project, true)
			check("v_update", "iam_access_binding:"+string(target), false)
			// Call the mutation entry directly after earlier successful admission.
			require.ErrorIs(t, tryMutation(declarerCtx(r.ctx, actorID)), iamerr.ErrPermissionDenied)
			require.True(t, bindingRow(t, r, target).DeletionProtection)
		})
	}
}
