// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package access_binding_test

import (
	"context"
	"log/slog"
	"testing"

	accessbindingapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding"
	roleapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/role"
	"github.com/PRO-Robotech/kaname/internal/catalog"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
)

// Барьер проходит после синхронного допуска Role.Update и до открытия
// писателя, который повторно проверяет покрытие всех правил роли.
type fbRoleRevokeUpdateFactory struct {
	*fbRaceFactories
	before *fbRaceGate
}

func (f *fbRoleRevokeUpdateFactory) RoleMutationWriter(ctx context.Context, req kaname.RoleMutationRequest, actor domain.Subject) (kaname.SemanticAuthorityWriter, error) {
	if err := f.before.hold(ctx); err != nil {
		return nil, err
	}
	return f.fbRaceFactories.RoleMutationWriter(ctx, req, actor)
}

func TestFullBind_RoleExpansionAndSourceRevokeSerialize(t *testing.T) {
	for _, order := range []string{"update_commits_first", "revoke_commits_first"} {
		t.Run(order, func(t *testing.T) {
			w := newFBRaceWorld(t)
			initialRules := []*iamv1.Rule{fullBindBoxRule("get")}
			role := w.role("fb_role_revoke_proposed", initialRules...)
			coverage := w.role("fb_role_revoke_coverage", fullBindBoxRule("get", "update"))
			method := w.role("fb_role_revoke_method", &iamv1.Rule{
				Module: "iam", Resources: []string{"role"}, Verbs: []string{"update"}, ResourceNames: []string{string(role)},
			})
			sourceReq := fbStructuredRequest(userSubject(w.usrD), coverage, "project", string(w.prjA))
			source := w.grantRace(sourceReq)
			w.grantRace(fbStructuredRequest(userSubject(w.usrD), method, "account", string(w.accA)))
			recipientReq := fbStructuredRequest(userSubject(w.usrE), role, "project", string(w.prjA))
			recipientBinding := w.grantRace(recipientReq)
			actor, recipient := "user:"+string(w.usrD), "user:"+string(w.usrE)
			w.noScopeAdmin(actor)
			w.native(actor, "admin", "iam_role", string(role), relverdict.Deny)
			w.native(actor, "v_update", "iam_role", string(role), relverdict.Allow)
			w.capability(actor, role, "project", string(w.prjA), relverdict.Deny)
			w.native(actor, "v_get", atcBoxType, atcB1, relverdict.Allow)
			w.native(actor, "v_update", atcBoxType, atcB1, relverdict.Allow)
			w.native(recipient, "v_get", atcBoxType, atcB1, relverdict.Allow)
			w.native(recipient, "v_update", atcBoxType, atcB1, relverdict.Deny)
			require.NoError(t, w.rec.ReconcileBinding(w.ctx, w.ownerBinding))
			w.native("user:"+string(w.usrA), accessbindingapp.RemovalRelation, accessbindingapp.RemovalObjectType, string(source), relverdict.Allow)

			roleRows := &fbRoleMutationWorld{fullBindWorld: w.fullBindWorld, callbacks: w.callbacks}
			roleRows.assertRules(role, initialRules)
			_, initialVersion := roleRows.stored(role)
			updateReq := fbRoleRulesUpdate(role, "get", "update")
			updateReq.ResourceVersion = initialVersion
			beforeOperations := w.operationCount()
			h := newFBRaceHarness(w)
			updateFirst := order == "update_commits_first"
			factory := &fbRoleRevokeUpdateFactory{fbRaceFactories: &fbRaceFactories{GrantPolicyWriters: w.writers, t: t, life: h.ctx}}
			if updateFirst {
				factory.gate = h.gate()
			} else {
				factory.before = h.gate()
			}
			updateUC := roleapp.NewUpdateRoleUseCase(w.repo, w.ops, catalog.Fixed{F: w.facts}).
				WithRegisteredKeys(kanamepg.NewRegisteredKeys(w.pool)).WithGrantReferencePlans(w.plans).
				WithTupleReconciler(accessbindingapp.NewRoleTupleReconciler()).
				WithMembershipFanout(&fbRoleFanout{RulesMembershipFanout: accessbindingapp.NewRoleMembershipFanout(w.repo, w.rec), callbacks: w.callbacks}).
				WithGrantAuthority(accessbindingapp.NewScopeGrantAuthority(w.repo, w.door)).
				WithRoleAuthorityWriter(factory).WithRoleUpdateAuthorityAdmission(w.writers)
			roles := roleapp.NewHandler(nil, updateUC, nil, nil, nil)
			update := h.run(func(ctx context.Context) (string, string, error) {
				op, err := roles.Update(asUser(ctx, w.usrD), updateReq)
				return op.GetId(), "", err
			}, "fb.role.rules", string(role))

			var updatePID int
			if updateFirst {
				updatePID = h.writerPID(factory.gate)
			} else {
				factory.before.await(t)
			}
			revokeCommit := h.gate()
			revokeUC := accessbindingapp.NewRevokeAccessBindingUseCase(w.repo, w.ops).
				WithRelationStore(w.door, slog.Default()).
				WithBindingWithdrawal(&fbRaceWithdrawal{BindingWithdrawalRunner: w.stages, life: h.ctx, gate: revokeCommit})
			bindings := accessbindingapp.NewHandler(nil, nil, nil, nil, nil, nil, nil).WithRevoke(revokeUC)
			revoke := h.run(func(ctx context.Context) (string, string, error) {
				op, err := bindings.Revoke(asUser(ctx, w.usrA), &iamv1.RevokeAccessBindingRequest{AccessBindingId: string(source)})
				return op.GetId(), "", err
			})

			if updateFirst {
				h.lockWait(updatePID)
				factory.gate.release()
				revokeCommit.await(t)
				// Новые правила уже видны в PostgreSQL, а отзыв ещё держится перед фиксацией.
				roleRows.assertRules(role, updateReq.GetRules())
				w.bindingRows(source, sourceReq)
			} else {
				revokePID := h.writerPID(revokeCommit)
				factory.before.release()
				h.lockWait(revokePID)
			}
			revokeCommit.release()
			h.result(revoke, codes.OK, "")

			if updateFirst {
				h.result(update, codes.OK, "")
				_, finalVersion := roleRows.stored(role)
				require.NotEqual(t, initialVersion, finalVersion)
				roleRows.assertRules(role, updateReq.GetRules())
				w.native(recipient, "v_update", atcBoxType, atcB1, relverdict.Allow)
			} else {
				h.result(update, codes.PermissionDenied, "Grant authority denied")
				_, finalVersion := roleRows.stored(role)
				require.Equal(t, initialVersion, finalVersion)
				roleRows.assertRules(role, initialRules)
				w.native(recipient, "v_update", atcBoxType, atcB1, relverdict.Deny)
			}
			var state string
			var revoked bool
			require.NoError(t, w.pool.QueryRow(w.ctx, `SELECT status, revoked_at IS NOT NULL FROM kaname.access_bindings WHERE id=$1`, source).Scan(&state, &revoked))
			require.Equal(t, "REVOKED", state)
			require.True(t, revoked)
			w.native(actor, "v_get", atcBoxType, atcB1, relverdict.Deny)
			w.native(actor, "v_update", atcBoxType, atcB1, relverdict.Deny)
			w.native(actor, "v_update", "iam_role", string(role), relverdict.Allow)
			w.bindingRows(recipientBinding, recipientReq)
			w.native(recipient, "v_get", atcBoxType, atcB1, relverdict.Allow)
			require.Equal(t, beforeOperations+2, w.operationCount())
		})
	}
}
