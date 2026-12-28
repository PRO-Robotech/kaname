// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later
package pg_test

import (
	"context"
	"encoding/json"
	"log/slog"
	"testing"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding/reconcile"
	groupapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/group"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/authzcascade"
	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/personmarks"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	"github.com/PRO-Robotech/kaname/internal/service"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/types/known/fieldmaskpb"
)

func TestGroupGen1ProtectedMetadataApplyGrantAndImmediateRevoke(t *testing.T) {
	r, owner := writerProtocolRigBeforePreparation(t)
	fixtureCtx := context.WithoutCancel(r.ctx)
	g := seedGroup(t, r.ctx, owner, domain.AccountID(r.a), "gen1-protected-update")
	noncanonical := seedGroup(t, r.ctx, owner, domain.AccountID(r.a), "gen1-protected-foreign-parent")
	project := seedProject(t, r.ctx, owner, domain.AccountID(r.b), "gen1-protected-cross-scope")
	w, err := owner.Writer(r.ctx)
	require.NoError(t, err)
	defer func() { _ = w.Rollback(fixtureCtx) }()
	require.NoError(t, w.EmitFGARelationWrite(r.ctx, []service.RelationTuple{
		{User: "account:" + r.a, Relation: "account", Object: "iam_group:" + string(g.ID)},
		{User: "account:" + r.a, Relation: "account", Object: "iam_group:" + string(noncanonical.ID)},
	}))
	require.NoError(t, w.Commit(r.ctx))
	_, err = r.admin.Exec(r.ctx, `INSERT INTO kaname.resource_parent_edge(object_type,object_id,parent_type,parent_id,depth)
		VALUES('iam_group',$1,'project',$2,2)`, noncanonical.ID, project.ID)
	require.NoError(t, err)
	team := declareGroupCreationLabel(t, r, owner, r.a, "team")
	wrongDefinition := declareGroupCreationLabel(t, r, owner, r.b, "team")
	updateOnly := seedMemberUser(t, r.ctx, r.admin, r.a, "gen1-protected-update-apply")
	allow := seedMemberUser(t, r.ctx, r.admin, r.a, "gen1-protected-update-cover")
	wrongApply := seedMemberUser(t, r.ctx, r.admin, r.a, "gen1-protected-wrong-apply")
	seedMembership(t, r.ctx, r.admin, domain.UserID(wrongApply), domain.AccountID(r.b), "ACTIVE")
	applyOnly := seedMemberUser(t, r.ctx, r.admin, r.a, "gen1-protected-apply-only")
	lost := seedMemberUser(t, r.ctx, r.admin, r.a, "gen1-protected-lost")
	retained := seedMemberUser(t, r.ctx, r.admin, r.a, "gen1-protected-retained")
	_, err = r.admin.Exec(r.ctx, `UPDATE ONLY kaname.users SET email_verified_at=clock_timestamp()
		WHERE id=ANY($1::text[])`, []string{updateOnly, allow, wrongApply, applyOnly, lost, retained})
	require.NoError(t, err)
	for _, ec := range []struct {
		actor, definition, account string
		name                       domain.RoleName
	}{
		{updateOnly, team, r.a, "gen1_protected_update_only_apply"},
		{allow, team, r.a, "gen1_protected_cover_apply"},
		{wrongApply, wrongDefinition, r.b, "gen1_protected_other_apply"},
		{applyOnly, team, r.a, "gen1_protected_apply_only"},
	} {
		seedMetadataActualApplyForSubject(t, r, domain.Subject{Type: domain.SubjectTypeUser, ID: domain.SubjectID(ec.actor)},
			domain.ScopeAnchor{Type: "account", ID: ec.account}, ec.name, nil, ec.definition)
	}
	native := rolePolicyCatalog(t, r)
	seedReconciler := reconcile.New(kanamepg.NewReconcileAdapter(r.admin, native), slog.Default(), native)
	for _, id := range []domain.AccessBindingID{
		groupMetadataEditorBinding(t, r, updateOnly, "gen1_protected_update_only", "update"),
		groupMetadataEditorBinding(t, r, allow, "gen1_protected_cover", "update", "get"),
		groupMetadataEditorBinding(t, r, wrongApply, "gen1_protected_wrong_cover", "update", "get"),
	} {
		require.NoError(t, seedReconciler.ReconcileBinding(r.ctx, id))
	}
	selector := domain.Rule{Module: "iam", Resources: []string{"group"}, Verbs: []string{"get"}, MatchAccessLabels: map[string]string{"team": "private"}}
	lostBinding := groupLifecycleBinding(t, r, r.a, lost, "gen1_protected_lost_reader", selector)
	retainedBinding := groupLifecycleBinding(t, r, r.a, retained, "gen1_protected_retained_reader", selector)
	independent := groupLifecycleBinding(t, r, r.a, retained, "gen1_protected_other_reader", domain.Rule{
		Module: "iam", Resources: []string{"group"}, Verbs: []string{"get"}, MatchLabels: map[string]string{"display": "private"},
	})
	require.NoError(t, owner.PrepareAuthorityBundle(r.ctx, r.bundle))
	writer := enrolledGroupMetadata(t, r)
	var acl []bool
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT ARRAY[
		has_any_column_privilege(s.role_oid,'kaname.groups','UPDATE'),
		has_function_privilege(s.role_oid,'kaname.authority_scalar_sequence_finalize_v3()','EXECUTE'),
		has_function_privilege(s.runtime_oid,'kaname.authority_group_gen1_protected_write_v1(text,timestamptz)','EXECUTE')]
		FROM ONLY kaname.authority_role_actor_login s WHERE s.singleton`).Scan(&acl))
	require.Equal(t, []bool{false, false, false}, acl)
	checkerPlan, err := authzmodel.New(r.bundle.ModelSource())
	require.NoError(t, err)
	checker := authzcascade.WrapAdmitted(relverdict.NewPreparedAsker(r.runtime, checkerPlan), personmarks.New(r.runtime))
	ops, err := kanamepg.NewOperationRepo(r.runtime, shared.NewTerminalRefusalRepo(operations.NewRepo(r.runtime, "kaname")))
	require.NoError(t, err)
	h := groupapp.NewHandler(nil, groupapp.NewUpdateGroupUseCase(r.repo, ops), nil, nil, nil, nil, nil, nil).
		WithEnrolledGroupMetadata(writer)

	for _, phase := range []string{"prepared", "active"} {
		t.Run(phase, func(t *testing.T) {
			r := bindingFunctionalRequestRig(t, r, fixtureCtx)
			if phase == "active" {
				require.NoError(t, owner.ActivateAuthorityBundle(r.ctx, r.bundle))
			}
			lifecycleState(t, r, phase, map[string]string{"prepared": "compatibility", "active": "strict"}[phase])
			engine := bindingStageEngine(t, r, nil)
			check := func(subject string, want bool) {
				t.Helper()
				got, err := checker.Check(declarerCtx(r.ctx, subject), "user:"+subject, "v_get", "iam_group:"+string(g.ID))
				require.NoError(t, err)
				require.Equal(t, want, got)
			}
			snapshot := func(group domain.GroupID) string {
				t.Helper()
				var out string
				require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT jsonb_build_array(to_jsonb(g),g.xmin::text,g.ctid::text,
					(SELECT count(*) FROM kaname.audit_outbox WHERE event_type='iam.group.updated' AND event_payload->>'resource_id'=g.id),
					(SELECT count(*) FROM kaname.resource_reconcile_outbox WHERE object_type='iam.group' AND object_id=g.id AND event_type='mirror.upsert'),
					(SELECT count(*) FROM kaname.resource_journal WHERE resource_kind='iam_group' AND resource_id=g.id AND event_type='UPDATED'),
					(SELECT to_jsonb(d) FROM kaname.authority_access_label_dirty_root d WHERE d.root_type='iam.group' AND d.root_id=g.id))::text
					FROM ONLY kaname.groups g WHERE id=$1`, group).Scan(&out))
				return out
			}
			counts := func(snapshot string) []int {
				t.Helper()
				var parts []json.RawMessage
				require.NoError(t, json.Unmarshal([]byte(snapshot), &parts))
				require.Len(t, parts, 7)
				out := make([]int, 3)
				for i := range out {
					require.NoError(t, json.Unmarshal(parts[3+i], &out[i]))
				}
				return out
			}
			checkOutputs := func(before, after string) {
				t.Helper()
				baseline := counts(before)
				require.Equal(t, []int{baseline[0] + 1, baseline[1] + 1, baseline[2] + 1}, counts(after))
			}
			run := func(actor string, id domain.GroupID, protected, ordinary map[string]string, want codes.Code) *iamv1.Group {
				t.Helper()
				mask := []string{"accessLabels"}
				if ordinary != nil {
					mask = append(mask, "labels")
				}
				op, err := h.Update(declarerCtx(r.ctx, actor), &iamv1.UpdateGroupRequest{
					GroupId: string(id), AccessLabels: protected, Labels: ordinary, UpdateMask: &fieldmaskpb.FieldMask{Paths: mask},
				})
				require.NoError(t, err)
				done := awaitOperation(t, r.ctx, ops, op.GetId())
				requireResourceOperationEffect(t, r, done.ID, want == codes.OK)
				if want != codes.OK {
					require.NotNil(t, done.Error)
					require.Equal(t, int32(want), done.Error.Code, done.Error.Message)
					return nil
				}
				require.Nil(t, done.Error)
				result := new(iamv1.Group)
				require.NoError(t, done.Response.UnmarshalTo(result))
				return result
			}
			protected := map[string]string{"team": "private"}
			display := map[string]string{"display": "private"}
			before := snapshot(g.ID)
			for _, actor := range []string{applyOnly, updateOnly, allow, wrongApply} {
				canUpdate, err := checker.Check(declarerCtx(r.ctx, actor), "user:"+actor, "v_update", "iam_group:"+string(g.ID))
				require.NoError(t, err)
				require.Equal(t, actor != applyOnly, canUpdate)
			}
			for _, actor := range []string{applyOnly, wrongApply, updateOnly} {
				run(actor, g.ID, protected, display, codes.PermissionDenied)
				require.JSONEq(t, before, snapshot(g.ID))
			}
			other := snapshot(noncanonical.ID)
			run(allow, noncanonical.ID, protected, display, codes.PermissionDenied)
			require.JSONEq(t, other, snapshot(noncanonical.ID))
			updated := run(allow, g.ID, protected, display, codes.OK)
			require.Equal(t, protected, updated.AccessLabels)
			require.Equal(t, display, updated.Labels)
			accepted := snapshot(g.ID)
			checkOutputs(before, accepted)
			run(allow, g.ID, protected, nil, codes.OK)
			require.JSONEq(t, accepted, snapshot(g.ID))

			for _, id := range []domain.AccessBindingID{lostBinding, retainedBinding, independent} {
				require.NoError(t, engine.ReconcileBinding(r.ctx, id))
			}
			check(lost, true)
			check(retained, true)
			cleared := run(updateOnly, g.ID, nil, nil, codes.OK)
			require.Empty(t, cleared.AccessLabels)
			require.Equal(t, display, cleared.Labels)
			checkOutputs(accepted, snapshot(g.ID))
			// The old ledger still has its producer. Effective Check observes the
			// same commit's freshness and preserves the separate active holder.
			require.True(t, ledgerHasTuple(t, r.ctx, r.runtime, lostBinding, "user:"+lost, "v_get", "iam_group:"+string(g.ID)))
			check(lost, false)
			check(retained, true)
			for _, id := range []domain.AccessBindingID{lostBinding, retainedBinding, independent} {
				require.NoError(t, engine.ReconcileBinding(r.ctx, id))
			}
		})
	}
}
