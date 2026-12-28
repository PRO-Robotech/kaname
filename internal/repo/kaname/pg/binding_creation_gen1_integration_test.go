// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/corelib/operations"
	bindingapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	ab "github.com/PRO-Robotech/kaname/internal/repo/kaname/access_binding"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestEnrolledGen1BindingProtectedCreateUsesExactNativeScope(t *testing.T) {
	for _, phase := range []string{"prepared", "active"} {
		for _, kind := range []string{"account", "project", "cluster"} {
			t.Run(phase+"/"+kind, func(t *testing.T) {
				r, owner := writerProtocolRigBeforePreparation(t)
				base := context.WithoutCancel(r.ctx)
				actor := groupCreationOwner(t, r, owner)
				recipient := seedMemberUser(t, r.ctx, r.admin, r.a, "binding-gen1-create-recipient")
				second := seedMemberUser(t, r.ctx, r.admin, r.a, "binding-gen1-create-second")
				holder := seedMemberUser(t, r.ctx, r.admin, r.a, "binding-gen1-create-holder")
				allowBindingCreateTestActors(t, r, actor, recipient, second, holder)
				scope := domain.ScopeAnchor{Type: "account", ID: r.a}
				sibling := domain.ScopeAnchor{Type: "account", ID: r.b}
				if kind != "account" {
					scope, sibling = seedManagedBindingTestScope(t, r, kind, actor)
				}
				local := seedBindingAccessLabelAtScope(t, r, scope, "local", "yes")
				// The actor holds Apply in another scope for the same key.
				seedBindingAccessLabelAtScope(t, r, scope, "wrong", "yes")
				foreign := seedBindingAccessLabelAtScope(t, r, sibling, "wrong", "yes")
				seedMetadataActualApplySourceInScope(t, r, actor, scope, local)
				seedMetadataActualApplyForSubject(t, r, domain.Subject{Type: domain.SubjectTypeUser, ID: domain.SubjectID(actor)},
					sibling, "binding_gen1_wrong_scope_apply", nil, foreign)
				// Holding the exact Apply capability alone does not give an ordinary Create grant.
				seedMetadataActualApplyForSubject(t, r, domain.Subject{Type: domain.SubjectTypeUser, ID: domain.SubjectID(holder)},
					scope, "binding_gen1_apply_only", nil, local)
				carrier := scopedGroupLifecycleBinding(t, r, scope, holder, "binding_gen1_created_role", domain.Rule{
					Module: "iam", Resources: []string{"accessBinding"}, Verbs: []string{"get"},
					MatchAccessLabels: map[string]string{"local": "yes"},
				})
				role := bindingRow(t, r, carrier).RoleID
				r = bindingFunctionalRequestRig(t, r, base)
				writer, login := prepareGen1BindingCreation(t, r, owner, phase)
				var parentInsert, childInsert, fullPrepare, ordinaryApply bool
				require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT
					has_any_column_privilege($1,'kaname.access_bindings','INSERT'),
					has_any_column_privilege($1,'kaname.access_binding_subjects','INSERT'),
					has_function_privilege($1,'kaname.authority_binding_sequence_prepare_v3(text,jsonb)','EXECUTE'),
					has_function_privilege($2,'kaname.authority_binding_gen1_create_apply_v1(timestamptz)','EXECUTE')`,
					login, r.role).Scan(&parentInsert, &childInsert, &fullPrepare, &ordinaryApply))
				require.False(t, parentInsert || childInsert || fullPrepare || ordinaryApply)

				ops := bindingOperationRepo(t, r)
				create := bindingapp.NewCreateAccessBindingUseCase(r.repo, ops, rolePolicyCatalog(t, r))
				h := bindingapp.NewHandler(create, nil, nil, nil, nil, nil, nil)
				h.WithEnrolledBindingCreation(writer)
				req := &iamv1.CreateAccessBindingRequest{
					RoleId: string(role), ScopeType: "iam." + kind, ScopeId: scope.ID,
					Target:   &iamv1.AccessTarget{Target: &iamv1.AccessTarget_AllInScope{AllInScope: &iamv1.AccessTargetAllInScope{}}},
					Subjects: []*iamv1.Subject{{Type: iamv1.SubjectType_SUBJECT_TYPE_USER, Id: recipient}, {Type: iamv1.SubjectType_SUBJECT_TYPE_USER, Id: second}},
					Labels:   map[string]string{"local": "display"}, AccessLabels: map[string]string{"local": "yes"},
					DeletionProtection: true,
				}
				r = bindingFunctionalRequestRig(t, r, base)
				op, err := h.Create(declarerCtx(r.ctx, holder), req)
				require.Equal(t, codes.PermissionDenied, status.Code(err), "%v", err)
				require.Nil(t, op)

				r = bindingFunctionalRequestRig(t, r, base)
				req.AccessLabels = map[string]string{"wrong": "yes"}
				op, err = h.Create(declarerCtx(r.ctx, actor), req)
				require.Equal(t, codes.PermissionDenied, status.Code(err), "%v", err)
				require.Nil(t, op)

				r = bindingFunctionalRequestRig(t, r, base)
				req.AccessLabels = map[string]string{"local": "yes"}
				op, err = h.Create(declarerCtx(r.ctx, actor), req)
				require.NoError(t, err)
				done := awaitOperation(t, r.ctx, ops, op.Id)
				var meta iamv1.CreateAccessBindingMetadata
				require.NoError(t, op.GetMetadata().UnmarshalTo(&meta))
				requireBindingOperationApplied(t, r, done, meta.AccessBindingId)
				requireBindingCreateEffects(t, r, meta.AccessBindingId, actor, scope, []string{recipient, second}, true)
				row := bindingRow(t, r, domain.AccessBindingID(meta.AccessBindingId))
				require.Equal(t, scope, domain.ScopeAnchor{Type: string(row.ResourceType), ID: row.ResourceID})
				require.Equal(t, domain.Labels{"local": "display"}, row.Labels)
				require.Equal(t, domain.Labels{"local": "yes"}, row.AccessLabels)
				require.Equal(t, []domain.Subject{{Type: domain.SubjectTypeUser, ID: domain.SubjectID(recipient)},
					{Type: domain.SubjectTypeUser, ID: domain.SubjectID(second)}}, row.Subjects)
				require.Equal(t, domain.UserID(actor), row.GrantedByUserID)
				require.True(t, row.DeletionProtection)
			})
		}
	}
}

func TestEnrolledGen1BindingProtectedCreateSeparatesApplyAndTransfer(t *testing.T) {
	r, owner := writerProtocolRigBeforePreparation(t)
	base := context.WithoutCancel(r.ctx)
	actorID := groupCreationOwner(t, r, owner)
	recipient := seedMemberUser(t, r.ctx, r.admin, r.a, "binding-gen1-transfer-recipient")
	holder := seedMemberUser(t, r.ctx, r.admin, r.a, "binding-gen1-transfer-holder")
	allowBindingCreateTestActors(t, r, actorID, recipient, holder)
	actor := domain.Subject{Type: domain.SubjectTypeUser, ID: domain.SubjectID(actorID)}
	carrier := domain.Subject{Type: domain.SubjectTypeUser, ID: domain.SubjectID(holder)}
	scope := domain.ScopeAnchor{Type: "account", ID: r.a}
	own := seedBindingAccessLabelAtScope(t, r, scope, "own", "yes")
	eligible := seedBindingAccessLabelAtScope(t, r, scope, "transfer", "yes")
	missing := seedBindingAccessLabelAtScope(t, r, scope, "missing", "yes")
	seedMetadataActualApplyForSubject(t, r, actor, scope, "binding_gen1_transfer_issuer", nil, own, eligible)
	allowed := seedMetadataActualApplyForSubject(t, r, carrier, scope, "binding_gen1_transfer_allowed", nil, eligible)
	denied := seedMetadataActualApplyForSubject(t, r, carrier, scope, "binding_gen1_transfer_denied", nil, missing)
	allowedRole, deniedRole := bindingRow(t, r, allowed).RoleID, bindingRow(t, r, denied).RoleID

	r = bindingFunctionalRequestRig(t, r, base)
	writer, _ := prepareGen1BindingCreation(t, r, owner, "prepared")
	ops := operations.NewRepo(r.runtime, "kaname")
	create := bindingapp.NewCreateAccessBindingUseCase(r.repo, ops, rolePolicyCatalog(t, r)).WithEnrolledBindingCreation(writer)
	binding := domain.AccessBinding{
		RoleID: deniedRole, ResourceType: "account", ResourceID: r.a, Scope: domain.ScopeAccount,
		Target:       domain.AccessTarget{AllInScope: true},
		Subjects:     []domain.Subject{{Type: domain.SubjectTypeUser, ID: domain.SubjectID(recipient)}},
		AccessLabels: domain.Labels{"own": "yes"},
	}
	r = bindingFunctionalRequestRig(t, r, base)
	op, err := create.Execute(declarerCtx(r.ctx, actorID), binding)
	require.Equal(t, codes.PermissionDenied, status.Code(err), "%v", err)
	require.Nil(t, op)

	r = bindingFunctionalRequestRig(t, r, base)
	binding.RoleID = allowedRole
	op, err = create.Execute(declarerCtx(r.ctx, actorID), binding)
	require.NoError(t, err)
	done := awaitOperation(t, r.ctx, ops, op.ID)
	require.Nil(t, done.Error)
	var meta iamv1.CreateAccessBindingMetadata
	require.NoError(t, op.Metadata.UnmarshalTo(&meta))
	requireBindingCreateEffects(t, r, meta.AccessBindingId, actorID, scope, []string{recipient}, true)
}

func TestEnrolledGen1BindingProtectedCreateAuthorizationDoesNotAllocate(t *testing.T) {
	r, owner := writerProtocolRigBeforePreparation(t)
	base := context.WithoutCancel(r.ctx)
	actorID := groupCreationOwner(t, r, owner)
	recipient := seedMemberUser(t, r.ctx, r.admin, r.a, "binding-gen1-read-only-recipient")
	holder := seedMemberUser(t, r.ctx, r.admin, r.a, "binding-gen1-read-only-holder")
	allowBindingCreateTestActors(t, r, actorID, recipient, holder)
	actor := domain.Subject{Type: domain.SubjectTypeUser, ID: domain.SubjectID(actorID)}
	carrier := domain.Subject{Type: domain.SubjectTypeUser, ID: domain.SubjectID(holder)}
	scope := domain.ScopeAnchor{Type: "account", ID: r.a}
	own := seedBindingAccessLabelAtScope(t, r, scope, "own", "yes")
	eligible := seedBindingAccessLabelAtScope(t, r, scope, "transfer", "yes")
	missing := seedBindingAccessLabelAtScope(t, r, scope, "missing", "yes")
	seedMetadataActualApplyForSubject(t, r, actor, scope, "binding_read_only_issuer", nil, own, eligible)
	allowed := seedMetadataActualApplyForSubject(t, r, carrier, scope, "binding_read_only_allowed", nil, eligible)
	denied := seedMetadataActualApplyForSubject(t, r, carrier, scope, "binding_read_only_denied", nil, missing)
	goodRole, deniedRole := bindingRow(t, r, allowed).RoleID, bindingRow(t, r, denied).RoleID

	r = bindingFunctionalRequestRig(t, r, base)
	writer, _ := prepareGen1BindingCreation(t, r, owner, "prepared")
	sequenceState := func() string {
		t.Helper()
		var value string
		require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT concat_ws('|',
			(SELECT last_value||':'||is_called FROM kaname.resource_journal_sequence_no_seq),
			(SELECT last_value||':'||is_called FROM kaname.fga_outbox_id_seq),
			(SELECT last_value||':'||is_called FROM kaname.resource_reconcile_outbox_id_seq),
			(SELECT last_value||':'||is_called FROM kaname.subject_change_outbox_id_seq))`).Scan(&value))
		return value
	}
	for _, tc := range []struct {
		name string
		role domain.RoleID
		key  domain.LabelKey
		want error
	}{
		{"both", goodRole, "own", nil},
		{"own-apply-missing", goodRole, "missing", iamerr.ErrPermissionDenied},
		{"transfer-apply-missing", deniedRole, "own", iamerr.ErrPermissionDenied},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r = bindingFunctionalRequestRig(t, r, base)
			id := ids.NewID(domain.PrefixAccessBinding)
			b := domain.AccessBinding{
				ID: domain.AccessBindingID(id), GrantedByUserID: domain.UserID(actorID), RoleID: tc.role,
				ResourceType: "account", ResourceID: r.a, Scope: domain.ScopeAccount, Target: domain.AccessTarget{AllInScope: true},
				SubjectType: domain.SubjectTypeUser, SubjectID: domain.SubjectID(recipient),
				Subjects:     []domain.Subject{{Type: domain.SubjectTypeUser, ID: domain.SubjectID(recipient)}},
				AccessLabels: domain.Labels{tc.key: "yes"},
			}
			before := sequenceState()
			err := writer.CheckProtectedBindingCreation(r.ctx, actor, b, testBindingCreatePointer)
			require.ErrorIs(t, err, tc.want)
			require.Equal(t, before, sequenceState())
			requireBindingCreateEffects(t, r, id, actorID, scope, []string{recipient}, false)
		})
	}
}

func TestEnrolledGen1BindingProtectedCreateAllowsReconcileACKDuringApplyHold(t *testing.T) {
	r, owner := writerProtocolRigBeforePreparation(t)
	base := context.WithoutCancel(r.ctx)
	actor := groupCreationOwner(t, r, owner)
	recipient := seedMemberUser(t, r.ctx, r.admin, r.a, "binding-gen1-ack-recipient")
	holder := seedMemberUser(t, r.ctx, r.admin, r.a, "binding-gen1-ack-holder")
	allowBindingCreateTestActors(t, r, actor, recipient, holder)
	scope := domain.ScopeAnchor{Type: "account", ID: r.a}
	definition := seedBindingAccessLabelAtScope(t, r, scope, "local", "yes")
	seedMetadataActualApplySourceInScope(t, r, actor, scope, definition)
	carrier := scopedGroupLifecycleBinding(t, r, scope, holder, "binding_gen1_ack_role", domain.Rule{
		Module: "iam", Resources: []string{"accessBinding"}, Verbs: []string{"get"},
		MatchAccessLabels: map[string]string{"local": "yes"},
	})
	role := bindingRow(t, r, carrier).RoleID
	var pending int64
	require.NoError(t, r.admin.QueryRow(r.ctx, `INSERT INTO kaname.resource_reconcile_outbox(object_type,object_id,event_type)
		VALUES('iam.group',$1,'mirror.upsert') RETURNING id`, ids.NewID("grp")).Scan(&pending))

	r = bindingFunctionalRequestRig(t, r, base)
	writer, login := prepareGen1BindingCreation(t, r, owner, "active")
	r = bindingFunctionalRequestRig(t, r, base)
	lock, err := r.admin.Begin(r.ctx)
	require.NoError(t, err)
	lifecycleRollback(t, lock)
	var blockerPID int32
	require.NoError(t, lock.QueryRow(r.ctx, `SELECT pg_backend_pid() FROM ONLY kaname.users WHERE id=$1 FOR UPDATE`, actor).Scan(&blockerPID))
	id := ids.NewID(domain.PrefixAccessBinding)
	b := domain.AccessBinding{
		ID: domain.AccessBindingID(id), GrantedByUserID: domain.UserID(actor), RoleID: role,
		ResourceType: "account", ResourceID: r.a, Scope: domain.ScopeAccount, Target: domain.AccessTarget{AllInScope: true},
		SubjectType: domain.SubjectTypeUser, SubjectID: domain.SubjectID(recipient),
		Subjects:     []domain.Subject{{Type: domain.SubjectTypeUser, ID: domain.SubjectID(recipient)}},
		AccessLabels: domain.Labels{"local": "yes"},
	}
	result := make(chan error, 1)
	go func() {
		_, _, err := writer.CreateProtectedBinding(r.ctx, domain.Subject{Type: domain.SubjectTypeUser, ID: domain.SubjectID(actor)},
			b, testBindingCreatePointer, func(context.Context, kaname.Reader, domain.Role, domain.AccessBinding) error { return nil })
		result <- err
	}()
	blockedOnApply := func() bool {
		var blocked bool
		err := r.admin.QueryRow(r.ctx, `SELECT EXISTS (SELECT FROM pg_stat_activity
			WHERE usename=$1 AND wait_event_type='Lock' AND $2::integer=ANY(pg_blocking_pids(pid))
			AND query LIKE '%authority_binding_gen1_create_phase_v1%')`, login, blockerPID).Scan(&blocked)
		return err == nil && blocked
	}
	require.Eventually(t, blockedOnApply, 10*time.Second, 20*time.Millisecond)

	ackCtx, cancel := context.WithTimeout(r.ctx, 3*time.Second)
	defer cancel()
	adapter := kanamepg.NewReconcileAdapter(r.runtime, rolePolicyCatalog(t, r))
	require.NoError(t, adapter.MarkReconcileEventSent(ackCtx, pending))
	require.True(t, blockedOnApply(), "the identical actor-row lock must still block Create after ACK commits")
	var sent bool
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT sent_at IS NOT NULL FROM ONLY kaname.resource_reconcile_outbox WHERE id=$1`, pending).Scan(&sent))
	require.True(t, sent)
	require.NoError(t, lock.Commit(r.ctx))
	select {
	case err = <-result:
		require.NoError(t, err)
	case <-r.ctx.Done():
		t.Fatal(r.ctx.Err())
	}
	requireBindingCreateEffects(t, r, id, actor, scope, []string{recipient}, true)
}

func TestEnrolledGen1BindingProtectedCreateAllocatesAfterSubjectQueueLock(t *testing.T) {
	r, owner := writerProtocolRigBeforePreparation(t)
	base := context.WithoutCancel(r.ctx)
	actor := groupCreationOwner(t, r, owner)
	recipient := seedMemberUser(t, r.ctx, r.admin, r.a, "binding-gen1-position-recipient")
	holder := seedMemberUser(t, r.ctx, r.admin, r.a, "binding-gen1-position-holder")
	allowBindingCreateTestActors(t, r, actor, recipient, holder)
	scope := domain.ScopeAnchor{Type: "account", ID: r.a}
	definition := seedBindingAccessLabelAtScope(t, r, scope, "local", "yes")
	seedMetadataActualApplySourceInScope(t, r, actor, scope, definition)
	carrier := scopedGroupLifecycleBinding(t, r, scope, holder, "binding_gen1_position_role", domain.Rule{
		Module: "iam", Resources: []string{"accessBinding"}, Verbs: []string{"get"},
		MatchAccessLabels: map[string]string{"local": "yes"},
	})
	r = bindingFunctionalRequestRig(t, r, base)
	writer, _ := prepareGen1BindingCreation(t, r, owner, "active")
	r = bindingFunctionalRequestRig(t, r, base)
	b := domain.AccessBinding{
		ID: domain.AccessBindingID(ids.NewID(domain.PrefixAccessBinding)), GrantedByUserID: domain.UserID(actor),
		RoleID: bindingRow(t, r, carrier).RoleID, ResourceType: "account", ResourceID: r.a,
		Scope: domain.ScopeAccount, Target: domain.AccessTarget{AllInScope: true},
		SubjectType: domain.SubjectTypeUser, SubjectID: domain.SubjectID(recipient),
		Subjects:     []domain.Subject{{Type: domain.SubjectTypeUser, ID: domain.SubjectID(recipient)}},
		AccessLabels: domain.Labels{"local": "yes"},
	}
	lock, err := r.admin.Begin(r.ctx)
	require.NoError(t, err)
	lifecycleRollback(t, lock)
	_, err = lock.Exec(r.ctx, `LOCK TABLE ONLY kaname.subject_change_outbox IN SHARE MODE`)
	require.NoError(t, err)
	position := func() string {
		t.Helper()
		var value string
		require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT last_value||':'||is_called FROM kaname.subject_change_outbox_id_seq`).Scan(&value))
		return value
	}
	before := position()
	_, _, err = writer.CreateProtectedBinding(r.ctx, domain.Subject{Type: domain.SubjectTypeUser, ID: domain.SubjectID(actor)},
		b, testBindingCreatePointer, func(context.Context, kaname.Reader, domain.Role, domain.AccessBinding) error { return nil })
	requireAccessDefinitionSQLState(t, err, "55P03")
	require.Equal(t, before, position(), "a writer not visible to the settled watermark must never allocate a position")
	requireBindingCreateEffects(t, r, string(b.ID), actor, scope, []string{recipient}, false)
}

func TestEnrolledGen1BindingProtectedCreateRechecksAfterWait(t *testing.T) {
	for _, action := range []string{"expires", "revoked", "late-output-refusal"} {
		t.Run(action, func(t *testing.T) {
			r, owner := writerProtocolRigBeforePreparation(t)
			base := context.WithoutCancel(r.ctx)
			actor := groupCreationOwner(t, r, owner)
			recipient := seedMemberUser(t, r.ctx, r.admin, r.a, "binding-gen1-clock-recipient")
			holder := seedMemberUser(t, r.ctx, r.admin, r.a, "binding-gen1-clock-holder")
			allowBindingCreateTestActors(t, r, actor, recipient, holder)
			scope := domain.ScopeAnchor{Type: "account", ID: r.a}
			local := seedBindingAccessLabelAtScope(t, r, scope, "local", "yes")
			carrier := seedMetadataActualApplyForSubject(t, r, domain.Subject{Type: domain.SubjectTypeUser, ID: domain.SubjectID(actor)},
				scope, "binding_gen1_clock_apply", nil, local)
			roleCarrier := scopedGroupLifecycleBinding(t, r, scope, holder, "binding_gen1_clock_role", domain.Rule{
				Module: "iam", Resources: []string{"accessBinding"}, Verbs: []string{"get"},
				MatchAccessLabels: map[string]string{"local": "yes"},
			})
			role := bindingRow(t, r, roleCarrier).RoleID
			r = bindingFunctionalRequestRig(t, r, base)
			writer, login := prepareGen1BindingCreation(t, r, owner, "active")
			id := ids.NewID(domain.PrefixAccessBinding)
			req := domain.AccessBinding{
				ID: domain.AccessBindingID(id), GrantedByUserID: domain.UserID(actor), RoleID: role,
				ResourceType: "account", ResourceID: r.a, Scope: domain.ScopeAccount, Target: domain.AccessTarget{AllInScope: true},
				SubjectType: domain.SubjectTypeUser, SubjectID: domain.SubjectID(recipient),
				Subjects:     []domain.Subject{{Type: domain.SubjectTypeUser, ID: domain.SubjectID(recipient)}},
				AccessLabels: domain.Labels{"local": "yes"},
			}
			r = bindingFunctionalRequestRig(t, r, base)
			var until time.Time
			holdIntent := kaname.AuthorityWriteIntent{
				Kind: kaname.AuthorityBinding, Bundle: r.bundle,
				Plan:   kaname.AuthorityFencePlan{Mode: kaname.AuthorityFenceGlobal},
				Owners: []kaname.AuthorityOwnerRef{{Kind: "binding", ID: string(carrier)}},
			}
			if action == "expires" {
				lifetime, err := r.runtime.Begin(r.ctx)
				require.NoError(t, err)
				lifecycleRollback(t, lifetime)
				r.enter(t, lifetime, holdIntent, "participant")
				require.NoError(t, lifetime.QueryRow(r.ctx, `UPDATE ONLY kaname.access_bindings
					SET expires_at=clock_timestamp()+interval '8 seconds' WHERE id=$1 RETURNING expires_at`, carrier).Scan(&until))
				require.NoError(t, lifetime.Commit(r.ctx))
			}
			if action == "late-output-refusal" {
				// The reconcile insert follows the binding, subjects and other outboxes.
				_, err := r.admin.Exec(r.ctx, fmt.Sprintf(`ALTER TABLE kaname.resource_reconcile_outbox
					ADD CONSTRAINT test_binding_create_reconcile_refusal CHECK (object_id <> '%s') NOT VALID`, id))
				require.NoError(t, err)
			}
			lockPool := r.admin
			if action == "revoked" {
				lockPool = r.runtime
			}
			lock, err := lockPool.Begin(r.ctx)
			require.NoError(t, err)
			lifecycleRollback(t, lock)
			if action == "revoked" {
				r.enter(t, lock, holdIntent, "participant")
				_, err = lock.Exec(r.ctx, `UPDATE ONLY kaname.access_bindings SET revoked_at=clock_timestamp(),status='REVOKED',
					revoked_by_user_id=$2 WHERE id=$1`, carrier, actor)
			} else if action == "expires" {
				_, err = lock.Exec(r.ctx, `SELECT id FROM ONLY kaname.users WHERE id=$1 FOR UPDATE`, recipient)
			}
			require.NoError(t, err)
			var blockerPID int32
			require.NoError(t, lock.QueryRow(r.ctx, `SELECT pg_backend_pid()`).Scan(&blockerPID))
			result := make(chan error, 1)
			go func() {
				_, _, err := writer.CreateProtectedBinding(r.ctx,
					domain.Subject{Type: domain.SubjectTypeUser, ID: domain.SubjectID(actor)}, req,
					testBindingCreatePointer, func(context.Context, kaname.Reader, domain.Role, domain.AccessBinding) error { return nil })
				result <- err
			}()
			if action != "late-output-refusal" {
				require.Eventually(t, func() bool {
					var blocked bool
					err := r.admin.QueryRow(r.ctx, `SELECT EXISTS (SELECT FROM pg_stat_activity
						WHERE usename=$1 AND wait_event_type='Lock' AND $2::integer=ANY(pg_blocking_pids(pid)))`, login, blockerPID).Scan(&blocked)
					return err == nil && blocked
				}, 5*time.Second, 20*time.Millisecond)
			}
			if action == "expires" {
				var live bool
				require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT clock_timestamp()<$1`, until).Scan(&live))
				require.True(t, live, "Apply source is live when Create is already waiting")
				require.Eventually(t, func() bool {
					var expired bool
					err := r.admin.QueryRow(r.ctx, `SELECT clock_timestamp()>=$1`, until).Scan(&expired)
					return err == nil && expired
				}, 10*time.Second, 20*time.Millisecond)
			}
			require.NoError(t, lock.Commit(r.ctx))
			select {
			case err = <-result:
			case <-r.ctx.Done():
				t.Fatal(r.ctx.Err())
			}
			if action == "late-output-refusal" {
				requireAccessDefinitionSQLState(t, err, "23514")
				require.ErrorContains(t, err, "test_binding_create_reconcile_refusal")
			} else {
				require.True(t, errors.Is(err, iamerr.ErrPermissionDenied), "%+v", err)
			}
			requireBindingCreateEffects(t, r, id, actor, scope, []string{recipient}, false)
		})
	}
}

func prepareGen1BindingCreation(t *testing.T, r protocolRig, owner *kanamepg.Repository, phase string) (*kanamepg.EnrolledBindingCreation, string) {
	t.Helper()
	pool, name, _ := roleActorFiniteLogin(t, r)
	tx, err := r.admin.Begin(r.ctx)
	require.NoError(t, err)
	lifecycleRollback(t, tx)
	_, err = tx.Exec(r.ctx, `SELECT kaname.authority_protocol_drain(); SELECT kaname.authority_binding_gen1_metadata_install_v1()`)
	require.NoError(t, err)
	require.NoError(t, tx.Commit(r.ctx))
	require.NoError(t, owner.PrepareAuthorityBundle(r.ctx, r.bundle))
	if phase == "active" {
		require.NoError(t, owner.ActivateAuthorityBundle(r.ctx, r.bundle))
	}
	seat, err := kanamepg.NewEnrolledBindingMetadataWriter(r.ctx, r.repo, kanamepg.New(pool, nil), r.bundle)
	require.NoError(t, err)
	writer, err := kanamepg.NewEnrolledBindingCreation(r.ctx, seat)
	require.NoError(t, err)
	return writer, name
}

func allowBindingCreateTestActors(t *testing.T, r protocolRig, users ...string) {
	t.Helper()
	_, err := r.admin.Exec(r.ctx, `UPDATE ONLY kaname.users SET email_verified_at=clock_timestamp() WHERE id=ANY($1::text[])`, users)
	require.NoError(t, err)
}

func testBindingCreatePointer(b domain.AccessBinding, _ domain.Role) []ab.RelationTuple {
	return []ab.RelationTuple{{User: string(b.ResourceType) + ":" + b.ResourceID, Relation: string(b.ResourceType), Object: "iam_access_binding:" + string(b.ID)}}
}

func requireBindingCreateEffects(t *testing.T, r protocolRig, id, actor string, scope domain.ScopeAnchor, recipients []string, expected bool) {
	t.Helper()
	var binding, capable, subjects, journal, facts, ledger, fga, audit, reconcile, invalidations int
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT
		(SELECT count(*) FROM ONLY kaname.access_bindings WHERE id=$1),
		(SELECT count(*) FROM ONLY kaname.access_bindings WHERE id=$1 AND grant_capability_version=1),
		(SELECT count(*) FROM ONLY kaname.access_binding_subjects WHERE binding_id=$1),
		(SELECT count(*) FROM ONLY kaname.resource_journal WHERE resource_kind='iam_access_binding' AND resource_id=$1),
		(SELECT count(*) FROM ONLY kaname.relation_fact WHERE object_type='iam_access_binding' AND object_id=$1
		 AND relation=$3 AND subject=$3||':'||$4),
		(SELECT count(*) FROM ONLY kaname.access_binding_emitted_tuples WHERE binding_id=$1 AND source='binding'),
		(SELECT count(*) FROM ONLY kaname.fga_outbox WHERE payload->>'object'='iam_access_binding:'||$1),
		(SELECT count(*) FROM ONLY kaname.audit_outbox WHERE event_payload->>'binding_id'=$1 AND event_payload->>'actor'=$2),
		(SELECT count(*) FROM ONLY kaname.resource_reconcile_outbox WHERE object_type='iam.accessBinding' AND object_id=$1),
		(SELECT count(*) FROM ONLY kaname.subject_change_outbox WHERE subject_id=ANY($5::text[]) AND event_type='binding_grant')`,
		id, actor, scope.Type, scope.ID, recipients).Scan(&binding, &capable, &subjects, &journal, &facts, &ledger, &fga, &audit, &reconcile, &invalidations))
	if expected {
		require.Equal(t, []int{1, 1, len(recipients), 2 + len(recipients), 1, 1, 1, len(recipients), 1, len(recipients)},
			[]int{binding, capable, subjects, journal, facts, ledger, fga, audit, reconcile, invalidations})
	} else {
		require.Equal(t, make([]int, 10), []int{binding, capable, subjects, journal, facts, ledger, fga, audit, reconcile, invalidations})
	}
}
