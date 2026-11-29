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
	"github.com/PRO-Robotech/kaname/internal/domain"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/stretchr/testify/require"
)

func TestNativeBoundaryActualBindingCreateAndMissingQuestion(t *testing.T) {
	r := writerProtocolRig(t)
	seed := stageBinding(t, r, r.a, false)
	template := bindingRow(t, r, seed)
	// Получатель нового Create отличается от уже активного seed.
	recipient := domain.Subject{Type: domain.SubjectTypeServiceAccount, ID: domain.SubjectID(seedSAID(t, r.ctx, r.admin, r.a, "native-boundary-recipient"))}
	require.NotContains(t, template.Subjects, recipient)
	owner := bindingPublicOwner(t, r)
	source := rolePolicyCatalog(t, r)
	engine := reconcile.New(kanamepg.NewReconcileAdapter(r.admin, source), slog.Default(), source)
	seedAdmin := func(userName, roleName string) domain.Subject {
		t.Helper()
		actorID := seedMemberUser(t, r.ctx, r.admin, r.a, userName)
		require.NotEqual(t, owner, actorID)
		_, err := r.admin.Exec(r.ctx, `UPDATE kaname.users SET email_verified_at=clock_timestamp() WHERE id=$1`, actorID)
		require.NoError(t, err)
		// Узкий account wildcard выводит scope-self admin.
		adminBinding := groupLifecycleBinding(t, r, r.a, actorID, roleName, domain.Rule{Module: "iam", Resources: []string{"account"}, Verbs: []string{"*"}})
		require.NoError(t, engine.ReconcileBinding(r.ctx, adminBinding))
		var holders int
		require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT count(*) FROM kaname.access_binding_emitted_tuples WHERE binding_id=$1 AND member_object_type='iam.account' AND member_object_id=$2 AND fga_user=$3 AND relation='admin' AND object=$4`, string(adminBinding), r.a, "user:"+actorID, "account:"+r.a).Scan(&holders))
		require.Positive(t, holders, "Дано: admin материализован production reconciler из живого binding")
		allowed, err := (delegationNativeDoor{r: r}).Check(r.ctx, "user:"+actorID, "admin", "account:"+r.a)
		require.NoError(t, err)
		require.True(t, allowed)
		return domain.Subject{Type: domain.SubjectTypeUser, ID: domain.SubjectID(actorID)}
	}
	createActor := seedAdmin("native-boundary-create", "native_boundary_create_admin")
	metadataActor := seedAdmin("native-boundary-metadata", "native_boundary_metadata_admin")
	require.NotEqual(t, createActor, metadataActor)
	// Именованный update принадлежит только metadata actor: он требует GLOBAL.
	seedBindingUpdateMethod(t, r, string(metadataActor.ID), seed)
	writers, err := kanamepg.NewGrantPolicyWriters(r.ctx, r.repo, r.bundle)
	require.NoError(t, err)
	ops := operations.NewRepo(r.runtime, "kaname")
	uc := bindingapp.NewCreateAccessBindingUseCase(r.repo, ops, rolePolicyCatalog(t, r)).WithBindingDecisions(writers)
	require.NoError(t, lifecycleOwner(r).ActivateAuthorityBundle(r.ctx, r.bundle))
	input := domain.AccessBinding{RoleID: template.RoleID, ResourceType: "account", ResourceID: r.a, Scope: domain.ScopeAccount, Subjects: []domain.Subject{recipient}, Target: domain.AccessTarget{AllInScope: true}}
	// Новый proposal ещё не записан: create=true выбирает локальный план.
	// Callback только читает; последующий public Create выполняет реальные gates
	// и запись той же выдачи, поэтому здесь не появляется duplicate ACTIVE grant.
	proposed := input
	proposed.ID = domain.AccessBindingID(ids.NewID("acb"))
	err = writers.RunBindingAuthorizationDecision(r.ctx, createActor, proposed, true, false, nil, func(ctx context.Context, w kaname.SemanticAuthorityWriter, _ domain.AccessBinding, _ domain.Role) error {
		fence := w.AuthorityFence()
		require.Equal(t, kaname.AuthorityFenceAccounts, fence.Mode(), "create native вопрос проходит локальный captured scope SQL")
		require.Equal(t, []domain.AccountID{domain.AccountID(r.a)}, fence.Accounts())
		ok, e := w.SemanticRelationChecker().Check(ctx, "user:"+string(createActor.ID), "admin", "account:"+r.a)
		require.NoError(t, e)
		require.True(t, ok)
		ok, e = w.SemanticRelationChecker().Check(ctx, "user:"+string(createActor.ID), "admin", "account:"+r.b)
		require.False(t, ok)
		require.ErrorIs(t, e, kaname.ErrSourceUnconfirmed)
		return nil
	})
	require.NoError(t, err)
	op, err := uc.Execute(declarerCtx(r.ctx, string(createActor.ID)), input)
	require.NoError(t, err)
	require.Nil(t, awaitOperation(t, r.ctx, ops, op.ID).Error)
	var createdID domain.AccessBindingID
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT id FROM ONLY kaname.access_bindings
		WHERE role_id=$1 AND subject_type=$2 AND subject_id=$3 AND resource_type='account' AND resource_id=$4 AND status='ACTIVE'`,
		input.RoleID, recipient.Type, recipient.ID, r.a).Scan(&createdID))
	require.Equal(t, input.Subjects, bindingRow(t, r, createdID).Subjects)
	// Metadata runner открывает настоящий protected writer. Разрешённый вопрос
	// остаётся native, отсутствующий root не дополняет граф после coordinator.
	err = writers.RunBindingAuthorizationDecision(r.ctx, metadataActor, template, false, false, nil, func(ctx context.Context, w kaname.SemanticAuthorityWriter, _ domain.AccessBinding, _ domain.Role) error {
		fence := w.AuthorityFence()
		require.Equal(t, kaname.AuthorityFenceGlobal, fence.Mode(), "metadata заранее выбирает GLOBAL для binding-AS-OBJECT")
		require.Empty(t, fence.Accounts())
		ok, e := w.SemanticRelationChecker().Check(ctx, "user:"+string(metadataActor.ID), "admin", "account:"+r.a)
		require.NoError(t, e)
		require.True(t, ok)
		ok, e = w.SemanticRelationChecker().Check(ctx, "user:"+string(metadataActor.ID), "admin", "account:"+r.b)
		require.False(t, ok)
		require.ErrorIs(t, e, kaname.ErrSourceUnconfirmed)
		return nil
	})
	require.NoError(t, err)
	authorityWaitReleased(t, r.runtime)
}
