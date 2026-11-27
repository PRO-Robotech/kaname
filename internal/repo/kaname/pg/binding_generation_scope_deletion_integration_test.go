// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"testing"

	"github.com/PRO-Robotech/corelib/operations"
	accountapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/account"
	projectapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/project"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func seedPendingBindingScopeDeletion(t *testing.T, r protocolRig, id domain.AccessBindingID, subject string) string {
	t.Helper()
	var generation string
	require.NoError(t, r.admin.QueryRow(r.ctx, `WITH root AS (
 INSERT INTO kaname.authority_access_label_dirty_root(root_type,root_id,generation,new_labels)
 SELECT 'iam.accessBinding',b.id,gen_random_uuid(),b.access_labels FROM ONLY kaname.access_bindings b WHERE b.id=$1
 RETURNING root_type,root_id,generation
 ) INSERT INTO kaname.authority_access_label_dirty_fact(root_type,root_id,generation,object_type,object_id,relation,subject)
 SELECT root_type,root_id,generation,'iam_access_binding',root_id,'viewer',$2 FROM root
 RETURNING generation::text`, id, "user:"+subject).Scan(&generation))
	return generation
}

func TestFullScopeDeleteWitnessesPendingBindingGeneration(t *testing.T) {
	for _, kind := range []string{"account", "project"} {
		t.Run(kind, func(t *testing.T) {
			var target domain.AccessBindingID
			var generation string
			w := sevenCRUDPublicFixture(t, kind+".delete", "", func(w *sevenCRUDPublicWorld) {
				target = w.binding
				if kind == "project" {
					// An account-authored role is assignable on its project. The
					// project remains deletable, with no project-owned role.
					role := bindingRow(t, w.r, w.authorityBinding).RoleID
					target = insertThinBindingScope(t, w.r.ctx, lifecycleOwner(w.r), domain.UserID(w.owner),
						role, kind, string(w.project.ID), domain.ScopeProject)
				}
				generation = seedPendingBindingScopeDeletion(t, w.r, target, w.outsider)
			})
			ctx := declarerCtx(w.ctx, w.actor)
			var op *operations.Operation
			var err error
			scopeID := string(w.account.ID)
			if kind == "account" {
				op, err = accountapp.NewDeleteAccountUseCase(w.full, w.ops).WithAccountDeleteWriter(w.factory).Execute(ctx, w.account.ID)
			} else {
				scopeID = string(w.project.ID)
				op, err = projectapp.NewDeleteProjectUseCase(w.full, w.ops).WithProjectDeleteWriter(w.factory).Execute(ctx, w.project.ID)
			}
			sevenCRUDResult(t, w, op, err, codes.OK)
			sevenCRUDCommitted(t, w, "iam."+kind+".deleted", kind, "iam."+kind, scopeID)
			require.Zero(t, sevenCRUDCount(t, w, `SELECT count(*) FROM ONLY kaname.access_bindings WHERE id=$1`, target))
			require.Equal(t, 1, sevenCRUDCount(t, w, `SELECT count(*) FROM ONLY kaname.authority_binding_generation_deletion d
 JOIN ONLY kaname.resource_journal j ON j.sequence_no=d.journal_id
 WHERE d.root_type='iam.accessBinding' AND d.root_id=$1 AND d.generation=$2::uuid
   AND j.resource_kind='iam_access_binding' AND j.resource_id=$1 AND j.event_type='DELETED'`, target, generation))
			require.Equal(t, 1, sevenCRUDCount(t, w, `SELECT count(*) FROM ONLY kaname.resource_reconcile_outbox
 WHERE object_type='iam.accessBinding' AND object_id=$1 AND event_type='mirror.delete' AND sent_at IS NULL`, target))
			runner, err := kanamepg.NewResourceDecisionRunner(w.ctx, w.full, w.r.bundle, authzguard.NewRelationWriteGate(w.door))
			require.NoError(t, err)
			_, handled, err := runner.RunPendingRoleOrBindingGeneration(w.ctx, "iam.accessBinding", string(target))
			resourcePublicRequireNoError(t, err)
			require.True(t, handled)
			require.Zero(t, sevenCRUDCount(t, w, `SELECT
 (SELECT count(*) FROM ONLY kaname.authority_access_label_dirty_root WHERE root_type='iam.accessBinding' AND root_id=$1)
 +(SELECT count(*) FROM ONLY kaname.authority_binding_generation_deletion WHERE root_id=$1)`, target))
			require.Equal(t, 1, sevenCRUDCount(t, w, `SELECT count(*) FROM ONLY kaname.access_bindings WHERE id=$1`, w.foreignBinding))
		})
	}
}

func TestUnroutedProjectDeleteWithPendingBindingIsRetryable(t *testing.T) {
	r, owner := writerProtocolRigBeforePreparation(t)
	actor := groupCreationOwner(t, r, owner)
	project := seedMetadataActualProject(t, r, "binding-unrouted-project")
	cleanProject := seedMetadataActualProject(t, r, "binding-clean-project")
	accountBinding := groupLifecycleBinding(t, r, r.a, actor, "unrouted_binding_scope_role",
		domain.Rule{Module: "iam", Resources: []string{"group"}, Verbs: []string{"get"}})
	role := bindingRow(t, r, accountBinding).RoleID
	makeBinding := func(project domain.ProjectID) domain.AccessBindingID {
		t.Helper()
		return insertThinBindingScope(t, r.ctx, owner, domain.UserID(actor), role, "project", string(project), domain.ScopeProject)
	}
	pendingBinding, cleanBinding := makeBinding(project.ID), makeBinding(cleanProject.ID)
	generation := seedPendingBindingScopeDeletion(t, r, pendingBinding, actor)
	require.NoError(t, owner.PrepareAuthorityBundle(r.ctx, r.bundle))
	r = bindingFunctionalRequestRig(t, r, context.WithoutCancel(r.ctx))
	ops := operations.NewRepo(r.runtime, "kaname")
	ordinary := projectapp.NewDeleteProjectUseCase(r.repo, ops)
	op, err := ordinary.Execute(declarerCtx(r.ctx, actor), project.ID)
	require.NoError(t, err)
	result := awaitOperation(t, r.ctx, ops, op.ID)
	require.NotNil(t, result.Error)
	require.Equal(t, codes.Aborted, status.FromProto(result.Error).Code(), result.Error.Message)
	var hasProject, hasBinding, hasGeneration, hasWitness, hasJournalDelete, hasEvent bool
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT
 EXISTS(SELECT FROM ONLY kaname.projects WHERE id=$1),
 EXISTS(SELECT FROM ONLY kaname.access_bindings WHERE id=$2),
 EXISTS(SELECT FROM ONLY kaname.authority_access_label_dirty_root WHERE root_type='iam.accessBinding' AND root_id=$2 AND generation=$3::uuid),
 EXISTS(SELECT FROM ONLY kaname.authority_binding_generation_deletion WHERE root_id=$2),
 EXISTS(SELECT FROM ONLY kaname.resource_journal WHERE resource_kind='iam_access_binding' AND resource_id=$2 AND event_type='DELETED'),
 EXISTS(SELECT FROM ONLY kaname.resource_reconcile_outbox WHERE object_type='iam.accessBinding' AND object_id=$2 AND event_type='mirror.delete')`,
		project.ID, pendingBinding, generation).Scan(&hasProject, &hasBinding, &hasGeneration, &hasWitness, &hasJournalDelete, &hasEvent))
	require.True(t, hasProject)
	require.True(t, hasBinding)
	require.True(t, hasGeneration)
	require.False(t, hasWitness)
	require.False(t, hasJournalDelete)
	require.False(t, hasEvent)

	op, err = ordinary.Execute(declarerCtx(r.ctx, actor), cleanProject.ID)
	require.NoError(t, err)
	require.Nil(t, awaitOperation(t, r.ctx, ops, op.ID).Error)
	var cleanRows int
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT
 (SELECT count(*) FROM ONLY kaname.projects WHERE id=$1)+(SELECT count(*) FROM ONLY kaname.access_bindings WHERE id=$2)`,
		cleanProject.ID, cleanBinding).Scan(&cleanRows))
	require.Zero(t, cleanRows)
}
