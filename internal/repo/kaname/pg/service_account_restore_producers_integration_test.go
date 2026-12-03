// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"log/slog"
	"testing"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding/reconcile"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/testsupport/registrationwriterfixture"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
)

func TestFullServiceAccountEnableRequiresGrantForRegisteredOwner(t *testing.T) {
	d := delegationUCFixture(t)
	project := seedProject(t, d.r.ctx, kanamepg.New(d.r.admin, nil), domain.AccountID(d.r.a), "registry-owner-restore")
	projectID := string(project.ID)
	const objectID = "service-account-registration-owner"
	const object = "registry_registry:" + objectID
	parent := []string{"project:" + projectID, "account:" + d.r.a}
	registration := newRegisterUCWired(d.r.admin).WithRegistrationAuthority(registrationwriterfixture.Authority{Module: "registry"})
	require.NoError(t, registration.Register(d.r.ctx, &iamv1.RegisterResourceRequest{
		SubjectId: parent[0], Relation: "project", Object: object,
		ParentProjectId: projectID, ParentAccountId: d.r.a, ParentChain: parent,
	}))
	require.NoError(t, registration.Register(d.r.ctx, &iamv1.RegisterResourceRequest{
		SubjectId: "service_account:" + d.input.DelegateID, Relation: "owner", Object: object,
		ParentProjectId: projectID, ParentAccountId: d.r.a, ParentChain: parent,
	}))
	var receipt bool
	require.NoError(t, d.r.admin.QueryRow(d.r.ctx, `SELECT EXISTS(SELECT 1 FROM kaname.producer_source_receipt
	 WHERE kind='registration_owner' AND subject_type='service_account' AND subject_id=$1 AND object_id=$2 AND active)`, d.input.DelegateID, objectID).Scan(&receipt))
	require.True(t, receipt)

	engine := reconcile.New(kanamepg.NewReconcileAdapter(d.r.admin, d.source), slog.Default(), d.source)
	rule := domain.Rule{Module: "iam", Resources: []string{"serviceAccount"}, Verbs: []string{"update"}}
	for _, actor := range []struct{ id, role string }{{d.member, "registry_state_editor"}, {d.owner, "registry_state_owner"}} {
		binding := groupLifecycleBinding(t, d.r, d.r.a, actor.id, actor.role, rule)
		require.NoError(t, engine.ReconcileBinding(d.r.ctx, binding))
	}
	full, _ := fullContractActivate(t, d.r)
	factory, err := kanamepg.NewServiceAccountStateWriters(d.r.ctx, full, d.r.bundle)
	require.NoError(t, err)
	w := saStateWorld{r: d.r, full: full, factory: factory, ops: d.ops,
		sa: domain.ServiceAccount{ID: domain.ServiceAccountID(d.input.DelegateID)}}
	editor, owner := declarerCtx(d.r.ctx, d.member), declarerCtx(d.r.ctx, d.owner)

	disable, err := w.execute(editor, false)
	require.NoError(t, err)
	require.Nil(t, awaitOperation(t, w.r.ctx, w.ops, disable.ID).Error)
	require.False(t, saStateEnabled(t, w))
	before := saStateSnapshot(t, w)
	enable, err := w.execute(editor, true)
	require.NoError(t, err)
	denied := awaitOperation(t, w.r.ctx, w.ops, enable.ID)
	require.NotNil(t, denied.Error)
	require.EqualValues(t, codes.PermissionDenied, denied.Error.Code)
	require.Equal(t, before, saStateSnapshot(t, w))

	enable, err = w.execute(owner, true)
	require.NoError(t, err)
	require.Nil(t, awaitOperation(t, w.r.ctx, w.ops, enable.ID).Error)
	require.True(t, saStateEnabled(t, w))
}
