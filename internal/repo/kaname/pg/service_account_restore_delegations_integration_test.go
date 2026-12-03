// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"log/slog"
	"testing"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding/reconcile"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
)

func TestFullServiceAccountEnableRequiresAuthorityForActiveGrantDelegation(t *testing.T) {
	d := delegationUCFixture(t)
	id := createDelegatedFixtureGrant(t, d, d.owner)
	// Exercise the real account-grant threshold alongside the same explicit
	// ServiceAccount.Update right for both callers.
	rule := domain.Rule{Module: "iam", Resources: []string{"serviceAccount"}, Verbs: []string{"update"}}
	engine := reconcile.New(kanamepg.NewReconcileAdapter(d.r.admin, d.source), slog.Default(), d.source)
	for _, actor := range []struct{ id, role string }{{d.member, "delegation_state_editor"}, {d.owner, "delegation_state_owner"}} {
		binding := groupLifecycleBinding(t, d.r, d.r.a, actor.id, actor.role, rule)
		require.NoError(t, engine.ReconcileBinding(d.r.ctx, binding))
	}
	full, _ := fullContractActivate(t, d.r)
	factory, err := kanamepg.NewServiceAccountStateWriters(d.r.ctx, full, d.r.bundle)
	require.NoError(t, err)
	w := saStateWorld{r: d.r, full: full, factory: factory, ops: d.ops,
		sa: domain.ServiceAccount{ID: domain.ServiceAccountID(d.input.DelegateID)}}
	editor, owner := declarerCtx(d.r.ctx, d.member), declarerCtx(d.r.ctx, d.owner)
	require.True(t, saStateEnabled(t, w))
	noop, err := w.execute(editor, true)
	require.NoError(t, err)
	require.Nil(t, awaitOperation(t, w.r.ctx, w.ops, noop.ID).Error)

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
	var state string
	require.NoError(t, d.r.runtime.QueryRow(d.r.ctx, `SELECT status FROM kaname.grant_delegations WHERE id=$1`, id).Scan(&state))
	require.Equal(t, string(domain.GrantDelegationActive), state)
}
