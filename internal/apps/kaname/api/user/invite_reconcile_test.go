// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package user

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	membershipapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/membership"
	"github.com/PRO-Robotech/kaname/internal/domain"
)

type inviteReconcileRecorder struct {
	objectTypes []string
	bindingID   domain.AccessBindingID
	grantError  error
	stop        <-chan struct{}
}

func (r *inviteReconcileRecorder) ReconcileObjectForwardNoStale(_ context.Context, objectType, objectID string) error {
	r.objectTypes = append(r.objectTypes, objectType)
	if objectType == "iam.accessBinding" {
		r.bindingID = domain.AccessBindingID(objectID)
	}
	return nil
}

func (r *inviteReconcileRecorder) ReconcileBinding(ctx context.Context, id domain.AccessBindingID) error {
	if r.bindingID != id {
		return nil
	}
	select {
	case <-ctx.Done():
		r.grantError = ctx.Err()
		return r.grantError
	case <-r.stop:
		return nil
	}
}

func TestInvite_FinishesAfterGrantReconcileDeadline(t *testing.T) {
	repo := &inviteLogRepo{invPrincRepo: &invPrincRepo{}}
	ops := newFakeUsrOps()
	stop := make(chan struct{})
	t.Cleanup(func() { close(stop) })
	reconciler := &inviteReconcileRecorder{stop: stop}
	uc := NewInviteUserUseCase(repo, ops, invPrincAllowAll{}).
		WithInviteMailRateLimit(cmMailLimit, nil).
		WithObjectReconciler(reconciler)

	op, err := uc.CreateMembership(inviteCtx(), membershipapp.CreateInput{
		AccountID: invPrincAccount,
		Email:     inviteLogEmail,
		ProjectID: inviteLogProject,
		RoleID:    inviteLogRole,
	})
	require.NoError(t, err)
	require.NotNil(t, op)
	done := awaitUsrOp(t, ops, op.ID)
	require.Nil(t, done.Error)
	require.NotNil(t, done.Response)
	require.Equal(t, []string{"iam.user", "iam.accessBinding"}, reconciler.objectTypes)
	require.ErrorIs(t, reconciler.grantError, context.DeadlineExceeded)
}
