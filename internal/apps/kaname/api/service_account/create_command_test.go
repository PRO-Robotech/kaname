// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package service_account

import (
	"context"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/authzsnapshot"
	"github.com/PRO-Robotech/kaname/internal/catalog"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type serviceAccountCreateProbe struct {
	target   domain.ServiceAccount
	actor    domain.Subject
	snapshot *authzsnapshot.Snapshot
	calls    int
	err      error
}

func (p *serviceAccountCreateProbe) CreateServiceAccount(ctx context.Context, target domain.ServiceAccount, actor domain.Subject) (domain.ServiceAccount, error) {
	p.target = target
	p.actor = actor
	p.snapshot, _ = authzsnapshot.FromContext(ctx)
	p.calls++
	return target, p.err
}

func awaitServiceAccountCreateCommand(t *testing.T, ops *nameCanonOps, id string) *operations.Operation {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	require.NoError(t, operations.Wait(ctx))
	done, err := ops.Get(ctx, id)
	require.NoError(t, err)
	require.True(t, done.Done)
	return done
}

func TestServiceAccountCreateCommandPublicRouting(t *testing.T) {
	for _, tc := range []struct {
		name         string
		principal    operations.Principal
		accessLabels map[string]string
	}{
		{"user_without_access_labels", operations.Principal{Type: "user", ID: negActor}, nil},
		{"service_account_with_access_labels", operations.Principal{Type: "service_account", ID: negSaID}, map[string]string{"tier": "secure"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ops := newNameCanonOps()
			command := &serviceAccountCreateProbe{}
			reconciler := &recordingObjectReconciler{}
			create := NewCreateServiceAccountUseCase(nil, ops).
				WithServiceAccountCreateCommand(command).
				WithObjectReconciler(reconciler)
			handler := NewHandler(create, nil, nil, nil, nil, nil, nil)
			snapshot := &authzsnapshot.Snapshot{
				Revision: 3, Digest: "service-account-create-revision", ConfirmedAt: time.Now(),
				Plans: &authzmodel.Plans{}, Facts: &catalog.Facts{},
			}
			ctx, err := authzsnapshot.WithContext(operations.WithPrincipal(context.Background(), tc.principal), snapshot)
			require.NoError(t, err)
			req := &iamv1.CreateServiceAccountRequest{AccountId: negAcctID, Description: "Signed create", Labels: map[string]string{"team": "payments"}, AccessLabels: tc.accessLabels}
			op, err := handler.Create(ctx, req)
			require.NoError(t, err)
			require.NotNil(t, op)
			done := awaitServiceAccountCreateCommand(t, ops, op.GetId())
			require.Nil(t, done.Error)

			var metadata iamv1.CreateServiceAccountMetadata
			require.NoError(t, done.Metadata.UnmarshalTo(&metadata))
			require.NotEmpty(t, metadata.GetServiceAccountId())
			require.Equal(t, negAcctID, metadata.GetAccountId())
			actor := domain.Subject{Type: domain.SubjectType(tc.principal.Type), ID: domain.SubjectID(tc.principal.ID)}
			require.Equal(t, 1, command.calls)
			require.Equal(t, actor, command.actor)
			require.Same(t, snapshot, command.snapshot)
			require.Equal(t, domain.ServiceAccount{
				ID: domain.ServiceAccountID(metadata.GetServiceAccountId()), AccountID: negAcctID,
				Name: domain.SvcAccountName(metadata.GetServiceAccountId()), Description: "Signed create", Enabled: true,
				Labels: domain.Labels{"team": "payments"}, AccessLabels: labelsFromProto(tc.accessLabels), CreatedBy: actor,
			}, command.target)
			require.Equal(t, []string{"object_forward_nostale:iam.serviceAccount:" + metadata.GetServiceAccountId()}, reconciler.trace())

			var result iamv1.ServiceAccount
			require.NoError(t, done.Response.UnmarshalTo(&result))
			require.Equal(t, metadata.GetServiceAccountId(), result.GetId())
			require.Equal(t, metadata.GetServiceAccountId(), result.GetName())
			require.Equal(t, req.GetLabels(), result.GetLabels())
			require.Equal(t, tc.accessLabels, result.GetAccessLabels())
			require.True(t, result.GetEnabled())
		})
	}
}

func TestServiceAccountCreateCommandDenialDoesNotReconcile(t *testing.T) {
	ops := newNameCanonOps()
	command := &serviceAccountCreateProbe{err: iamerr.ErrPermissionDenied}
	reconciler := &recordingObjectReconciler{}
	create := NewCreateServiceAccountUseCase(nil, ops).WithServiceAccountCreateCommand(command).WithObjectReconciler(reconciler)
	forged := domain.Subject{Type: domain.SubjectTypeServiceAccount, ID: negSaID}
	op, err := create.Execute(negAuthedCtx(), domain.ServiceAccount{ID: negSaID, AccountID: negAcctID, CreatedBy: forged})
	require.NoError(t, err)
	done := awaitServiceAccountCreateCommand(t, ops, op.ID)
	require.NotNil(t, done.Error)
	require.EqualValues(t, codes.PermissionDenied, done.Error.Code)
	require.Nil(t, done.Response)
	require.Empty(t, reconciler.trace())
	require.Equal(t, 1, command.calls)
	require.NotEqual(t, domain.ServiceAccountID(negSaID), command.target.ID)
	require.Equal(t, domain.Subject{Type: domain.SubjectTypeUser, ID: negActor}, command.target.CreatedBy)
}

func TestServiceAccountCreateCommandValidatesProtectedInput(t *testing.T) {
	req := &iamv1.CreateServiceAccountRequest{AccountId: negAcctID, AccessLabels: map[string]string{"tier": "secure"}}
	handler := NewHandler(NewCreateServiceAccountUseCase(nil, nil), nil, nil, nil, nil, nil, nil)
	op, err := handler.Create(negAuthedCtx(), req)
	require.Nil(t, op)
	require.Equal(t, codes.FailedPrecondition, status.Code(err))

	command := &serviceAccountCreateProbe{}
	handler.create.WithServiceAccountCreateCommand(command)
	req.AccessLabels = map[string]string{"invalid key": "secure"}
	op, err = handler.Create(negAuthedCtx(), req)
	require.Nil(t, op)
	require.Equal(t, codes.InvalidArgument, status.Code(err))
	require.Zero(t, command.calls)
}

func TestServiceAccountCreateCommandMissingIsUnavailable(t *testing.T) {
	ops := newNameCanonOps()
	var missing *serviceAccountCreateProbe
	create := NewCreateServiceAccountUseCase(nil, ops).WithServiceAccountCreateCommand(missing)
	op, err := create.Execute(negAuthedCtx(), domain.ServiceAccount{AccountID: negAcctID})
	require.NoError(t, err)
	done := awaitServiceAccountCreateCommand(t, ops, op.ID)
	require.NotNil(t, done.Error)
	require.EqualValues(t, codes.Unavailable, done.Error.Code)
}
