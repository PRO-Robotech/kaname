// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later
package pg_test

import (
	"context"
	"testing"

	operationpb "github.com/PRO-Robotech/corelib/api/corelib/operation"
	accountapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/account"
	projectapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/project"
	saapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/service_account"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/fieldmaskpb"
)

type metadataAfterReadRepo struct {
	kaname.Repository
	afterRead func()
}

func (r metadataAfterReadRepo) Reader(ctx context.Context) (kaname.Reader, error) {
	reader, err := r.Repository.Reader(ctx)
	if err != nil {
		return nil, err
	}
	return metadataAfterReadTx{Reader: reader, afterRead: r.afterRead}, nil
}

type metadataAfterReadTx struct {
	kaname.Reader
	afterRead func()
}

func (r metadataAfterReadTx) Rollback(ctx context.Context) error {
	if err := r.Reader.Rollback(ctx); err != nil {
		return err
	}
	r.afterRead()
	return nil
}

func TestNativeMetadataImplicitPatchPreservesConcurrentScalars(t *testing.T) {
	w := metadataFixture(t, false)
	ctx := declarerCtx(w.r.ctx, w.actor)
	type patch struct {
		name, description string
		labels            map[string]string
		mask              *fieldmaskpb.FieldMask
	}
	for _, resource := range []struct {
		name   string
		update func(kaname.Repository, patch) (*operationpb.Operation, error)
	}{
		{"account", func(repo kaname.Repository, fields patch) (*operationpb.Operation, error) {
			update := accountapp.NewUpdateAccountUseCase(repo, w.ops).
				WithRelationStore(w.door, nil).WithAccountMetadataWriter(w.factory)
			return accountapp.NewHandler(nil, update, nil, nil, nil).Update(ctx, &iamv1.UpdateAccountRequest{
				AccountId: string(w.account.ID), Name: fields.name, Description: fields.description,
				Labels: fields.labels, UpdateMask: fields.mask,
			})
		}},
		{"project", func(repo kaname.Repository, fields patch) (*operationpb.Operation, error) {
			update := projectapp.NewUpdateProjectUseCase(repo, w.ops).
				WithRelationStore(w.door, nil).WithProjectMetadataWriter(w.factory)
			return projectapp.NewHandler(nil, update, nil, nil, nil).Update(ctx, &iamv1.UpdateProjectRequest{
				ProjectId: string(w.project.ID), Name: fields.name, Description: fields.description,
				Labels: fields.labels, UpdateMask: fields.mask,
			})
		}},
		{"service_account", func(repo kaname.Repository, fields patch) (*operationpb.Operation, error) {
			update := saapp.NewUpdateServiceAccountUseCase(repo, w.ops).WithServiceAccountMetadataWriter(w.factory)
			return saapp.NewHandler(nil, update, nil, nil, nil, nil, nil).Update(ctx, &iamv1.UpdateServiceAccountRequest{
				ServiceAccountId: string(w.sa.ID), Name: fields.name, Description: fields.description,
				Labels: fields.labels, UpdateMask: fields.mask,
			})
		}},
	} {
		t.Run(resource.name, func(t *testing.T) {
			labels := map[string]string{"team": "patched"}
			for _, scenario := range []struct {
				name   string
				labels map[string]string
			}{
				{"labels", labels},
				{"empty", nil},
			} {
				t.Run(scenario.name, func(t *testing.T) {
					concurrent := patch{
						name:        "concurrent-" + scenario.name,
						description: "updated after the " + scenario.name + " request read",
						mask:        &fieldmaskpb.FieldMask{Paths: []string{"name", "description"}},
					}
					var afterConcurrent string
					// Commit both scalars after the outer Update reads OLD and before
					// its worker stages the signed patch.
					repo := metadataAfterReadRepo{Repository: w.full, afterRead: func() {
						op, err := resource.update(w.full, concurrent)
						require.NoError(t, err)
						require.Nil(t, awaitOperation(t, ctx, w.ops, op.GetId()).Error)
						afterConcurrent = metadataSnapshot(t, w)
					}}
					op, err := resource.update(repo, patch{labels: scenario.labels})
					require.NoError(t, err)
					done := awaitOperation(t, ctx, w.ops, op.GetId())
					require.Nil(t, done.Error)
					require.NotNil(t, done.Response)
					response, err := done.Response.UnmarshalNew()
					require.NoError(t, err)
					patched, ok := response.(interface {
						GetName() string
						GetDescription() string
						GetLabels() map[string]string
					})
					require.True(t, ok, "operation returns the updated resource")
					require.Equal(t, concurrent.name, patched.GetName())
					require.Equal(t, concurrent.description, patched.GetDescription())
					require.Equal(t, labels, patched.GetLabels())
					if scenario.labels == nil {
						require.Equal(t, afterConcurrent, metadataSnapshot(t, w))
					}
				})
			}
		})
	}
}
