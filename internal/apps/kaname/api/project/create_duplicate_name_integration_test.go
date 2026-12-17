// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package project_test

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"

	operationpb "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/operations/operationspb"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/project"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

// IAM-PRJ-CR-NEG-NAME-DUP: Create принимает запрос, а отказ писателя
// возвращается вызывающему при чтении этой же операции через OperationService.Get.
func TestCreateProjectDuplicateNameCompletesWithAlreadyExists(t *testing.T) {
	env := newPNEEnv(t)
	owner, accountID, _ := seedUserAccountProject(t, t.Context(), env.pool, "create-duplicate")
	ctx := withPrincipal(owner)
	projects := project.NewHandler(project.NewCreateProjectUseCase(env.repo, env.opsRepo), nil, nil, nil, nil)
	operations := operationspb.NewHandler(env.opsRepo)
	const name = "duplicate-project"
	const originalDescription = "original project"

	create := func(description string) *operationpb.Operation {
		t.Helper()
		op, err := projects.Create(ctx, &iamv1.CreateProjectRequest{
			AccountId: string(accountID), Name: name, Description: description,
		})
		require.NoError(t, err)
		require.NotEmpty(t, op.GetId())
		require.False(t, op.GetDone())
		require.Nil(t, op.GetError())
		return op
	}
	await := func(id string) *operationpb.Operation {
		t.Helper()
		var done *operationpb.Operation
		require.EventuallyWithT(t, func(c *assert.CollectT) {
			var err error
			done, err = operations.Get(ctx, &operationpb.GetOperationRequest{OperationId: id})
			require.NoError(c, err)
			require.True(c, done.GetDone())
		}, 5*time.Second, 10*time.Millisecond, "операция %s должна завершиться", id)
		require.Equal(t, id, done.GetId())
		return done
	}

	first := create(originalDescription)
	firstResult := await(first.GetId())
	require.Nil(t, firstResult.GetError())
	var original iamv1.Project
	require.NoError(t, firstResult.GetResponse().UnmarshalTo(&original))
	require.NotEmpty(t, original.GetId())
	require.Equal(t, string(accountID), original.GetAccountId())
	require.Equal(t, name, original.GetName())

	duplicate := create("duplicate request")
	require.NotEqual(t, first.GetId(), duplicate.GetId())
	refusal := await(duplicate.GetId())
	require.Nil(t, refusal.GetResponse())
	require.NotNil(t, refusal.GetError())
	require.Equal(t, int32(codes.AlreadyExists), refusal.GetError().GetCode())
	require.Equal(t, "Project with name duplicate-project already exists", refusal.GetError().GetMessage())

	var candidate iamv1.CreateProjectMetadata
	require.NoError(t, refusal.GetMetadata().UnmarshalTo(&candidate))
	require.Equal(t, string(accountID), candidate.GetAccountId())
	require.NotEmpty(t, candidate.GetProjectId())
	require.NotEqual(t, original.GetId(), candidate.GetProjectId())
	require.False(t, projectRowExists(t, ctx, env.pool, domain.ProjectID(candidate.GetProjectId())))
	require.Equal(t, 1, countRows(t, ctx, env.pool, `
		SELECT count(*) FROM kaname.projects WHERE account_id = $1 AND name = $2`, string(accountID), name))

	var id, description string
	require.NoError(t, env.pool.QueryRow(ctx, `
		SELECT id, description FROM kaname.projects WHERE account_id = $1 AND name = $2`, string(accountID), name).Scan(&id, &description))
	require.Equal(t, original.GetId(), id)
	require.Equal(t, originalDescription, description)
}
