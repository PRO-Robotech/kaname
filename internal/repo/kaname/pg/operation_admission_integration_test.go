// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/presentedcred"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

func (l operationLogins) presented(t *testing.T, scene codeScene) context.Context {
	t.Helper()
	var output context.Context
	ctx := metadata.NewIncomingContext(context.Background(), metadata.Pairs(presentedcred.MetadataKey, "Bearer "+scene.at.Token))
	_, err := l.reader.UnaryOver(nil)(ctx, nil, &grpc.UnaryServerInfo{FullMethod: "/kaname.cloud.iam.v1.ProjectService/Update"}, func(c context.Context, _ any) (any, error) {
		output = c
		return nil, nil
	})
	require.NoError(t, err)
	require.NotNil(t, output)
	return output
}

func operationFor(t *testing.T, ctx context.Context, m proto.Message) operations.Operation {
	t.Helper()
	op, err := operations.NewFromContext(ctx, domain.PrefixOperationIAM, "private operation description", m)
	require.NoError(t, err)
	return op
}

func TestOperationTarget_AdmissionIsAtomic(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: PostgreSQL")
	}
	ctx, pool := catalogPool(t)
	l := twoOperationLogins(t, pool)
	a, b := l.presented(t, l.first), l.presented(t, l.second)
	inner := shared.NewTerminalRefusalRepo(operations.NewRepo(pool, "kaname"))
	repo, err := pg.NewOperationRepo(pool, inner)
	require.NoError(t, err)
	t.Run("internal machine has no public receipt", func(t *testing.T) { checkPrivateMachineAdmission(t, l, repo) })
	t.Run("account login cannot submit a signed global user command", func(t *testing.T) {
		for _, caller := range []context.Context{a, b} {
			op := operationFor(t, caller, &iamv1.UpdateUserMetadata{UserId: l.first.ctx.UserID, AccountId: string(l.a)})
			op.ResourceID = l.first.ctx.UserID
			err := repo.AdmitSignedUserOperation(caller, op, func(context.Context, operations.Operation) error {
				t.Fatal("account-specific login reached a global writer")
				return nil
			})
			require.Equal(t, codes.PermissionDenied, status.Code(err))
		}
	})
	const project = "prj00000000000000018"
	_, err = pool.Exec(ctx, "INSERT INTO kaname.projects (id,account_id,name) VALUES ($1,$2,'test-oh18')", project, string(l.a))
	require.NoError(t, err)
	// The denormalized search columns intentionally disagree with ownership.
	update := &iamv1.UpdateProjectMetadata{ProjectId: project, AccountId: string(l.b)}
	op := operationFor(t, a, update)
	op.ResourceID = "historical-index"
	require.NoError(t, repo.Create(a, op))
	var account, object string
	var matches bool
	require.NoError(t, pool.QueryRow(ctx, `SELECT a.account_id,a.target_id,a.target_generation=t.generation
 FROM kaname.operation_admissions a JOIN LATERAL kaname.operation_live_target(a.target_type,a.target_id)t ON true
 WHERE operation_id=$1`, op.ID).Scan(&account, &object, &matches))
	require.Equal(t, string(l.a), account)
	require.Equal(t, project, object)
	require.True(t, matches)
	read, err := inner.Get(ctx, op.ID)
	require.NoError(t, err)
	require.True(t, proto.Equal(op.Metadata, read.Metadata))
	var resourceIndex, accountIndex string
	require.NoError(t, pool.QueryRow(ctx, "SELECT resource_id,account_id FROM kaname.operations WHERE id=$1", op.ID).Scan(&resourceIndex, &accountIndex))
	require.Equal(t, op.ResourceID, resourceIndex)
	require.Equal(t, string(l.b), accountIndex)
	require.Equal(t, op.Principal, read.Principal)
	claimed, err := repo.ClaimForExecution(ctx, op.ID)
	require.NoError(t, err)
	require.True(t, claimed)
	denied := func(c context.Context, meta proto.Message) {
		t.Helper()
		refused := operationFor(t, c, meta)
		require.Equal(t, codes.PermissionDenied, status.Code(repo.Create(c, refused)))
		_, err := inner.Get(ctx, refused.ID)
		require.ErrorIs(t, err, operations.ErrNotFound)
	}
	denied(b, update)
	denied(a, &iamv1.UpdateUserMetadata{UserId: l.first.ctx.UserID, AccountId: string(l.a)})
	denied(b, &iamv1.CreateProjectMetadata{ProjectId: project, AccountId: string(l.a)})
	denied(a, &iamv1.CreateRoleMetadata{RoleId: "no-owner"})
	denied(a, &iamv1.DeleteGroupMetadata{GroupId: project, AccountId: string(l.a)})
	denied(a, &iamv1.ApplyModuleMetadata{Module: "global"})
	denied(a, &iamv1.Project{Id: project})
	candidate := operationFor(t, a, &iamv1.CreateProjectMetadata{ProjectId: project, AccountId: string(l.a)})
	require.NoError(t, repo.CreateWithPrincipal(a, candidate, candidate.Principal))
	var pending bool
	require.NoError(t, pool.QueryRow(ctx, "SELECT proposed AND target_generation IS NULL FROM kaname.operation_admissions WHERE operation_id=$1", candidate.ID).Scan(&pending))
	require.True(t, pending, "a failed creation cannot borrow an existing generation")
	wrongAuthor := operationFor(t, a, update)
	wrongAuthor.Principal.ID = "other"
	require.Equal(t, codes.PermissionDenied, status.Code(repo.Create(a, wrongAuthor)))
	// A private job may have an actor for audit but no public receipt.
	task := operations.WithPrincipal(ctx, op.Principal)
	unproved := operationFor(t, task, update)
	require.NoError(t, repo.Create(task, unproved))
	var count int
	require.NoError(t, pool.QueryRow(ctx, "SELECT count(*) FROM kaname.operation_admissions WHERE operation_id=$1", unproved.ID).Scan(&count))
	require.Zero(t, count)
	// A failed second insert must roll back the operation itself.
	_, err = pool.Exec(ctx, "ALTER TABLE kaname.operation_admissions ADD CONSTRAINT fixture_failure CHECK (false) NOT VALID")
	require.NoError(t, err)
	aborted := operationFor(t, a, update)
	require.Error(t, repo.Create(a, aborted))
	_, err = inner.Get(ctx, aborted.ID)
	require.ErrorIs(t, err, operations.ErrNotFound)
	_, err = pool.Exec(ctx, "DELETE FROM kaname.operations WHERE id=$1", candidate.ID)
	require.NoError(t, err)
	require.NoError(t, pool.QueryRow(ctx, "SELECT count(*) FROM kaname.operation_admissions WHERE operation_id=$1", candidate.ID).Scan(&count))
	require.Zero(t, count)
}
