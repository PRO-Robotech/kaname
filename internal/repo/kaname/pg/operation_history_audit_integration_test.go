// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	operationpb "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/account"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/internal_operations"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

type auditPermission struct{ subject, relation, object string }

func (a *auditPermission) Check(_ context.Context, s, r, o string) (bool, error) {
	return *a == (auditPermission{s, r, o}), nil
}

func TestOperationTarget_HistoryGrantAuditFeeds(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: PostgreSQL")
	}
	ctx, pool := catalogPool(t)
	l := twoOperationLogins(t, pool)
	other := l.otherPerson(t, "adm74", 0x6d80)
	author := l.presented(t, other)
	owner, second := l.presented(t, l.first), l.presented(t, l.second)
	repo, err := pg.NewOperationRepo(pool, shared.NewTerminalRefusalRepo(operations.NewRepo(pool, "kaname")))
	require.NoError(t, err)
	add := func(c context.Context, id string) string {
		t.Helper()
		op := operationFor(t, c, &iamv1.UpdateAccountMetadata{AccountId: id})
		require.NoError(t, repo.Create(c, op))
		require.NoError(t, repo.MarkError(c, op.ID, status.New(codes.Aborted, "private message").Proto()))
		return op.ID
	}
	a, b := string(l.a), string(l.b)
	id := add(author, a)
	foreign := add(second, b)
	check := func(row *operationpb.Operation) {
		t.Helper()
		require.Empty(t, row.CreatedBy)
		require.Empty(t, row.GetPrincipalId())
		require.Empty(t, row.GetPrincipalDisplayName())
		require.Equal(t, "Update", row.Description)
		require.Nil(t, row.Metadata)
		require.Nil(t, row.GetResponse())
		require.Equal(t, int32(codes.Aborted), row.GetError().Code)
		require.Empty(t, row.GetError().Message)
		require.Empty(t, row.GetError().Details)
	}
	checker := &auditPermission{}
	ac := account.NewHandler(nil, nil, nil, nil, nil).WithListAllOperations(account.NewListAllOperationsUseCase(pg.New(pool, nil), repo).WithRelationStore(checker, nil))
	feed := func(c context.Context, want codes.Code) {
		t.Helper()
		page, err := ac.ListAllOperations(c, &iamv1.ListAllAccountOperationsRequest{AccountId: a})
		require.Equal(t, want, status.Code(err), "%v", err)
		if want != codes.OK {
			return
		}
		require.Len(t, page.Operations, 1)
		require.Equal(t, id, page.Operations[0].Id)
		check(page.Operations[0])
	}
	feed(owner, codes.OK)
	feed(second, codes.PermissionDenied)
	feed(author, codes.PermissionDenied)
	subject := "user:" + other.ctx.UserID
	*checker = auditPermission{subject, "admin", "account:" + a}
	feed(author, codes.OK)
	internal := internal_operations.NewHandler(internal_operations.NewListIamOperationsUseCase(repo).WithAdminChecker(checker))
	// A rejected create naming A never belonged to the existing A. Only
	// the requester and cluster audit can see its safe outcome (OH-10).
	attemptAuthor := globalOperationLogin(t, ctx, pool, pool, other.ctx.UserID, "adm76")
	attempt := operationFor(t, attemptAuthor, &iamv1.CreateAccountMetadata{AccountId: a})
	require.NoError(t, repo.Create(attemptAuthor, attempt))
	require.NoError(t, repo.MarkError(attemptAuthor, attempt.ID, status.New(codes.AlreadyExists, "private duplicate").Proto()))
	feed(owner, codes.OK)
	feed(author, codes.OK)
	reader := shared.PublicOperationHandler(repo.PublicReads())
	requested := &operationpb.GetOperationRequest{OperationId: attempt.ID}
	receipt, err := reader.Get(attemptAuthor, requested)
	require.NoError(t, err)
	require.True(t, receipt.Done)
	require.Equal(t, int32(codes.AlreadyExists), receipt.GetError().GetCode())
	require.Empty(t, receipt.GetError().GetMessage())
	require.Nil(t, receipt.Metadata)
	_, err = reader.Get(owner, requested)
	require.Equal(t, codes.NotFound, status.Code(err))

	raw, session := forwardedOperationLogin(t, ctx, pool, other.ctx.UserID, "adm75")
	request := &iamv1.ListIamOperationsRequest{}
	_, err = internal.ListIamOperations(raw, request)
	require.Equal(t, codes.PermissionDenied, status.Code(err))
	*checker = auditPermission{subject, "system_admin", "cluster:cluster_root"}
	feed(author, codes.OK)
	_, err = internal.ListIamOperations(author, request)
	require.Equal(t, codes.PermissionDenied, status.Code(err))
	page, err := internal.ListIamOperations(raw, request)
	require.NoError(t, err)
	got := []string{}
	for _, row := range page.Operations {
		if row.Id == attempt.ID {
			require.Equal(t, "Create", row.Description)
			require.True(t, row.Done)
			require.Equal(t, int32(codes.AlreadyExists), row.GetError().GetCode())
			require.Empty(t, row.GetError().GetMessage())
			require.Nil(t, row.Metadata)
			require.Empty(t, row.GetPrincipalId())
		} else {
			check(row)
		}
		got = append(got, row.Id)
	}
	require.ElementsMatch(t, []string{id, foreign, attempt.ID}, got)
	_, err = pool.Exec(ctx, "UPDATE kaname.human_sessions SET ended_at=now(),ended_reason='logout' WHERE id=$1", string(session.ID))
	require.NoError(t, err)
	_, err = internal.ListIamOperations(raw, request)
	require.Equal(t, codes.PermissionDenied, status.Code(err))
}
