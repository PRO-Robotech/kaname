// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"

	"github.com/PRO-Robotech/corelib/grpcsrv"
	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/corelib/principalwire"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/account"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/project"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/operationresolver"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/edgecredential"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

func TestOperationTarget_CreationCommitsOnlyWithItsWriter(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: PostgreSQL")
	}
	ctx, pool := catalogPool(t)
	l := twoOperationLogins(t, pool)
	a := l.presented(t, l.first)
	inner := shared.NewTerminalRefusalRepo(operations.NewRepo(pool, "kaname"))
	repo, err := pg.NewOperationRepo(pool, inner)
	require.NoError(t, err)
	storage := pg.New(pool, nil)
	const id = "prj00000000000000033"
	op := operationFor(t, a, &iamv1.CreateProjectMetadata{ProjectId: id, AccountId: string(l.a)})
	attach, err := shared.AdmitResourceCreation(a, repo, op)
	require.NoError(t, err)
	worker := attach(operations.WithPrincipal(context.Background(), op.Principal))
	check := func(expected bool) {
		t.Helper()
		var bound, proof bool
		require.NoError(t, pool.QueryRow(ctx, `SELECT target_generation IS NOT NULL,write_proof IS NOT NULL
   FROM kaname.operation_admissions WHERE operation_id=$1`, op.ID).Scan(&bound, &proof))
		require.Equal(t, expected, bound)
		require.NotEqual(t, expected, proof)
	}
	insert := func(c context.Context, account domain.AccountID, commit, allowed bool) {
		t.Helper()
		w, err := storage.Writer(c)
		require.NoError(t, err)
		defer func() { _ = w.Rollback(c) }()
		_, err = w.ProjectsW().Insert(c, domain.Project{ID: id, AccountID: account, Name: "test-commit"})
		if !allowed {
			require.Error(t, err)
			return
		}
		require.NoError(t, err)
		if commit {
			require.NoError(t, w.Commit(c))
		}
	}
	check(false)
	insert(worker, l.b, true, false)
	check(false)
	insert(worker, l.a, false, true)
	check(false)
	insert(ctx, l.a, true, true)
	check(false)
	list := shared.NewResourceOperationsUseCase(repo, "iam.project", &operationListCheck{})
	page, _, err := list.Execute(a, id, 1, "")
	require.NoError(t, err)
	require.Empty(t, page, "a matching ID from a different transaction cannot adopt a pending creation")
	_, err = pool.Exec(ctx, "DELETE FROM kaname.projects WHERE id=$1", id)
	require.NoError(t, err)
	insert(worker, l.a, true, true)
	check(true)
	owned := repo.PublicReads().(operations.OwnedOperationRepo)
	_, err = owned.CancelOwned(a, op.ID, operations.OwnerFromPrincipal(op.Principal))
	require.ErrorIs(t, err, operations.ErrAlreadyDone, "a committed creation cannot be canceled before MarkDone")
	page, _, err = list.Execute(a, id, 1, "")
	require.NoError(t, err)
	require.Len(t, page, 1)
	require.Equal(t, op.ID, page[0].ID)
	_, err = pool.Exec(ctx, "DELETE FROM kaname.projects WHERE id=$1", id)
	require.NoError(t, err)
	insert(worker, l.a, true, false)
	insert(ctx, l.a, true, true)
	page, _, err = list.Execute(a, id, 1, "")
	require.NoError(t, err)
	require.Empty(t, page)
	// Crash after writing the original, crash before writing the replacement,
	// and a cancellation that wins before the worker. All reference a live ID.
	pendingCreate := func() (operations.Operation, context.Context) {
		t.Helper()
		cmd := operationFor(t, a, &iamv1.CreateProjectMetadata{ProjectId: id, AccountId: string(l.a)})
		bind, err := shared.AdmitResourceCreation(a, repo, cmd)
		require.NoError(t, err)
		return cmd, bind(operations.WithPrincipal(context.Background(), cmd.Principal))
	}
	uncommitted, _ := pendingCreate()
	canceled, canceledWorker := pendingCreate()
	_, err = owned.CancelOwned(a, canceled.ID, operations.OwnerFromPrincipal(canceled.Principal))
	require.NoError(t, err)
	sweep := operations.NewReconciler(pool, operationresolver.New(storage, nil, nil), operations.ReconcilerConfig{Schema: "kaname", OrphanGrace: time.Nanosecond})
	n, err := sweep.Sweep(ctx)
	require.NoError(t, err)
	require.Equal(t, 2, n)
	recovered, err := repo.Get(ctx, op.ID)
	require.NoError(t, err)
	require.True(t, recovered.Done)
	require.Nil(t, recovered.Error)
	require.Empty(t, recovered.Response.GetValue(), "never recover a replacement into an old operation")
	interrupted, err := repo.Get(ctx, uncommitted.ID)
	require.NoError(t, err)
	require.True(t, interrupted.Done)
	require.NotNil(t, interrupted.Error)
	require.Nil(t, interrupted.Response)
	_, err = pool.Exec(ctx, "DELETE FROM kaname.projects WHERE id=$1", id)
	require.NoError(t, err)
	insert(canceledWorker, l.a, true, false)

	// Exercise the real asynchronous use case including context detachment.
	pending, err := project.NewCreateProjectUseCase(storage, repo).Execute(a, domain.Project{AccountID: l.a, Name: "worker-project"})
	require.NoError(t, err)
	completed := awaitOperation(t, ctx, repo, pending.ID)
	require.Nil(t, completed.Error)
	var m iamv1.CreateProjectMetadata
	require.NoError(t, completed.Metadata.UnmarshalTo(&m))
	page, _, err = list.Execute(a, m.ProjectId, 1, "")
	require.NoError(t, err)
	require.Len(t, page, 1)
	require.Equal(t, pending.ID, page[0].ID)
}

func operationOwnerLogin(t *testing.T, w sevenCRUDPublicWorld) context.Context {
	t.Helper()
	return globalOperationLogin(t, w.ctx, w.r.admin, w.r.runtime, w.owner, "wn21")
}

func globalOperationLogin(t *testing.T, base context.Context, admin, runtime *pgxpool.Pool, user, tag string) context.Context {
	t.Helper()
	raw, session := forwardedOperationLogin(t, base, admin, user, tag)
	verified := edgecredential.From(raw)
	login, ok, err := authzguard.ResolveOperationLogin(verified, pg.NewHumanSessionRepo(runtime))
	require.NoError(t, err)
	require.True(t, ok)
	require.Equal(t, session.ID, login.Session)
	require.True(t, login.Scope.Global)
	return verified
}

func forwardedOperationLogin(t *testing.T, base context.Context, admin *pgxpool.Pool, user, tag string) (context.Context, domain.HumanSession) {
	t.Helper()
	return forwardedOperationLoginACR(t, base, admin, user, tag, "")
}

func forwardedOperationLoginACR(t *testing.T, base context.Context, admin *pgxpool.Pool, user, tag, acr string) (context.Context, domain.HumanSession) {
	t.Helper()
	return forwardedScopedOperationLogin(t, base, admin, user, tag, acr, domain.OperationScope{Global: true})
}

func forwardedScopedOperationLogin(t *testing.T, base context.Context, admin *pgxpool.Pool, user, tag, acr string, scope domain.OperationScope) (context.Context, domain.HumanSession) {
	t.Helper()
	session := hsSession(domain.UserID(user), ceremonyPad(tag), time.Now().UTC().Add(-time.Minute))
	session.OperationScope = scope
	return forwardCreationSession(t, base, admin, session, acr), session
}

func forwardCreationSession(t *testing.T, base context.Context, admin *pgxpool.Pool, session domain.HumanSession, acr string) context.Context {
	t.Helper()
	hsIssue(t, pg.NewHumanSessionRepo(admin), session)
	md := metadata.Pairs(principalwire.MetaPrincipalType, "user", principalwire.MetaPrincipalID, string(session.UserID),
		edgecredential.MetaSessionID, string(session.ID))
	if acr != "" {
		md.Set(principalwire.MetaTokenACR, acr)
	}
	ctx := metadata.NewIncomingContext(base, md)
	var verified context.Context
	handler := grpc.UnaryHandler(func(c context.Context, _ any) (any, error) {
		verified = c
		return nil, nil
	})
	chain := grpcsrv.PrincipalExtractUnary(grpcsrv.NewTrustDomain(""), grpcsrv.NewTrustedForwarders())
	for i := len(chain) - 1; i >= 0; i-- {
		ic, next := chain[i], handler
		handler = func(c context.Context, r any) (any, error) {
			return ic(c, r, &grpc.UnaryServerInfo{FullMethod: iamv1.ProjectService_Create_FullMethodName}, next)
		}
	}
	_, err := handler(ctx, nil)
	require.NoError(t, err)
	require.NotNil(t, verified)
	return verified
}

func TestOperationTarget_FullAccountCreationCommitsGeneration(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: PostgreSQL")
	}
	w := sevenCRUDPublicFixture(t, "account.create", "")
	c := globalOperationLogin(t, w.ctx, w.r.admin, w.r.runtime, w.actor, "wn22")
	repo, err := pg.NewOperationRepo(w.r.runtime, shared.NewTerminalRefusalRepo(operations.NewRepo(w.r.runtime, "kaname")))
	require.NoError(t, err)
	uc := account.NewCreateAccountUseCase(w.full, repo).WithAccountCreateWriter(w.factory)
	op, err := uc.Execute(c, domain.Account{Name: "account-history"})
	require.NoError(t, err)
	require.NotNil(t, op)
	done := awaitOperation(t, w.ctx, repo, op.ID)
	require.Nil(t, done.Error)
	var created iamv1.CreateAccountMetadata
	require.NoError(t, done.Metadata.UnmarshalTo(&created))
	require.NotEmpty(t, created.GetAccountId())
	require.NotEmpty(t, created.GetDefaultProjectId())
	require.Equal(t, 1, sevenCRUDCount(t, w, `SELECT count(*) FROM kaname.projects WHERE id=$1 AND account_id=$2 AND name='default'`, created.GetDefaultProjectId(), created.GetAccountId()))
	// The same transaction creates two objects. The command belongs to
	// the account and must not be attributed to its default project.
	check := &operationListCheck{}
	accounts := shared.NewResourceOperationsUseCase(repo, "iam.account", check)
	projects := shared.NewResourceOperationsUseCase(repo, "iam.project", check)
	page, _, err := accounts.Execute(c, created.GetAccountId(), 1, "")
	require.NoError(t, err)
	require.Len(t, page, 1)
	require.Equal(t, op.ID, page[0].ID)
	children, _, err := projects.Execute(c, created.GetDefaultProjectId(), 1, "")
	require.NoError(t, err)
	require.Empty(t, children)
	all, _, err := repo.List(c, operations.ListFilter{AccountID: created.GetAccountId()})
	require.NoError(t, err)
	require.Len(t, all, 1)
	require.Equal(t, op.ID, all[0].ID)
}

func TestOperationTarget_FullProjectCreationCommitsGeneration(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: PostgreSQL")
	}
	w := sevenCRUDPublicFixture(t, "project.create", "")
	c := operationOwnerLogin(t, w)
	repo, err := pg.NewOperationRepo(w.r.runtime, shared.NewTerminalRefusalRepo(operations.NewRepo(w.r.runtime, "kaname")))
	require.NoError(t, err)
	op, err := project.NewCreateProjectUseCase(w.full, repo).WithProjectCreateWriter(w.factory).Execute(c, w.project)
	require.NoError(t, err)
	assertProjectCreationHistory(t, w, c, repo, op)
}

func assertEnrolledProjectHistory(t *testing.T, w sevenCRUDPublicWorld, writer kaname.ProjectCreationWriter) {
	t.Helper()
	c := operationOwnerLogin(t, w)
	repo, err := pg.NewOperationRepo(w.r.runtime, shared.NewTerminalRefusalRepo(operations.NewRepo(w.r.runtime, "kaname")))
	require.NoError(t, err)
	op, err := project.NewCreateProjectUseCase(w.r.repo, repo).WithProjectCreateCommand(writer).Execute(c, domain.Project{AccountID: domain.AccountID(w.r.a), Name: "enrolled-history"})
	require.NoError(t, err)
	assertProjectCreationHistory(t, w, c, repo, op)
}

func assertProjectCreationHistory(t *testing.T, w sevenCRUDPublicWorld, c context.Context, repo *pg.OperationRepo, op *operations.Operation) {
	t.Helper()
	require.NotNil(t, op)

	completed := awaitOperation(t, w.ctx, repo, op.ID)
	require.Nil(t, completed.Error)
	var m iamv1.CreateProjectMetadata
	require.NoError(t, completed.Metadata.UnmarshalTo(&m))
	list := shared.NewResourceOperationsUseCase(repo, "iam.project", &operationListCheck{})
	page, _, err := list.Execute(c, m.ProjectId, 1, "")
	require.NoError(t, err)
	require.Len(t, page, 1)
	require.Equal(t, op.ID, page[0].ID)
}
