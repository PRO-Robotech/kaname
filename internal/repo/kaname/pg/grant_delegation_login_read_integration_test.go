// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build integration

package pg_test

import (
	"context"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/corelib/principalwire"
	gdapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/grant_delegation"
	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/edgecredential"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

func TestGrantDelegationReadsRespectTheIssuedAccount(t *testing.T) {
	ctx := context.Background()
	pool := hsPool(t)
	logins := operationLoginsWithScope(t, pool, true)
	global, scoped := logins.presented(t, logins.first), logins.presented(t, logins.second)
	person := logins.first.ctx.UserID
	require.Equal(t, person, logins.second.ctx.UserID)

	repo := pg.New(pool, nil)
	grantAdmin := func(account domain.AccountID, subject string) {
		t.Helper()
		_, err := pool.Exec(ctx, "INSERT INTO kaname.relation_fact(object_type,object_id,relation,subject) VALUES ('account',$1,'admin',$2)",
			account, subject)
		require.NoError(t, err)
	}
	grantAdmin(logins.b, "user:"+person)
	a := seedGrantDelegationReadPair(t, ctx, repo, logins.a, person)
	b := seedGrantDelegationReadPair(t, ctx, repo, logins.b, person)

	plans, err := authzmodel.Shared()
	require.NoError(t, err)
	views := pg.NewPrimaryAccountDecisions(pool, plans).PublicViews(repo)
	get := gdapp.NewGetGrantDelegationUseCase(views).WithRelationStore(unusedPageRelations{t})
	list := gdapp.NewListGrantDelegationsUseCase(views).WithRelationStore(unusedPageRelations{t})
	handler := gdapp.NewHandler(nil, get, list, nil)

	readPage := func(c context.Context, want domain.GrantDelegation, token string, size int64) string {
		t.Helper()
		row, err := get.Execute(c, want.ID)
		require.NoError(t, err)
		rows, next, err := list.Execute(c, gdapp.ListInput{AccountID: string(want.AccountID), PageSize: size, PageToken: token})
		require.NoError(t, err)
		require.Equal(t, want, row)
		require.Equal(t, []domain.GrantDelegation{row}, rows)
		return next
	}

	tokenA := readPage(global, a[0], "", 1)
	tokenB := readPage(global, b[0], "", 1)
	scopedB := readPage(scoped, b[0], "", 1)
	require.NotEmpty(t, tokenA)
	require.NotEmpty(t, tokenB)
	require.NotEmpty(t, scopedB)
	require.Empty(t, readPage(global, a[1], tokenA, 2))

	_, elsewhere := get.Execute(scoped, a[0].ID)
	_, missing := get.Execute(scoped, domain.GrantDelegationID(ids.NewID(domain.PrefixGrantDelegation)))
	require.Equal(t, codes.PermissionDenied, status.Code(elsewhere))
	require.Equal(t, status.Convert(missing).Proto(), status.Convert(elsewhere).Proto())
	_, _, err = list.Execute(scoped, gdapp.ListInput{AccountID: string(logins.a)})
	require.Equal(t, status.Convert(elsewhere).Proto(), status.Convert(err).Proto())

	_, _, err = list.Execute(global, gdapp.ListInput{AccountID: string(logins.b), PageSize: 1, PageToken: tokenA})
	require.Equal(t, codes.InvalidArgument, status.Code(err), "the account selector is part of the cursor")
	_, _, err = list.Execute(scoped, gdapp.ListInput{AccountID: string(logins.b), PageSize: 1, PageToken: tokenB})
	require.Equal(t, codes.InvalidArgument, status.Code(err), "two logins of the same person have distinct cursors")

	forwarded := metadata.NewIncomingContext(ctx, metadata.Pairs(
		principalwire.MetaPrincipalType, "user",
		principalwire.MetaPrincipalID, person,
		edgecredential.MetaSessionID, logins.second.ctx.SessionID,
	))
	listRequest := &iamv1.ListGrantDelegationsRequest{AccountId: string(logins.b), PageSize: 2, PageToken: scopedB}
	listResponse := callForwardedProjectRead(t, forwarded, iamv1.GrantDelegationService_List_FullMethodName, listRequest,
		func(c context.Context, req any) (any, error) {
			return handler.List(c, req.(*iamv1.ListGrantDelegationsRequest))
		}).(*iamv1.ListGrantDelegationsResponse)
	require.Len(t, listResponse.GetGrantDelegations(), 1)
	require.Equal(t, string(b[1].ID), listResponse.GetGrantDelegations()[0].GetId())
	require.Empty(t, listResponse.GetNextPageToken())

	w, err := repo.Writer(ctx)
	require.NoError(t, err)
	defer func() { _ = w.Rollback(ctx) }()
	delegations := w.AccessBindingsW().GrantDelegationsW()
	_, err = delegations.LockForRevoke(ctx, a[1].ID)
	require.NoError(t, err)
	revoked, err := delegations.MarkRevoked(ctx, a[1].ID, a[1].DelegatedBy, time.Now().UTC())
	require.NoError(t, err)
	require.NoError(t, w.Commit(ctx))
	_, _, err = list.Execute(global, gdapp.ListInput{AccountID: string(logins.a), PageSize: 1, PageToken: tokenA})
	require.Equal(t, codes.InvalidArgument, status.Code(err), "revocation changes the selected account revision")
	require.Empty(t, readPage(global, revoked, readPage(global, a[0], "", 1), 1))
	require.Empty(t, readPage(global, b[1], tokenB, 1), "the other account keeps its revision")

	machine := operations.WithPrincipal(ctx, operations.Principal{Type: "service_account", ID: string(b[0].DelegateID)})
	own, err := get.Execute(machine, b[0].ID)
	require.NoError(t, err, "the delegate can read its own delegation")
	require.Equal(t, b[0], own)
	_, _, err = list.Execute(machine, gdapp.ListInput{AccountID: string(logins.b)})
	require.Equal(t, codes.PermissionDenied, status.Code(err), "delegate status alone provides Get access")
	grantAdmin(logins.b, "service_account:"+string(b[0].DelegateID))
	require.NotEmpty(t, readPage(machine, b[0], "", 1), "a service account with account admin can list")
}

func seedGrantDelegationReadPair(t *testing.T, ctx context.Context, repo *pg.Repository, account domain.AccountID, actor string) [2]domain.GrantDelegation {
	t.Helper()
	role := seedCustomRole(t, ctx, repo, account, "delegation_test_role")
	delegates := []domain.ServiceAccount{
		seedSA(t, ctx, repo, account, "delegation-first"),
		seedSA(t, ctx, repo, account, "delegation-second"),
	}
	w, err := repo.Writer(ctx)
	require.NoError(t, err)
	defer func() { _ = w.Rollback(ctx) }()
	base := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	var out [2]domain.GrantDelegation
	for i, delegate := range delegates {
		out[i], err = w.AccessBindingsW().GrantDelegationsW().Insert(ctx, domain.GrantDelegation{
			ID:           domain.GrantDelegationID(ids.NewID(domain.PrefixGrantDelegation)),
			AccountID:    account,
			DelegateID:   delegate.ID,
			RoleIDs:      []domain.RoleID{role.ID},
			TargetTypes:  []string{"registry.registries"},
			SubjectTypes: []domain.SubjectType{domain.SubjectTypeUser},
			Module:       "registry",
			DelegatedBy:  domain.GrantDelegationActor{Type: "user", ID: actor},
			CreatedAt:    base.Add(time.Duration(i) * time.Second),
		})
		require.NoError(t, err)
	}
	require.NoError(t, w.Commit(ctx))
	return out
}
