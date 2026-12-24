// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build integration

package pg_test

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	bindingapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding"
	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/role"
)

func TestAssignableRolesOwnerPageRequiresCurrentVisibility(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	ctx := context.Background()
	pool := hsPool(t)
	logins := twoOperationLogins(t, pool)
	plans, err := authzmodel.Shared()
	require.NoError(t, err)
	views := pg.NewPrimaryAccountDecisions(pool, plans).PublicViews(pg.New(pool, nil))
	// The account owner does not need a configured relation port.
	palette := bindingapp.NewListAssignableRolesUseCase(views)
	caller := logins.presented(t, logins.first)
	first, token, err := palette.Execute(caller, "account", string(logins.a), role.ListFilter{PageSize: 1})
	require.NoError(t, err)
	require.Len(t, first, 1)
	require.NotEmpty(t, token)
	filter := role.ListFilter{PageSize: 1, PageToken: token}
	second, _, err := palette.Execute(caller, "account", string(logins.a), filter)
	require.NoError(t, err)
	require.Len(t, second, 1)
	require.NotEqual(t, first[0].RoleID, second[0].RoleID)
	for _, on := range []bool{true, false} {
		tag, err := pool.Exec(ctx, `UPDATE kaname.authority_account_access_state SET suspended=$2,revision=revision+1
			WHERE account_id=$1 AND suspended<>$2`, logins.a, on)
		require.NoError(t, err)
		require.EqualValues(t, 1, tag.RowsAffected())
	}
	stale, next, err := palette.Execute(caller, "account", string(logins.a), filter)
	require.Equal(t, codes.InvalidArgument, status.Code(err))
	require.Empty(t, stale)
	require.Empty(t, next)
	renewed, fresh, err := palette.Execute(caller, "account", string(logins.a), role.ListFilter{PageSize: 1})
	require.NoError(t, err)
	require.Equal(t, first, renewed)
	require.NotEmpty(t, fresh)
	require.NotEqual(t, token, fresh)
}
