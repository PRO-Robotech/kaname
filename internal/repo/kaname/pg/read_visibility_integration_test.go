// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build integration

package pg_test

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/authzsnapshot"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kanamerepo "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
)

func TestPageVisibilityTracksRestorationOnTheAffectedScope(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	r, owner := writerProtocolRigBeforePreparation(t)
	a, b := domain.AccountID(r.a), domain.AccountID(r.b)
	projectA := seedProject(t, r.ctx, owner, a, "restored-account")
	var personA, personB domain.UserID
	require.NoError(t, r.admin.QueryRow(r.ctx,
		"SELECT owner_user_id FROM kaname.accounts WHERE id=$1", a).Scan(&personA))
	require.NoError(t, r.admin.QueryRow(r.ctx,
		"SELECT owner_user_id FROM kaname.accounts WHERE id=$1", b).Scan(&personB))
	seedMembership(t, r.ctx, r.admin, personA, a, "ACTIVE")
	seedMembership(t, r.ctx, r.admin, personB, b, "ACTIVE")

	fullContractActivate(t, r)
	_, err := owner.BootstrapCatalogPublication(r.ctx, r.bundle, nil)
	require.NoError(t, err)
	publication, err := kanamepg.NewCatalogRepo(r.runtime).LoadActivePublication(r.ctx)
	require.NoError(t, err)
	ctx, err := authzsnapshot.WithContext(r.ctx, &publication)
	require.NoError(t, err)
	plans, err := authzmodel.Shared()
	require.NoError(t, err)
	views := kanamepg.NewPrimaryAccountDecisions(r.runtime, plans).PublicViews(r.repo)
	snapshots := views.(interface {
		OpenResourceSnapshot(context.Context) (kanamerepo.ResourceSnapshot, error)
	})

	type stamps struct {
		projectA, cluster, selectedB string
		memberA, mineA, mineB        string
	}
	read := func() stamps {
		t.Helper()
		snapshot, err := snapshots.OpenResourceSnapshot(ctx)
		require.NoError(t, err)
		defer snapshot.Rollback(ctx)
		projects := snapshot.(interface {
			ResourceVisibility(context.Context, domain.AccountID, string, []string, []string, bool) (string, error)
		})
		memberships, err := r.repo.MembershipReader(ctx)
		require.NoError(t, err)
		defer memberships.Close(ctx)

		var got stamps
		got.projectA, err = projects.ResourceVisibility(ctx, "", "project", nil, []string{string(projectA.ID)}, false)
		require.NoError(t, err)
		got.cluster, err = projects.ResourceVisibility(ctx, "", "project", nil, nil, true)
		require.NoError(t, err)
		got.selectedB, err = projects.ResourceVisibility(ctx, b, "project", []string{r.a}, []string{string(projectA.ID)}, true)
		require.NoError(t, err)
		got.memberA, err = memberships.MembershipVisibility(ctx, a, personB)
		require.NoError(t, err)
		require.Equal(t, got.projectA, got.memberA)
		got.mineA, err = memberships.MembershipVisibility(ctx, "", personA)
		require.NoError(t, err)
		require.Equal(t, got.projectA, got.mineA)
		got.mineB, err = memberships.MembershipVisibility(ctx, "", personB)
		require.NoError(t, err)
		require.Equal(t, got.selectedB, got.mineB)
		return got
	}

	before := read()
	setSuspensionFixture(t, r, r.a, true, 0)
	require.Equal(t, before, read())
	setSuspensionFixture(t, r, r.a, false, 1)
	after := read()
	require.NotEqual(t, before.projectA, after.projectA)
	require.NotEqual(t, before.cluster, after.cluster)
	require.Equal(t, before.selectedB, after.selectedB)

	var rawAccess bool
	require.NoError(t, r.runtime.QueryRow(ctx, `
		SELECT has_table_privilege(current_user, 'kaname.authority_account_page_visibility',
			'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,TRIGGER')
	`).Scan(&rawAccess))
	require.False(t, rawAccess)
}
