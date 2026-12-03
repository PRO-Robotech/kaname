// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"testing"

	"github.com/PRO-Robotech/kaname/internal/domain"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/stretchr/testify/require"
)

func TestOrdinaryRegistrationIssuerScopeInventory(t *testing.T) {
	old := []domain.ContainerScope{
		{Registered: true, AccountID: "acc_old-------------", ProjectID: "prj_old-------------"},
		{Registered: true, AccountID: "acc_shared----------"},
	}
	next := []domain.ContainerScope{
		{Registered: true, AccountID: "acc_new-------------", ProjectID: "prj_new-------------"},
		{Registered: true, AccountID: "acc_shared----------"},
	}
	scopes, owner, err := ordinaryRegistrationGrantScopes(old, next)
	require.NoError(t, err)
	require.Equal(t, domain.ScopeAnchor{Type: "project", ID: "prj_new-------------"}, owner)
	require.Equal(t, []domain.ScopeAnchor{
		{Type: "account", ID: "acc_new-------------"}, {Type: "account", ID: "acc_old-------------"}, {Type: "account", ID: "acc_shared----------"},
		{Type: "cluster", ID: domain.ClusterSingletonID},
		{Type: "project", ID: "prj_new-------------"}, {Type: "project", ID: "prj_old-------------"},
	}, scopes)

	_, _, err = ordinaryRegistrationGrantScopes(old, nil)
	require.ErrorIs(t, err, kaname.ErrSourceUnconfirmed)
	next[0].Registered = false
	_, _, err = ordinaryRegistrationGrantScopes(old, next)
	require.ErrorIs(t, err, kaname.ErrSourceUnconfirmed)
}
