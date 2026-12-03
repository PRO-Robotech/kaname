// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package kaname_test

import (
	"encoding/json"
	"testing"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/stretchr/testify/require"
)

func TestAccountCreationIDOrigin(t *testing.T) {
	issued := kaname.NewAccountCreateAuthority(domain.Account{})
	require.Equal(t, "generated", issued.IDSource)
	require.True(t, issued.HasIssuedIDOrigin())

	supplied := kaname.NewAccountCreateAuthority(domain.Account{ID: issued.Account.ID})
	require.Equal(t, "supplied", supplied.IDSource)
	require.True(t, supplied.HasIssuedIDOrigin())

	copy := supplied
	copy.IDSource = "generated"
	require.False(t, copy.HasIssuedIDOrigin())
	copy = issued
	copy.Account.ID = kaname.NewAccountCreateAuthority(domain.Account{}).Account.ID
	require.False(t, copy.HasIssuedIDOrigin())

	wire, err := json.Marshal(issued)
	require.NoError(t, err)
	var decoded kaname.AccountCreateAuthority
	require.NoError(t, json.Unmarshal(wire, &decoded))
	require.False(t, decoded.HasIssuedIDOrigin())
}
