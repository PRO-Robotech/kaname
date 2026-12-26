// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"encoding/json"
	"testing"

	"github.com/PRO-Robotech/kaname/internal/domain"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	"github.com/stretchr/testify/require"
)

func TestChargePolicyEpochLockSharedBudget(t *testing.T) {
	population := policyPopulationToken{generation: "1", count: 3, revision: "7"}
	budget := &relverdict.AdministrativeReadBudget{}
	plan := &policyPlan{
		accounts:     map[string]bool{"account": true},
		epochs:       json.RawMessage(`{"*":["1",1],"subject":["1",2]}`),
		exclusive:    map[string]bool{"subject": true},
		population:   &population,
		nativeBudget: budget,
	}
	w := &authorityWriteTx{
		population: &population,
		fence:      authorityFence{mode: kaname.AuthorityFenceAccounts, accounts: []domain.AccountID{"account"}},
	}
	p := &GrantPolicyWriters{}
	const chargedRows = 6 // Two exact keys, each read before, during, and after locking.
	require.NoError(t, budget.Charge(budget.RemainingRows()-3*chargedRows, budget.RemainingReads()-2))
	for _, phase := range []string{"prewait", "final"} {
		rows, reads := budget.RemainingRows(), budget.RemainingReads()
		writes, err := p.chargePolicyEpochLock(w, plan)
		require.NoError(t, err, "%s", phase)
		require.Equal(t, []string{"subject"}, writes)
		require.Equal(t, rows-chargedRows, budget.RemainingRows())
		require.Equal(t, reads-1, budget.RemainingReads())
	}
	require.Equal(t, chargedRows, budget.RemainingRows())
	_, err := p.chargePolicyEpochLock(w, plan)
	require.ErrorIs(t, err, kaname.ErrSourceReadLimit)
	require.Equal(t, chargedRows, budget.RemainingRows(), "a denied read charge spends no row budget")
}
