// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"testing"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
)

type bindingDeltaCapabilityBudgetTx struct {
	pgx.Tx
	t      *testing.T
	budget *relverdict.AdministrativeReadBudget
	calls  int
}

func (tx *bindingDeltaCapabilityBudgetTx) QueryRow(context.Context, string, ...any) pgx.Row {
	tx.calls++
	require.Zero(tx.t, tx.budget.RemainingRows())
	require.Zero(tx.t, tx.budget.RemainingReads())
	return bindingDeltaCapabilityBudgetRow{}
}

type bindingDeltaCapabilityBudgetRow struct{}

func (bindingDeltaCapabilityBudgetRow) Scan(dest ...any) error {
	// The aggregate still produces a row when the optional catalog objects are absent.
	for i, value := range dest {
		*value.(*bool) = i == 8 || i == 10 // Entirely absent optional migrations are consistent.
	}
	return nil
}

func TestBindingDeltaCapabilityBudget(t *testing.T) {
	const binding domain.AccessBindingID = "binding-a"
	ctx := seed.WithBindingClaim(context.Background(), seed.BindingClaim{
		ID: binding, Generation: 1, Token: "lease-token",
	})

	for _, tc := range []struct {
		name  string
		scope domain.Scope
		rows  int
	}{
		{name: "project", scope: domain.ScopeProject, rows: 28},
		{name: "account", scope: domain.ScopeAccount, rows: 5},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, boundary := range []struct {
				name  string
				short int
			}{
				{name: "exact"},
				{name: "one_row_short", short: 1},
			} {
				t.Run(boundary.name, func(t *testing.T) {
					budget := &relverdict.AdministrativeReadBudget{}
					rows := tc.rows - boundary.short
					require.NoError(t, budget.Charge(budget.RemainingRows()-rows, budget.RemainingReads()-1))
					tx := &bindingDeltaCapabilityBudgetTx{t: t, budget: budget}
					capture := &bindingSequenceCapture{
						binding: binding,
						parents: &resourceParentCapture{tx: tx, source: &resourceSourceCapture{budget: budget}},
					}

					err := capture.findRegistrationDeltaCapability(ctx, tc.scope)
					if boundary.short == 0 {
						require.NoError(t, err)
						require.Equal(t, 1, tx.calls)
						require.Zero(t, budget.RemainingRows())
						require.Zero(t, budget.RemainingReads())
						return
					}
					require.ErrorIs(t, err, kaname.ErrSourceReadLimit)
					require.Zero(t, tx.calls)
					require.Equal(t, rows, budget.RemainingRows())
					require.Equal(t, 1, budget.RemainingReads())
				})
			}
		})
	}
}
