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
	result bindingDeltaCapabilityBudgetRow
}

func (tx *bindingDeltaCapabilityBudgetTx) QueryRow(context.Context, string, ...any) pgx.Row {
	tx.calls++
	require.Zero(tx.t, tx.budget.RemainingRows())
	require.Zero(tx.t, tx.budget.RemainingReads())
	return tx.result
}

type bindingDeltaCapabilityBudgetRow struct {
	previous   [11]bool
	projection string
}

func (r bindingDeltaCapabilityBudgetRow) Scan(dest ...any) error {
	for i, value := range r.previous {
		*dest[i].(*bool) = value
	}
	*dest[11].(*string) = r.projection
	return nil
}

func TestBindingDeltaCapabilityBudget(t *testing.T) {
	const binding domain.AccessBindingID = "binding-a"
	ctx := seed.WithBindingClaim(context.Background(), seed.BindingClaim{
		ID: binding, Generation: 1, Token: "lease-token",
	})

	t.Run("empty-account", func(t *testing.T) {
		for _, tc := range []struct {
			name           string
			rows, reads    int
			retained, want bool
		}{
			{"exact", 16, 19, false, true},
			{"one_row_short", 15, 19, false, false},
			{"one_read_short", 16, 18, false, false},
			{"retained_storage", 16, 19, true, false},
		} {
			t.Run(tc.name, func(t *testing.T) {
				budget := &relverdict.AdministrativeReadBudget{}
				require.NoError(t, budget.Charge(budget.RemainingRows()-tc.rows, budget.RemainingReads()-tc.reads))
				tx := &bindingEmptyBudgetTx{retained: tc.retained}
				capture := &bindingSequenceCapture{parents: &resourceParentCapture{tx: tx, source: &resourceSourceCapture{budget: budget}}}
				enabled, err := capture.canVerifyEmptyAccount(ctx, tx)
				require.NoError(t, err)
				require.Equal(t, tc.want, enabled)
				if tc.retained {
					require.Equal(t, 1, tx.calls)
					require.Equal(t, tc.rows-2, budget.RemainingRows())
					require.Equal(t, tc.reads-1, budget.RemainingReads())
					return
				}
				if !enabled {
					require.Zero(t, tx.calls)
					require.Equal(t, tc.rows, budget.RemainingRows())
					require.Equal(t, tc.reads, budget.RemainingReads())
					return
				}
				require.Equal(t, 1, tx.calls)
				require.NoError(t, chargeNativePolicyBudget(budget, 6, 8))
				require.NoError(t, chargeNativePolicyBudget(budget, 8, 10))
				require.Zero(t, budget.RemainingRows())
				require.Zero(t, budget.RemainingReads())
			})
		}
	})
	for _, tc := range []struct {
		name  string
		scope domain.Scope
		rows  int
	}{
		{name: "project", scope: domain.ScopeProject, rows: 31},
		{name: "account", scope: domain.ScopeAccount, rows: 5},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, boundary := range []struct {
				name                  string
				rowsShort, readsShort int
			}{
				{name: "exact"},
				{name: "one_row_short", rowsShort: 1},
				{name: "one_read_short", readsShort: 1},
			} {
				t.Run(boundary.name, func(t *testing.T) {
					budget := &relverdict.AdministrativeReadBudget{}
					rows, reads := tc.rows-boundary.rowsShort, 1-boundary.readsShort
					require.NoError(t, budget.Charge(budget.RemainingRows()-rows, budget.RemainingReads()-reads))
					tx := &bindingDeltaCapabilityBudgetTx{t: t, budget: budget, result: bindingDeltaCapabilityBudgetRow{
						previous:   [11]bool{8: true, 10: true}, // Absent predecessor migrations are consistent.
						projection: "absent",
					}}
					capture := &bindingSequenceCapture{
						binding: binding,
						parents: &resourceParentCapture{tx: tx, source: &resourceSourceCapture{budget: budget}},
					}

					err := capture.findRegistrationDeltaCapability(ctx, tc.scope)
					if boundary.rowsShort == 0 && boundary.readsShort == 0 {
						require.NoError(t, err)
						require.Equal(t, 1, tx.calls)
						require.Zero(t, budget.RemainingRows())
						require.Zero(t, budget.RemainingReads())
						return
					}
					require.ErrorIs(t, err, kaname.ErrSourceReadLimit)
					require.Zero(t, tx.calls)
					require.Equal(t, rows, budget.RemainingRows())
					require.Equal(t, reads, budget.RemainingReads())
				})
			}
		})
	}
}

type bindingEmptyBudgetTx struct {
	pgx.Tx
	calls    int
	retained bool
}

func (tx *bindingEmptyBudgetTx) QueryRow(context.Context, string, ...any) pgx.Row {
	tx.calls++
	return bindingEmptyBudgetRow{retained: tx.retained}
}

type bindingEmptyBudgetRow struct{ retained bool }

func (r bindingEmptyBudgetRow) Scan(dest ...any) error {
	*dest[0].(*int), *dest[1].(*int) = 2, 2
	*dest[2].(*bool) = !r.retained
	return nil
}

func TestBindingProjectionCapability(t *testing.T) {
	const binding domain.AccessBindingID = "binding-a"
	ctx := seed.WithBindingClaim(context.Background(), seed.BindingClaim{
		ID: binding, Generation: 1, Token: "lease-token",
	})
	for _, tc := range []struct {
		name, projection              string
		hasInvite, hasCreation        bool
		inviteConsistent              bool
		wantProjection, wantRejection bool
	}{
		{name: "previous", projection: "absent", hasInvite: true, hasCreation: true, inviteConsistent: true},
		{name: "complete", projection: "valid", hasInvite: true, hasCreation: true, inviteConsistent: true, wantProjection: true},
		{name: "partial_projection", projection: "invalid", hasInvite: true, hasCreation: true, inviteConsistent: true, wantRejection: true},
		{name: "missing_invite", projection: "valid", hasCreation: true, inviteConsistent: true, wantRejection: true},
		{name: "changed_invite", projection: "valid", hasInvite: true, hasCreation: true, wantRejection: true},
		{name: "missing_creation", projection: "valid", hasInvite: true, inviteConsistent: true, wantRejection: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			budget := &relverdict.AdministrativeReadBudget{}
			require.NoError(t, budget.Charge(budget.RemainingRows()-31, budget.RemainingReads()-1))
			tx := &bindingDeltaCapabilityBudgetTx{t: t, budget: budget, result: bindingDeltaCapabilityBudgetRow{
				previous:   [11]bool{true, true, true, true, true, true, tc.hasCreation, tc.hasCreation, true, tc.hasInvite, tc.inviteConsistent},
				projection: tc.projection,
			}}
			capture := &bindingSequenceCapture{
				binding: binding,
				parents: &resourceParentCapture{tx: tx, source: &resourceSourceCapture{budget: budget}},
			}
			err := capture.findRegistrationDeltaCapability(ctx, domain.ScopeProject)
			if tc.wantRejection {
				require.ErrorIs(t, err, kaname.ErrSourceUnconfirmed)
				require.False(t, capture.inviteConfirmationDeltaReady)
			} else {
				require.NoError(t, err)
				require.True(t, capture.inviteConfirmationDeltaReady)
			}
			require.Equal(t, tc.wantProjection, capture.projectionDeltaCapable)
			require.Equal(t, 1, tx.calls)
		})
	}
}

type bindingProjectionQueryTx struct {
	pgx.Tx
	query func(string, []any) pgx.Row
}

func (tx *bindingProjectionQueryTx) Begin(context.Context) (pgx.Tx, error) { return tx, nil }
func (tx *bindingProjectionQueryTx) Commit(context.Context) error          { return nil }
func (tx *bindingProjectionQueryTx) Conn() *pgx.Conn                       { return nil }
func (tx *bindingProjectionQueryTx) QueryRow(_ context.Context, sql string, args ...any) pgx.Row {
	return tx.query(sql, args)
}

type bindingProjectionQueryRow func(...any) error

func (r bindingProjectionQueryRow) Scan(dest ...any) error { return r(dest...) }

func TestBindingProjectionCaptureAndReplay(t *testing.T) {
	const binding domain.AccessBindingID = "binding-a"
	ctx := seed.WithBindingClaim(context.Background(), seed.BindingClaim{
		ID: binding, Generation: 1, Token: "lease-token",
	})
	for _, tc := range []struct {
		name           string
		accounts       []string
		capable, delta bool
		attested       bool
		rebase         string
		wantRejection  bool
	}{
		{name: "previous", delta: true, rebase: "v4"},
		{name: "narrow_project", capable: true, delta: true, rebase: "v4"},
		{name: "attested_project", capable: true, delta: true, attested: true, rebase: "v5"},
		{name: "account", accounts: []string{"account-a"}, delta: true, rebase: "v2"},
		{name: "inconsistent_attestation", capable: true, attested: true, wantRejection: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			budget := &relverdict.AdministrativeReadBudget{}
			require.NoError(t, budget.Charge(budget.RemainingRows()-10, budget.RemainingReads()-20))
			tx := &bindingProjectionQueryTx{}
			tx.query = func(sql string, args []any) pgx.Row {
				wantCapture := "authority_binding_stage_capture_scoped_delta_v1("
				if tc.capable {
					wantCapture = "authority_binding_stage_capture_scoped_delta_v2("
				}
				require.Contains(t, sql, wantCapture)
				require.Equal(t, tc.accounts, args[1])
				require.Equal(t, 10, args[3])
				require.Equal(t, 20, args[4])
				return bindingProjectionQueryRow(func(dest ...any) error {
					*dest[0].(*int), *dest[1].(*int) = 3, 8
					*dest[2].(*bool) = tc.delta
					if tc.capable {
						require.Len(t, dest, 4)
						*dest[3].(*bool) = tc.attested
					} else {
						require.Len(t, dest, 3)
					}
					return nil
				})
			}
			capture := &bindingSequenceCapture{
				binding:                      binding,
				inviteConfirmationDeltaReady: tc.accounts == nil,
				verificationDeltaReady:       true,
				registrationDeltaScoped:      true,
				registrationDeltaAccount:     tc.accounts != nil,
				projectionDeltaCapable:       tc.capable,
				parents:                      &resourceParentCapture{tx: tx, source: &resourceSourceCapture{budget: budget}},
			}
			err := capture.verifySnapshot(ctx, tc.accounts, nil)
			require.Equal(t, 7, budget.RemainingRows())
			require.Equal(t, 12, budget.RemainingReads())
			if tc.wantRejection {
				require.ErrorIs(t, err, kaname.ErrSourceUnconfirmed)
				return
			}
			require.NoError(t, err)

			tx.query = func(sql string, args []any) pgx.Row {
				require.Contains(t, sql, "authority_binding_stage_rebase_publication_"+tc.rebase+"(")
				require.Equal(t, tc.accounts, args[1])
				require.Equal(t, 7, args[5])
				require.Equal(t, 12, args[6])
				return bindingProjectionQueryRow(func(dest ...any) error {
					*dest[0].(*[]byte) = []byte(`{"epoch":2}`)
					*dest[1].(*int), *dest[2].(*int) = 7, 12
					return nil
				})
			}
			timing := &bindingTimer{sample: seed.BindingAttemptTiming{Path: "global"}}
			refreshed, err := capture.rebaseRegistrationDelta(ctx, tx, []byte(`{"epoch":1}`), timing)
			require.NoError(t, err)
			require.JSONEq(t, `{"epoch":2}`, string(refreshed))
			require.Zero(t, budget.RemainingRows())
			require.Zero(t, budget.RemainingReads())
			if tc.accounts == nil {
				require.Equal(t, tc.rebase, timing.sample.ProjectVerifier)
			} else {
				require.Empty(t, timing.sample.ProjectVerifier)
			}
		})
	}
}
