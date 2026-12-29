// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"errors"
	"log/slog"
	"testing"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"
)

func bindingTargetProjectTestBudget(t *testing.T, rows, reads int) *relverdict.AdministrativeReadBudget {
	t.Helper()
	budget := &relverdict.AdministrativeReadBudget{}
	require.NoError(t, budget.Charge(budget.RemainingRows()-rows, budget.RemainingReads()-reads))
	return budget
}

// These bridges use the production transactions with the requested remainder of
// the original budget. Only the test binary can precharge the attempt this way.
func ProbeBindingTargetProjectBudgetForTest(t *testing.T, ctx context.Context, repo *Repository, bundle *granteffect.Bundle, id domain.AccessBindingID, rows, reads int) BindingCapturedBudgetForTest {
	t.Helper()
	return probeBindingCapturedBudget(t, ctx, repo, bundle, id, bindingTargetProjectTestBudget(t, rows, reads))
}

func SweepBindingTargetProjectBudgetForTest(t *testing.T, ctx context.Context, repo *Repository, bundle *granteffect.Bundle, id domain.AccessBindingID, rows, reads int) (int, int, error) {
	t.Helper()
	owner, err := NewGroupMembershipParticipant(ctx, repo, bundle)
	require.NoError(t, err)
	p, err := owner.NewBindingStageParticipant(ctx, slog.Default())
	require.NoError(t, err)
	budget := bindingTargetProjectTestBudget(t, rows, reads)
	err = p.onceWithBudget(ctx, id, bindingStageSweep, nil, nil, budget, nil)
	return budget.RemainingRows(), budget.RemainingReads(), err
}

func TestBindingTargetProjectBudgetFailureClasses(t *testing.T) {
	for _, exhausted := range []error{kaname.ErrSourceReadLimit, relverdict.ErrAdministrativeSourceLimit} {
		err := bindingStageBudgetFailure(exhausted)
		var pgErr *pgconn.PgError
		require.ErrorAs(t, err, &pgErr)
		require.Equal(t, "54000", pgErr.Code)
		require.ErrorIs(t, err, exhausted)
		require.Equal(t, "54000", bindingAttemptState(exhausted))
	}
	denied := &pgconn.PgError{Code: "42501"}
	require.Same(t, denied, bindingStageBudgetFailure(denied))
	require.Equal(t, "42501", bindingAttemptState(denied))
	exhausted := &pgconn.PgError{Code: "54000"}
	require.Same(t, exhausted, bindingStageBudgetFailure(exhausted))
	cleanup := preparedEntryFailure(kaname.ErrSourceReadLimit, errors.New("rollback failed"))
	require.Same(t, cleanup, bindingStageBudgetFailure(cleanup))
	require.Equal(t, "cleanup", bindingAttemptState(cleanup))
}

func CheckBindingTargetPayloadForTest(ctx context.Context, tx pgx.Tx, payload []byte) (int, int, error) {
	budget := &relverdict.AdministrativeReadBudget{}
	rows, reads := budget.RemainingRows(), budget.RemainingReads()
	err := bindingStageBudgetFailure(checkBindingCaptureSize(ctx, tx, budget, payload))
	return rows - budget.RemainingRows(), reads - budget.RemainingReads(), err
}
