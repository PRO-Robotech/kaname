// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"testing"

	"github.com/PRO-Robotech/corelib/pgtest"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"
)

func TestBindingStageCleanupSavepoint(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	ctx := t.Context()
	conn, err := pgx.Connect(ctx, pgtest.NewEmptyDB(t))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, conn.Close(context.WithoutCancel(ctx))) })
	var version int
	require.NoError(t, conn.QueryRow(ctx, `SELECT current_setting('server_version_num')::integer`).Scan(&version))
	require.Equal(t, 16, version/10000)

	for _, tc := range []struct {
		name, query, state string
		lostSavepoint      bool
		catalogProbe       bool
	}{
		{"confirmed_missing", `SELECT public.binding_stage_cleanup_missing()`, "42883", false, true},
		{"unconfirmed_missing", `SELECT public.binding_stage_cleanup_missing()`, "42883", true, false},
		{"confirmed_conflict", `DO $$ BEGIN RAISE EXCEPTION 'binding stage changed' USING ERRCODE='40001'; END $$`, "40001", false, false},
		{"unconfirmed_conflict", `DO $$ BEGIN RAISE EXCEPTION 'binding stage changed' USING ERRCODE='40001'; END $$`, "40001", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tx, err := conn.Begin(ctx)
			require.NoError(t, err)
			defer tx.Rollback(ctx)
			budget := &relverdict.AdministrativeReadBudget{}
			stage := &bindingSequenceCapture{parents: &resourceParentCapture{source: &resourceSourceCapture{budget: budget}}}
			beforeReads := budget.RemainingReads()
			err = stage.queryOptionalBindingDelta(ctx, tx, "public.binding_stage_cleanup_missing()", func(sp pgx.Tx) error {
				if tc.lostSavepoint {
					// The fixture removes the real savepoint; a later ROLLBACK TO
					// must then fail even though the top-level rollback can succeed.
					_, err := sp.Exec(ctx, `RELEASE SAVEPOINT sp_1`)
					require.NoError(t, err)
				}
				_, err := sp.Exec(ctx, tc.query)
				return err
			})
			var primary *pgconn.PgError
			require.ErrorAs(t, err, &primary)
			require.Equal(t, tc.state, primary.Code)
			require.Equal(t, tc.lostSavepoint, preparedCleanupFailed(err))
			if tc.lostSavepoint {
				var cleanup *preparedCleanupFailure
				require.ErrorAs(t, err, &cleanup)
				var rollback *pgconn.PgError
				require.ErrorAs(t, cleanup.cleanup, &rollback)
				require.Equal(t, "3B001", rollback.Code)
			}
			if tc.catalogProbe {
				require.ErrorIs(t, err, kaname.ErrBindingStageEpochChanged)
				require.Equal(t, beforeReads-1, budget.RemainingReads())
			} else {
				require.NotErrorIs(t, err, kaname.ErrBindingStageEpochChanged)
				require.Equal(t, beforeReads, budget.RemainingReads())
			}
			require.NoError(t, tx.Rollback(ctx))
		})
	}
}
