// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"log/slog"
	"testing"
	"time"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding/reconcile"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/PRO-Robotech/kaname/internal/migrations"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/stretchr/testify/require"
)

func TestBindingClaimMigrationRoundTrip(t *testing.T) {
	const version = 20261226030000
	ctx, admin, _ := authorityTestDB(t, migrationStage{source: migrations.FS, version: version})
	db := stdlib.OpenDB(*admin.Config().ConnConfig)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	provider := stagedMigrationProvider(t, db, migrations.FS)
	down, err := provider.Down(ctx)
	require.NoError(t, err)
	require.EqualValues(t, version, down.Source.Version)
	// A process from the previous release may have a live lease during upgrade.
	_, err = admin.Exec(ctx, `INSERT INTO kaname.binding_reconcile_work
	    (binding_id,requested,completed,lease_token,lease_until,holder)
	    VALUES ('outstanding',3,1,gen_random_uuid(),clock_timestamp()+interval '1 minute','older')`)
	require.NoError(t, err)
	up, err := provider.UpByOne(ctx)
	require.NoError(t, err)
	require.EqualValues(t, version, up.Source.Version)
	const history = 20261226040000
	up, err = provider.UpByOne(ctx)
	require.NoError(t, err)
	require.EqualValues(t, history, up.Source.Version)
	q := kanamepg.NewBindingWorkQueue(admin, "newer")
	empty, err := q.ClaimBinding(ctx, time.Minute)
	require.NoError(t, err)
	require.Empty(t, empty.ID)
	_, err = admin.Exec(ctx, `UPDATE kaname.binding_reconcile_work SET lease_until=clock_timestamp()-interval '1 second'
	    WHERE binding_id='outstanding'`)
	require.NoError(t, err)
	claimed, err := q.ClaimBinding(ctx, time.Minute)
	require.NoError(t, err)
	require.EqualValues(t, "outstanding", claimed.ID)
	require.EqualValues(t, 3, claimed.Generation)
	require.Empty(t, claimed.Applied)
	down, err = provider.Down(ctx)
	require.NoError(t, err)
	require.EqualValues(t, history, down.Source.Version)
	down, err = provider.Down(ctx)
	require.NoError(t, err)
	require.EqualValues(t, version, down.Source.Version)
	var intact bool
	require.NoError(t, admin.QueryRow(ctx, `SELECT requested=3 AND completed=1 AND holder='newer'
	    AND lease_token=$1::uuid FROM kaname.binding_reconcile_work WHERE binding_id='outstanding'`, claimed.Token).Scan(&intact))
	require.True(t, intact)
}

func TestBindingClaimFencesApplication(t *testing.T) {
	for _, mode := range []string{"staged", "legacy"} {
		t.Run(mode, func(t *testing.T) {
			r := writerProtocolRig(t)
			ctx, cancel := context.WithTimeout(r.ctx, 45*time.Second)
			defer cancel()
			group := stageSeedGroups(t, r, r.a, 1, "blue")[0]
			id := stageBinding(t, r, r.a, true)
			var uid string
			require.NoError(t, r.runtime.QueryRow(ctx, "SELECT subject_id FROM kaname.access_bindings WHERE id=$1", id).Scan(&uid))
			// Hold the real writer after the last command, before acquiring its
			// receipt. No ledger, access or delivery intent may escape on loss.
			barrier := stageBarrier(t, "SELECT 1 FROM kaname.binding_reconcile_work")
			var engine *reconcile.Reconciler
			if mode == "staged" {
				require.NoError(t, lifecycleOwner(r).ActivateAuthorityBundle(ctx, r.bundle))
				engine = bindingStageEngine(t, r, barrier)
			} else {
				cfg := r.runtime.Config()
				cfg.ConnConfig.Tracer = barrier
				pool, err := pgxpool.NewWithConfig(ctx, cfg)
				require.NoError(t, err)
				t.Cleanup(pool.Close)
				t.Cleanup(barrier.releaseStage)
				cat := rolePolicyCatalog(t, r)
				engine = reconcile.New(kanamepg.NewReconcileAdapter(pool, cat), slog.Default(), cat)
			}
			a := kanamepg.NewBindingWorkQueue(r.runtime, "first")
			b := kanamepg.NewBindingWorkQueue(r.runtime, "second")
			require.NoError(t, a.RequestBinding(ctx, id, 1))
			first, err := a.ClaimBinding(ctx, time.Minute)
			require.NoError(t, err)
			require.Equal(t, id, first.ID)
			done := make(chan error, 1)
			go func() {
				done <- engine.ConvergeBinding(seed.WithBindingClaim(ctx, first), id)
			}()
			select {
			case <-barrier.reached:
			case err := <-done:
				t.Fatalf("writer returned before application fence: %v", err)
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			_, err = r.admin.Exec(ctx, "UPDATE kaname.binding_reconcile_work SET lease_until=clock_timestamp()-interval '1 second' WHERE binding_id=$1", id)
			require.NoError(t, err)
			second, err := b.ClaimBinding(ctx, time.Minute)
			require.NoError(t, err)
			require.Equal(t, id, second.ID)
			require.Equal(t, first.Generation, second.Generation)
			require.NotEqual(t, first.Token, second.Token)
			require.Empty(t, second.Applied)
			barrier.releaseStage()
			require.ErrorIs(t, <-done, seed.ErrBindingClaimLost)
			require.Zero(t, stageCount(t, r, id))
			require.Empty(t, bindingWorkerJournal(t, r, uid))
			require.False(t, ledgerHasTuple(t, ctx, r.runtime, id, "user:"+uid, "v_get", "iam_group:"+group))
			for _, outcome := range []string{seed.BindingConvergeOutcomeConverged, seed.BindingConvergeOutcomeFailed} {
				ok, err := a.FinishBinding(ctx, first, outcome)
				require.NoError(t, err)
				require.False(t, ok)
			}
			renewed, err := a.RenewBinding(ctx, first, time.Minute)
			require.NoError(t, err)
			require.False(t, renewed)

			// The same token may never consume a generation requested later.
			require.NoError(t, b.RequestBinding(ctx, id, 2))
			wrong := second
			wrong.Generation++
			ok, err := b.FinishBinding(ctx, wrong, seed.BindingConvergeOutcomeConverged)
			require.NoError(t, err)
			require.False(t, ok)
			require.ErrorIs(t, engine.ConvergeBinding(seed.WithBindingClaim(ctx, wrong), id), seed.ErrBindingClaimLost)
			require.Zero(t, stageCount(t, r, id))
			require.NoError(t, engine.ConvergeBinding(seed.WithBindingClaim(ctx, second), id))
			assertBindingWorkerGrant(t, r, id, uid, group, group)
			journal := bindingWorkerJournal(t, r, uid)
			require.NotEmpty(t, journal)
			// Simulate the client losing its COMMIT response. Database evidence
			// prevails over the caller's transport error, including for P8.
			actual, err := b.AcknowledgeBinding(ctx, second, seed.BindingConvergeOutcomeFailed)
			require.NoError(t, err)
			require.Equal(t, seed.BindingConvergeOutcomeConverged, actual)
			receipt, err := readBindingWorkerReceipt(r, id)
			require.NoError(t, err)
			require.Equal(t, second.Generation, receipt.completed)
			require.Equal(t, second.Generation+1, receipt.requested)
			require.EqualValues(t, 1, receipt.successes)
			next, err := a.ClaimBinding(ctx, time.Minute)
			require.NoError(t, err)
			require.Equal(t, receipt.requested, next.Generation)
			require.Empty(t, next.Applied, "earlier receipt cannot count toward the next generation")
			require.NoError(t, engine.ConvergeBinding(seed.WithBindingClaim(ctx, next), id))
			// A fresh request arriving between COMMIT and takeover must not
			// displace the unacknowledged receipt, or be closed by that receipt.
			require.NoError(t, b.RequestBinding(ctx, id, 3))
			_, err = r.admin.Exec(ctx, "UPDATE kaname.binding_reconcile_work SET lease_until=clock_timestamp()-interval '1 second' WHERE binding_id=$1", id)
			require.NoError(t, err)
			// The old consumer did not set lease_generation. In particular a
			// takeover must not treat the failed owner's generation as its own.
			legacy, err := r.runtime.Exec(ctx, `UPDATE kaname.binding_reconcile_work w SET
				lease_token=gen_random_uuid(), holder='pre-receipt', claimed_at=clock_timestamp(),
				recoveries=w.recoveries+(w.lease_token IS NOT NULL)::int,
				lease_until=clock_timestamp()+interval '1 minute'
				WHERE binding_id=$1 AND lease_until<=statement_timestamp()`, id)
			require.NoError(t, err)
			require.Zero(t, legacy.RowsAffected())
			recovered, err := b.ClaimBinding(ctx, time.Minute)
			require.NoError(t, err)
			require.Equal(t, next.Generation, recovered.Generation)
			require.Equal(t, seed.BindingConvergeOutcomeConverged, recovered.Applied)
			ok, err = b.FinishBinding(ctx, recovered, recovered.Applied)
			require.NoError(t, err)
			require.True(t, ok)
			latest, err := a.ClaimBinding(ctx, time.Minute)
			require.NoError(t, err)
			require.Equal(t, next.Generation+1, latest.Generation)
			require.Empty(t, latest.Applied)
			var acknowledged []int64
			require.NoError(t, r.runtime.QueryRow(ctx, `SELECT array_agg(generation ORDER BY generation)
				FROM kaname.binding_reconcile_completion WHERE binding_id=$1 AND outcome='converged'`, id).Scan(&acknowledged))
			require.Equal(t, []int64{second.Generation, next.Generation}, acknowledged)
			require.Equal(t, journal, bindingWorkerJournal(t, r, uid))
			assertBindingWorkerGrant(t, r, id, uid, group, group)
		})
	}
}
