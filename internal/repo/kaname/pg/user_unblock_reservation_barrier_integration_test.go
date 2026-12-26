// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"
)

// U04: exercise both generations at the exact point after their catalog and
// Hold checks, before the same target password conflict reaches Reserve.
func TestUserUnblockReservationMigrationBarrier(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL 16 and isolated databases")
	}
	for _, model := range []string{"gen1", "full"} {
		t.Run(model, func(t *testing.T) {
			stage, previous := historicalMigrationStage(t, "_user_unblock_effect_reservation.sql")
			// The barrier test exercises exactly this migration and its
			// predecessor, even after newer versions have been added.
			f := userUnblockRetryFixtureWithIssuerLifetime(t, model == "full", []string{"barrier-up", "barrier-down"}, false, stage)
			r := f.protocolRig
			provider := historicalMigrationProvider(t, r, stage)
			var pgVersion int
			require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT current_setting('server_version_num')::int`).Scan(&pgVersion))
			require.Equal(t, 16, pgVersion/10000)
			t.Logf("PostgreSQL server_version_num=%d", pgVersion)
			_, err := provider.Down(r.ctx)
			require.NoError(t, err)
			previousHistory := userUnblockUpgradeLedger(t, r, provider, previous)
			previousCatalog := userUnblockUpgradeCatalog(t, r)

			if !t.Run("up-waits-for-previous-reservation", func(t *testing.T) {
				tx, op := userUnblockBarrierHold(t, f, model, f.targets[0], false)
				before := userUnblockRetrySnapshot(t, r, f.targets[0], op)
				ctx, cancel := context.WithTimeout(r.ctx, 6*time.Second)
				up := make(chan error, 1)
				go func() {
					defer close(up)
					_, err := provider.UpTo(ctx, stage.version)
					up <- err
				}()
				defer func() {
					cancel()
					<-up
				}()

				holder := int32(tx.Conn().PgConn().PID())
				require.Eventually(t, func() bool {
					var blocked bool
					err := r.admin.QueryRow(ctx, `SELECT EXISTS (
					  SELECT FROM pg_locks l WHERE locktype='advisory' AND classid=1262569283
					    AND objid=0 AND objsubid=2 AND mode='ExclusiveLock' AND NOT granted
					    AND $1::integer=ANY(pg_blocking_pids(l.pid)))`, holder).Scan(&blocked)
					return err == nil && blocked
				}, 4*time.Second, 10*time.Millisecond, "Up waits at the authority key held by Prepare")
				require.Equal(t, previousCatalog, userUnblockUpgradeCatalog(t, r))
				userUnblockBarrierConflict(t, f, model, tx, f.targets[0], "")
				require.NoError(t, tx.Rollback(r.ctx))
				require.NoError(t, <-up)
				userUnblockUpgradeLedger(t, r, provider, stage.version)
				require.Equal(t, before, userUnblockRetrySnapshot(t, r, f.targets[0], op))
			}) {
				return
			}

			t.Run("down-refuses-current-reservation", func(t *testing.T) {
				tx, op := userUnblockBarrierHold(t, f, model, f.targets[1], true)
				before := userUnblockRetrySnapshot(t, r, f.targets[1], op)
				currentHistory := userUnblockUpgradeLedger(t, r, provider, stage.version)
				currentCatalog := userUnblockUpgradeCatalog(t, r)

				ctx, cancel := context.WithTimeout(r.ctx, 2*time.Second)
				defer cancel()
				_, err := provider.Down(ctx)
				var busy *pgconn.PgError
				require.ErrorAs(t, err, &busy)
				require.Equal(t, "55P03", busy.Code)
				require.Equal(t, "user unblock authority protocol is busy", busy.Message)
				require.Equal(t, currentHistory, userUnblockUpgradeLedger(t, r, provider, stage.version))
				require.Equal(t, currentCatalog, userUnblockUpgradeCatalog(t, r))

				userUnblockBarrierConflict(t, f, model, tx, f.targets[1], userUnblockBusyConstraint)
				require.NoError(t, tx.Rollback(r.ctx))
				_, err = provider.Down(r.ctx)
				require.NoError(t, err)
				require.Equal(t, previousHistory, userUnblockUpgradeLedger(t, r, provider, previous))
				for i, routine := range userUnblockUpgradeCatalog(t, r) {
					require.Equal(t, previousCatalog[i].oid, routine.oid)
					require.Equal(t, previousCatalog[i].digest, routine.digest)
					require.Equal(t, previousCatalog[i].attributes, routine.attributes)
				}
				require.Equal(t, before, userUnblockRetrySnapshot(t, r, f.targets[1], op))
			})
		})
	}
}

func userUnblockBarrierHold(t *testing.T, f userUnblockRetryFixture, model, target string, current bool) (pgx.Tx, string) {
	t.Helper()
	r := f.protocolRig
	caller := operations.WithPrincipal(r.ctx, operations.Principal{Type: "service_account", ID: f.actor})
	ops := operations.NewRepo(r.runtime, "kaname")
	op, err := operations.NewFromContext(caller, domain.PrefixOperationIAM, "Unblock user",
		&iamv1.UnblockUserMetadata{UserId: target, AccountId: r.a})
	require.NoError(t, err)
	require.NoError(t, ops.Create(caller, op))
	claimer := ops.(interface {
		ClaimForExecution(context.Context, string) (bool, error)
	})
	claimed, err := claimer.ClaimForExecution(caller, op.ID)
	require.NoError(t, err)
	require.True(t, claimed)
	var runtimeOID uint32
	require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT session_user::regrole::oid`).Scan(&runtimeOID))

	tx := tokenStorageTx(t, r.ctx, f.seat)
	t.Cleanup(func() { attestationLocksetRollback(tx) })
	_, err = tx.Exec(r.ctx, `SET LOCAL lock_timeout='350ms'`)
	require.NoError(t, err)
	identity := r.bundle.Identity()
	prefix := "SELECT kaname.authority_user_unblock_" + model + "_"
	const population = `(SELECT jsonb_build_object('generation',generation,'count',row_count,'revision',revision_sum)
	    FROM kaname.authority_policy_population_read(100000))`
	prepare := prefix + `prepare_v1($1,'service_account',$2,$3,$4,$5,$6,` + population + `,$7::oid,$8`
	args := []any{op.ID, f.actor, target, identity.ModelID, identity.CatalogID, identity.ProjectorVersion, runtimeOID, r.role}
	if model == "full" {
		prepare += ",$9,$10"
		args = append(args, int64(0), "")
	}
	_, err = tx.Exec(r.ctx, prepare+")", args...)
	require.NoError(t, err)
	for _, routine := range userUnblockUpgradeRoutines {
		var digest string
		require.NoError(t, tx.QueryRow(r.ctx, `SELECT encode(sha256(convert_to(prosrc,'UTF8')),'hex')
		  FROM pg_proc WHERE oid=$1::regprocedure`, routine.signature).Scan(&digest))
		want := routine.before
		if current {
			want = routine.after
		}
		require.Equal(t, want, digest, routine.name)
	}
	_, err = tx.Exec(r.ctx, prefix+"hold_v1()")
	require.NoError(t, err)
	return tx, op.ID
}

func userUnblockBarrierConflict(t *testing.T, f userUnblockRetryFixture, model string, tx pgx.Tx, target, constraint string) {
	t.Helper()
	lock := userUnblockStorageLock{sql: userUnblockLoginMethodLock, pool: f.admin, args: []any{target, "password"}}
	blocker := lock.take(t, f.ctx)
	defer attestationLocksetRollback(blocker)
	_, err := tx.Exec(f.ctx, "SELECT kaname.authority_user_unblock_"+model+"_reserve_v1($1)", "evt_0000000000000000084201")
	var busy *pgconn.PgError
	require.ErrorAs(t, err, &busy)
	require.Equal(t, "55P03", busy.Code)
	require.Equal(t, constraint, busy.ConstraintName)
}
