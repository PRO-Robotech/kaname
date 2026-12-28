// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/kaname/internal/auditdelivery"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/jackc/pgx/v5/multitracer"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRegistrationSIEMMigrationRefusesQueuedV2(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	stage, previous := historicalMigrationStage(t, "_registration_siem.sql")
	prior := migrationStage{source: stage.source, version: previous}
	r := writerProtocolRig(t, prior)
	r.repo, _ = fullContractActivate(t, r)
	provider := historicalMigrationProvider(t, r, prior)
	ctx, cancel := context.WithCancel(r.ctx)
	defer cancel()

	store := registrationSIEMMigrationStore(t, r)
	siem := auditdelivery.NewPGOutboxStore(r.runtime)
	_, _, err := siem.EnsureSIEMBudget(ctx)
	require.NoError(t, err)
	backlog, err := siem.PendingCount(ctx)
	require.NoError(t, err)
	originalSchema := activeActiveUpgradeSchema(t, r)

	blocked := func(t *testing.T, version int64, migrate func() error) {
		t.Helper()
		schema := activeActiveUpgradeSchema(t, r)
		ledger := userUnblockUpgradeLedger(t, r, provider, version)
		baseline := readRegistrationCarrierRevisions(t, r)
		email := "siem-queued-" + ids.NewID("tst") + "@example.invalid"
		holder, err := r.admin.Begin(ctx)
		require.NoError(t, err)
		defer policyFixtureRollback(holder)
		_, err = holder.Exec(ctx, `SELECT pg_advisory_xact_lock(1262569343,hashtext('email:'||$1))`, email)
		require.NoError(t, err)

		requestCtx, stop := context.WithCancel(ctx)
		defer stop()
		waiter, result := startParallelAdmission(t, requestCtx, r, store, email)
		require.EventuallyWithT(t, func(c *assert.CollectT) {
			var waiting bool
			err := r.admin.QueryRow(ctx, `SELECT EXISTS (
				SELECT FROM pg_locks w WHERE w.locktype='advisory' AND w.classid=1262569343 AND w.objsubid=2
				AND w.objid=(hashtext('email:'||$1)::bigint & 4294967295)::oid
				AND NOT w.granted AND w.mode='ExclusiveLock' AND pg_blocking_pids(w.pid)=ARRAY[$2::int]
				AND EXISTS (SELECT FROM pg_locks gate WHERE gate.pid=w.pid AND gate.locktype='advisory'
					AND gate.classid=1262569344 AND gate.objid=0 AND gate.objsubid=2
					AND gate.granted AND gate.mode='ShareLock')
				AND NOT EXISTS (SELECT FROM pg_locks root WHERE root.pid=w.pid AND root.locktype='advisory'
					AND root.classid=1262569283 AND root.objid=0 AND root.objsubid=2))`,
				email, int32(holder.Conn().PgConn().PID())).Scan(&waiting)
			require.NoError(c, err)
			require.True(c, waiting)
		}, 8*time.Second, 20*time.Millisecond, "v2 must hold the early shared key and wait for its address before ROOT")

		cause := bindingVerificationSQLState(t, migrate(), "55P03")
		require.Equal(t, "registration SIEM entry queue is busy", cause.Message)
		activeActiveUpgradeEqualSchema(t, schema, activeActiveUpgradeSchema(t, r))
		require.Equal(t, ledger, userUnblockUpgradeLedger(t, r, provider, version))
		require.Equal(t, baseline, readRegistrationCarrierRevisions(t, r))
		requireSIEMPending(t, ctx, r, siem, backlog)

		require.NoError(t, holder.Rollback(ctx))
		candidate := waitParallelAdmissionApplied(t, "queued v2 after migration refusal", waiter, result)
		requireRegistrationCarrierRollback(t, r, baseline, candidate.UserID, email)
		close(waiter.resume)
		committed := requireFirstRegistrationCommit(t, ctx, waiter, result)
		require.Equal(t, candidate.UserID, committed.View.User.ID)
		requireRegistrationCarrierPublished(t, r, email, committed)
		requireRegistrationCarrierAdvance(t, r, baseline, candidate.UserID)
		requireRegistrationSIEMAudit(t, r, committed)
		backlog += 3
		requireSIEMPending(t, ctx, r, siem, backlog)
	}

	if !t.Run("up", func(t *testing.T) {
		blocked(t, previous, func() error {
			_, err := provider.UpTo(ctx, stage.version)
			return err
		})
	}) {
		return
	}
	_, err = provider.UpTo(ctx, stage.version)
	require.NoError(t, err)
	userUnblockUpgradeLedger(t, r, provider, stage.version)

	if !t.Run("down", func(t *testing.T) {
		blocked(t, stage.version, func() error {
			_, err := provider.Down(ctx)
			return err
		})
	}) {
		return
	}
	_, err = provider.Down(ctx)
	require.NoError(t, err)
	userUnblockUpgradeLedger(t, r, provider, previous)
	activeActiveUpgradeEqualSchema(t, originalSchema, activeActiveUpgradeSchema(t, r))

	email := "siem-v2-after-down-" + ids.NewID("tst") + "@example.invalid"
	baseline := readRegistrationCarrierRevisions(t, r)
	after, result := startParallelAdmission(t, ctx, r, store, email)
	candidate := waitParallelAdmissionApplied(t, "same participant after Down", after, result)
	close(after.resume)
	committed := requireFirstRegistrationCommit(t, ctx, after, result)
	require.Equal(t, candidate.UserID, committed.View.User.ID)
	requireRegistrationCarrierPublished(t, r, email, committed)
	requireRegistrationCarrierAdvance(t, r, baseline, candidate.UserID)
	requireRegistrationSIEMAudit(t, r, committed)
	requireSIEMPending(t, ctx, r, siem, backlog+3)
	authorityWaitReleased(t, r.runtime)
}

func TestRegistrationSIEMMigrationRetriesLegacyV1(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	stage, previous := historicalMigrationStage(t, "_registration_siem.sql")
	order, beforeOrder := historicalMigrationStage(t, "_registration_order.sql")
	prior := migrationStage{source: order.source, version: beforeOrder}
	r := writerProtocolRig(t, prior)
	ctx, cancel := context.WithCancel(r.ctx)
	defer cancel()
	entry := newStartupMirrorBarrier("SELECT kaname.authority_parallel_registration_enter_v1(")
	errs := &legacyFenceErrors{}
	cfg := r.runtime.Config()
	if cfg.ConnConfig.Tracer == nil {
		cfg.ConnConfig.Tracer = multitracer.New(entry, errs)
	} else {
		cfg.ConnConfig.Tracer = multitracer.New(cfg.ConnConfig.Tracer, entry, errs)
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	r.runtime, r.repo = pool, kanamepg.New(pool, nil)
	r.repo, _ = fullContractActivate(t, r)
	legacy := registrationSIEMMigrationStore(t, r)
	provider := historicalMigrationProvider(t, r, prior)
	_, err = provider.UpTo(ctx, previous)
	require.NoError(t, err)

	siem := auditdelivery.NewPGOutboxStore(pool)
	_, _, err = siem.EnsureSIEMBudget(ctx)
	require.NoError(t, err)
	backlog, err := siem.PendingCount(ctx)
	require.NoError(t, err)
	baseline := readRegistrationCarrierRevisions(t, r)
	errs.mu.Lock()
	errs.list = nil
	errs.mu.Unlock()
	const gateKey = "registration-siem-migration-commit"
	// Hold migration COMMIT after DDL, while the preceding entry is still
	// visible to other sessions. The v1 request must enter that earlier body.
	_, err = r.admin.Exec(ctx, fmt.Sprintf(`
		CREATE FUNCTION kaname.test_registration_siem_migration_gate() RETURNS trigger
		LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
		BEGIN
			PERFORM pg_advisory_xact_lock(%d,hashtext('%s'));
			RETURN NULL;
		END $$;
		CREATE CONSTRAINT TRIGGER test_registration_siem_migration_gate AFTER INSERT ON public.goose_db_version
		DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
		WHEN (NEW.is_applied AND NEW.version_id=%d)
		EXECUTE FUNCTION kaname.test_registration_siem_migration_gate();`, registrationCommitGateClass, gateKey, stage.version))
	require.NoError(t, err)
	t.Cleanup(func() {
		cleanup, done := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer done()
		_, err := r.admin.Exec(cleanup, `
			DROP TRIGGER test_registration_siem_migration_gate ON public.goose_db_version;
			DROP FUNCTION kaname.test_registration_siem_migration_gate();`)
		require.NoError(t, err)
	})

	holder, err := r.admin.Begin(ctx)
	require.NoError(t, err)
	defer policyFixtureRollback(holder)
	_, err = holder.Exec(ctx, `SELECT pg_advisory_xact_lock($1,hashtext($2))`, registrationCommitGateClass, gateKey)
	require.NoError(t, err)
	watch, err := r.admin.Acquire(ctx)
	require.NoError(t, err)
	defer watch.Release()

	email := "siem-v1-across-up-" + ids.NewID("tst") + "@example.invalid"
	attempt, result := startParallelAdmission(t, ctx, r, legacy, email)
	select {
	case <-entry.entered:
	case stopped := <-result:
		t.Fatalf("previous participant stopped before its v1 entry: %v (%v)", stopped.err, stopped.storeErr)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	installed := make(chan error, 1)
	go func() {
		_, err := provider.UpTo(ctx, stage.version)
		installed <- err
	}()
	bounded, stopWait := context.WithTimeout(ctx, 8*time.Second)
	defer stopWait()
	waitRegistrationCarrierBlocker(t, bounded, watch, registrationCommitGateClass, []string{gateKey},
		0, int32(holder.Conn().PgConn().PID()))
	var migrationPID int32
	require.NoError(t, watch.QueryRow(ctx, `SELECT pid FROM pg_locks
		WHERE locktype='advisory' AND classid=$1::integer::oid AND objsubid=2 AND NOT granted
		  AND objid=(hashtext($2)::bigint & 4294967295)::oid`, registrationCommitGateClass, gateKey).Scan(&migrationPID))
	close(entry.resume)
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		var waiting bool
		err := watch.QueryRow(bounded, `SELECT EXISTS (
			SELECT FROM pg_locks w WHERE w.locktype='advisory' AND w.classid=1262569283 AND w.objsubid=2
			AND w.objid=0 AND NOT w.granted AND w.mode='ShareLock' AND pg_blocking_pids(w.pid)=ARRAY[$1::int]
			AND NOT EXISTS (SELECT FROM pg_locks gate WHERE gate.pid=w.pid AND gate.locktype='advisory'
				AND gate.classid=1262569344 AND gate.objid=0 AND gate.objsubid=2))`, migrationPID).Scan(&waiting)
		require.NoError(c, err)
		require.True(c, waiting)
	}, 2*time.Second, 5*time.Millisecond, "the v1 SQL call must wait directly on the migration ROOT")
	require.NoError(t, holder.Rollback(ctx))
	select {
	case err := <-installed:
		require.NoError(t, err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}

	// An old in-flight body creates the original temporary row. The trusted
	// stale state causes one confirmed serialization retry in the real store.
	candidate := waitParallelAdmissionApplied(t, "v1 retry after migration", attempt, result)
	requireRegistrationCarrierRollback(t, r, baseline, candidate.UserID, email)
	requireSIEMPending(t, ctx, r, siem, backlog)
	close(attempt.resume)
	committed := requireFirstRegistrationCommit(t, ctx, attempt, result)
	require.Equal(t, candidate.UserID, committed.View.User.ID)
	errs.mu.Lock()
	observed := slices.Clone(errs.list)
	errs.mu.Unlock()
	require.Len(t, observed, 1)
	require.Equal(t, "40001", observed[0].Code)
	require.Equal(t, "registration SIEM schema changed", observed[0].Message)
	requireRegistrationCarrierPublished(t, r, email, committed)
	requireRegistrationCarrierAdvance(t, r, baseline, candidate.UserID)
	requireRegistrationSIEMAudit(t, r, committed)
	requireSIEMPending(t, ctx, r, siem, backlog+3)
	authorityWaitReleased(t, pool)
}

func registrationSIEMMigrationStore(t *testing.T, r protocolRig) *kanamepg.RegistrationStore {
	t.Helper()
	participant, err := kanamepg.NewHumanAdmissionParticipant(r.ctx, r.repo, r.bundle)
	require.NoError(t, err)
	return kanamepg.NewRegistrationStore(r.runtime).WithHumanAdmissionParticipant(participant)
}
