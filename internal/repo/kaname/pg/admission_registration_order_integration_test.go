// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/registration"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A GLOBAL waiter is compatible with neither COMMIT. If the duplicate first
// queues on the shared root, it waits for work that is waiting for its winner.
func TestParallelHumanRegistrationWaitsBeforeQueuedGlobal(t *testing.T) {
	for _, model := range []string{"gen1-enrolled", "full"} {
		t.Run(model, func(t *testing.T) {
			var r protocolRig
			var store *kanamepg.RegistrationStore
			if model == "gen1-enrolled" {
				world, seat, _ := personalBootstrapTestRig(t, "active", false, nil)
				r = world.r
				store = personalBootstrapRegistrationStore(t, r, seat)
			} else {
				r = writerProtocolRig(t)
				repo, _ := fullContractActivate(t, r)
				participant, err := kanamepg.NewHumanAdmissionParticipant(r.ctx, repo, r.bundle)
				require.NoError(t, err)
				store = kanamepg.NewRegistrationStore(r.runtime).WithHumanAdmissionParticipant(participant)
			}
			ctx, cancel := context.WithTimeout(r.ctx, 30*time.Second)
			defer cancel()
			email := "queue-" + ids.NewID("tst") + "@example.invalid"
			first, one := startParallelAdmission(t, ctx, r, store, email)
			waitParallelAdmissionApplied(t, "first", first, one)
			second, two := startParallelAdmission(t, ctx, r, store, "other-"+email)
			waitParallelAdmissionApplied(t, "second", second, two)

			global, err := r.admin.Acquire(ctx)
			require.NoError(t, err)
			globalPID := int32(global.Conn().PgConn().PID())
			finished := make(chan error, 1)
			go func() {
				defer global.Release()
				_, err := global.Exec(ctx, `SELECT pg_advisory_xact_lock(1262569283,0)`)
				finished <- err
			}()
			require.EventuallyWithT(t, func(c *assert.CollectT) {
				var observed bool
				err := r.admin.QueryRow(ctx, `SELECT cardinality(pg_blocking_pids($1))=2`, globalPID).Scan(&observed)
				require.NoError(c, err)
				require.True(c, observed)
			}, 5*time.Second, 10*time.Millisecond, "GLOBAL must wait for both independent writers")

			duplicate, three := startParallelAdmission(t, ctx, r, store, strings.ToUpper(email))
			require.EventuallyWithT(t, func(c *assert.CollectT) {
				var observed bool
				err := r.admin.QueryRow(ctx, `SELECT EXISTS (
                    SELECT FROM pg_locks w JOIN pg_locks winner USING (locktype,database,classid,objid,objsubid)
                    WHERE w.locktype='advisory' AND w.database=(SELECT oid FROM pg_database WHERE datname=current_database())
                    AND w.classid=1262569343 AND w.objsubid=2
                    AND w.objid=(hashtext('email:'||lower($1))::bigint & 4294967295)::oid
                    AND NOT w.granted AND winner.granted AND w.mode='ExclusiveLock' AND winner.mode='ExclusiveLock'
                    AND pg_blocking_pids(w.pid)=ARRAY[winner.pid]
                    AND winner.pid=ANY(pg_blocking_pids($2)) AND cardinality(pg_blocking_pids($2))=2
                    AND NOT EXISTS(SELECT FROM pg_locks root WHERE root.pid=w.pid AND root.locktype='advisory'
                        AND root.classid=1262569283 AND root.objid=0 AND root.objsubid=2)
                    AND NOT EXISTS(SELECT FROM kaname.users WHERE lower(email)=lower($1)))`, email, globalPID).Scan(&observed)
				require.NoError(c, err)
				require.True(c, observed)
			}, 8*time.Second, 20*time.Millisecond, "duplicate must block directly on the normalized address before the shared root")
			created := finishParallelAdmission(t, ctx, first, one)
			other := finishParallelAdmission(t, ctx, second, two)
			select {
			case err := <-finished:
				require.NoError(t, err)
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			select {
			case <-duplicate.applied:
				t.Fatal("duplicate applied")
			case result := <-three:
				require.ErrorIs(t, result.err, registration.ErrRefused, "store: %v", result.storeErr)
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			admissionAssertBootstrap(t, r, created.View.User.ID)
			admissionAssertBootstrap(t, r, other.View.User.ID)
			var count int
			require.NoError(t, r.admin.QueryRow(ctx, "SELECT count(*) FROM kaname.users WHERE lower(email)=lower($1)", email).Scan(&count))
			require.Equal(t, 1, count)
		})
	}
}

// Participants cache the supported entry at startup. Keep the old instance
// alive through both DDL boundaries and exercise both orders of the collision.
func TestParallelHumanRegistrationOrderTransition(t *testing.T) {
	stage, previous := historicalMigrationStage(t, "_registration_order.sql")
	require.EqualValues(t, 20261227063000, previous)
	prior := migrationStage{source: stage.source, version: previous}
	r := writerProtocolRig(t, prior)
	repo, _ := fullContractActivate(t, r)
	ctx, cancel := context.WithTimeout(r.ctx, 75*time.Second)
	defer cancel()
	migrator := historicalMigrationProvider(t, r, prior)
	open := func() *kanamepg.RegistrationStore {
		t.Helper()
		participant, err := kanamepg.NewHumanAdmissionParticipant(ctx, repo, r.bundle)
		require.NoError(t, err)
		return kanamepg.NewRegistrationStore(r.runtime).WithHumanAdmissionParticipant(participant)
	}
	old := open()
	_, err := migrator.UpTo(ctx, stage.version)
	require.NoError(t, err)
	current := open()
	// Replacing only one member of the three-function entry cannot result
	// in a fallback to the prior client. Its private ACL must also be intact.
	const protocol = "kaname._authority_parallel_registration_protocol_v2(text,text[],jsonb,text,text,text,text,integer,text,integer,text[])"
	for _, change := range []struct{ name, apply, undo string }{
		{"incomplete", "ALTER FUNCTION " + protocol + " RENAME TO test_missing_protocol", "ALTER FUNCTION kaname.test_missing_protocol(text,text[],jsonb,text,text,text,text,integer,text,integer,text[]) RENAME TO _authority_parallel_registration_protocol_v2"},
		{"unexpected-grant", "GRANT EXECUTE ON FUNCTION " + protocol + " TO PUBLIC", "REVOKE EXECUTE ON FUNCTION " + protocol + " FROM PUBLIC"},
		{"unexpected-behavior", "ALTER FUNCTION " + protocol + " STABLE", "ALTER FUNCTION " + protocol + " VOLATILE"},
	} {
		t.Run(change.name, func(t *testing.T) {
			_, err := r.admin.Exec(ctx, change.apply)
			require.NoError(t, err)
			participant, cause := kanamepg.NewHumanAdmissionParticipant(ctx, repo, r.bundle)
			_, err = r.admin.Exec(ctx, change.undo)
			require.NoError(t, err)
			require.ErrorIs(t, cause, kaname.ErrSemanticIdentityUnavailable)
			require.Nil(t, participant)
			open()
		})
	}
	for _, pair := range []struct {
		name          string
		first, second *kanamepg.RegistrationStore
		class         int64
	}{
		{"old-new", old, current, 1262569340},
		{"new-old", current, old, 1262569340},
		{"old-old", old, old, 1262569340},
		{"new-new", current, current, 1262569343},
	} {
		t.Run(pair.name, func(t *testing.T) {
			email := "mixed-" + ids.NewID("tst") + "@example.invalid"
			winner, one := startParallelAdmission(t, ctx, r, pair.first, email)
			waitParallelAdmissionApplied(t, "winner", winner, one)
			loser, two := startParallelAdmission(t, ctx, r, pair.second, strings.ToUpper(email))
			require.EventuallyWithT(t, func(c *assert.CollectT) {
				var exact bool
				err := r.admin.QueryRow(ctx, `SELECT EXISTS (
                    SELECT FROM pg_locks w JOIN pg_locks h USING(locktype,database,classid,objid,objsubid)
                    WHERE w.locktype='advisory' AND w.database=(SELECT oid FROM pg_database WHERE datname=current_database())
                    AND w.classid=$1::bigint::oid AND w.objsubid=2
                    AND w.objid=(hashtext('email:'||lower($2))::bigint & 4294967295)::oid
                    AND w.mode='ExclusiveLock' AND h.mode='ExclusiveLock' AND h.granted AND NOT w.granted
                    AND pg_blocking_pids(w.pid)=ARRAY[h.pid])`, pair.class, email).Scan(&exact)
				require.NoError(c, err)
				require.True(c, exact)
			}, 8*time.Second, 20*time.Millisecond)
			_, err := migrator.Down(ctx)
			bindingVerificationSQLState(t, err, "55P03")
			made := finishParallelAdmission(t, ctx, winner, one)
			select {
			case <-loser.applied:
				t.Fatal("duplicate body was applied")
			case refused := <-two:
				require.ErrorIs(t, refused.err, registration.ErrRefused, "store: %v", refused.storeErr)
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			admissionAssertBootstrap(t, r, made.View.User.ID)
		})
	}
	t.Run("queued-before-root", func(t *testing.T) {
		address := "waiting-" + ids.NewID("tst") + "@example.invalid"
		held, err := r.admin.Begin(ctx)
		require.NoError(t, err)
		defer attestationLocksetRollback(held)
		_, err = held.Exec(ctx, `SELECT pg_advisory_xact_lock(1262569343,hashtext('email:'||lower($1)))`, address)
		require.NoError(t, err)
		waitCtx, stop := context.WithCancel(ctx)
		defer stop()
		waiter, result := startParallelAdmission(t, waitCtx, r, current, address)
		require.EventuallyWithT(t, func(c *assert.CollectT) {
			var waiting bool
			err := r.admin.QueryRow(ctx, `SELECT EXISTS(
				SELECT FROM pg_locks w WHERE w.locktype='advisory' AND w.classid=1262569343 AND NOT w.granted
				AND w.objsubid=2 AND pg_blocking_pids(w.pid)=ARRAY[$1::int]
				AND NOT EXISTS(SELECT FROM pg_locks root WHERE root.pid=w.pid AND root.locktype='advisory'
					AND root.classid=1262569283 AND root.objid=0 AND root.objsubid=2))`, int32(held.Conn().PgConn().PID())).Scan(&waiting)
			require.NoError(c, err)
			require.True(c, waiting)
		}, 8*time.Second, 20*time.Millisecond)
		_, downErr := migrator.Down(ctx)
		stop()
		select {
		case <-waiter.applied:
			t.Fatal("canceled registration produced an effect")
		case canceled := <-result:
			require.Error(t, canceled.err)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
		require.NoError(t, held.Rollback(ctx))
		authorityWaitReleased(t, r.runtime)
		bindingVerificationSQLState(t, downErr, "55P03")
		var clean bool
		require.NoError(t, r.admin.QueryRow(ctx, `SELECT NOT EXISTS(SELECT FROM kaname.users WHERE lower(email)=lower($1))
			AND NOT EXISTS(SELECT FROM pg_locks WHERE locktype='advisory' AND classid IN(1262569343,1262569344)
			AND database=(SELECT oid FROM pg_database WHERE datname=current_database()))`, address).Scan(&clean))
		require.True(t, clean)
		next, reply := startParallelAdmission(t, ctx, r, current, address)
		waitParallelAdmissionApplied(t, "after cancel", next, reply)
		admissionAssertBootstrap(t, r, finishParallelAdmission(t, ctx, next, reply).View.User.ID)
	})
	_, err = migrator.Down(ctx)
	require.NoError(t, err)
	t.Run("live-participant-after-down", func(t *testing.T) {
		first, one := startParallelAdmission(t, ctx, r, current, "retained-"+ids.NewID("tst")+"@example.invalid")
		waitParallelAdmissionApplied(t, "retained after Down", first, one)
		var share bool
		require.NoError(t, r.admin.QueryRow(ctx, `SELECT count(*)=1 AND bool_and(mode='ShareLock')
			FROM pg_locks WHERE granted AND locktype='advisory' AND classid=1262569283
			AND objsubid=2 AND objid=0 AND database=(SELECT oid FROM pg_database WHERE datname=current_database())`).Scan(&share))
		if !share {
			finishParallelAdmission(t, ctx, first, one)
			t.Fatal("a live client went back to GLOBAL while v1 remained installed")
		}
		second, two := startParallelAdmission(t, ctx, r, old, "prior-"+ids.NewID("tst")+"@example.invalid")
		waitParallelAdmissionApplied(t, "peer after Down", second, two)
		admissionAssertBootstrap(t, r, finishParallelAdmission(t, ctx, first, one).View.User.ID)
		admissionAssertBootstrap(t, r, finishParallelAdmission(t, ctx, second, two).View.User.ID)
	})
	for _, store := range []*kanamepg.RegistrationStore{current, old, open()} {
		next, result := startParallelAdmission(t, ctx, r, store, "after-down-"+ids.NewID("tst")+"@example.invalid")
		waitParallelAdmissionApplied(t, "after Down", next, result)
		admissionAssertBootstrap(t, r, finishParallelAdmission(t, ctx, next, result).View.User.ID)
	}
	_, err = migrator.UpTo(ctx, stage.version)
	require.NoError(t, err)
	next, result := startParallelAdmission(t, ctx, r, current, "after-up-"+ids.NewID("tst")+"@example.invalid")
	waitParallelAdmissionApplied(t, "after Up", next, result)
	admissionAssertBootstrap(t, r, finishParallelAdmission(t, ctx, next, result).View.User.ID)
}

// A registration that is first at the address lock need not be the first
// to commit. The waiter must be able to publish the only complete bootstrap.
func TestParallelHumanRegistrationAfterWinnerCommitAbort(t *testing.T) {
	t.Run("cancel-before-commit", func(t *testing.T) { checkRegistrationWinnerRollback(t, true) })
	t.Run("deferred-40001", func(t *testing.T) { checkRegistrationWinnerRollback(t, false) })
}

func checkRegistrationWinnerRollback(t *testing.T, cancelFirst bool) {
	t.Helper()
	r := writerProtocolRig(t)
	repo, _ := fullContractActivate(t, r)
	ctx, cancel := context.WithTimeout(r.ctx, 30*time.Second)
	defer cancel()
	participant, err := kanamepg.NewHumanAdmissionParticipant(ctx, repo, r.bundle)
	require.NoError(t, err)
	store := kanamepg.NewRegistrationStore(r.runtime).WithHumanAdmissionParticipant(participant)
	var checkCommit func()
	if !cancelFirst {
		checkCommit = wholeAttemptCommitFault(t, r, "audit_outbox", registration.AuditUserRegistered)
	}
	firstCtx, stopFirst := context.WithCancel(ctx)
	defer stopFirst()
	email := "commit-" + ids.NewID("tst") + "@example.invalid"
	first, one := startParallelAdmission(t, firstCtx, r, store, email)
	rejected := waitParallelAdmissionApplied(t, "first", first, one)
	second, two := startParallelAdmission(t, ctx, r, store, strings.ToUpper(email))
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		var waits bool
		err := r.admin.QueryRow(ctx, `SELECT EXISTS(
			SELECT FROM pg_locks w JOIN pg_locks h USING(locktype,database,classid,objid,objsubid)
			WHERE w.locktype='advisory' AND w.database=(SELECT oid FROM pg_database WHERE datname=current_database())
			AND w.classid=1262569343 AND w.objsubid=2
			AND w.objid=(hashtext('email:'||lower($1))::bigint & 4294967295)::oid
			AND NOT w.granted AND h.granted AND pg_blocking_pids(w.pid)=ARRAY[h.pid])`, email).Scan(&waits)
		require.NoError(c, err)
		require.True(c, waits)
	}, 8*time.Second, 20*time.Millisecond)
	if cancelFirst {
		stopFirst()
	} else {
		close(first.resume)
	}
	winner := waitParallelAdmissionApplied(t, "waiter after abort", second, two)
	require.NotEqual(t, rejected.UserID, winner.UserID)
	made := finishParallelAdmission(t, ctx, second, two)
	require.Equal(t, winner.UserID, made.View.User.ID)
	select {
	case <-first.applied:
		t.Fatal("the losing request applied a second time")
	case result := <-one:
		if cancelFirst {
			require.Error(t, result.err)
			require.ErrorIs(t, firstCtx.Err(), context.Canceled)
		} else {
			require.ErrorIs(t, result.err, registration.ErrRefused, "store: %v", result.storeErr)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if !cancelFirst {
		checkCommit()
	}
	authorityWaitReleased(t, r.runtime)
	admissionAssertBootstrap(t, r, made.View.User.ID)
	var clean bool
	require.NoError(t, r.admin.QueryRow(ctx, `SELECT
		(SELECT count(*)=1 AND bool_and(id=$2) FROM kaname.users WHERE lower(email)=lower($1))
		AND NOT EXISTS (SELECT FROM kaname.users WHERE id=$3)
		AND NOT EXISTS (SELECT FROM kaname.accounts WHERE owner_user_id=$3)
		AND NOT EXISTS (SELECT FROM kaname.human_sessions WHERE user_id=$3)
		AND NOT EXISTS (SELECT FROM kaname.audit_outbox WHERE event_payload->>'user_id'=$3)
		AND (SELECT count(*)=1 FROM kaname.invite_mail_outbox WHERE lower(payload->>'to')=lower($1))`,
		email, string(winner.UserID), string(rejected.UserID)).Scan(&clean))
	require.True(t, clean, "only the winner publishes an identity, audit and notification")
}
