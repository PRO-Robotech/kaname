// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/registration"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/multitracer"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
)

const (
	registrationCarrierClass    int32 = 1262569345
	registrationCommitGateClass int32 = 1997201282
	registrationCommitGateKey         = "registration-carrier-commit"
	registrationCarrierWait           = 250 * time.Millisecond
)

func TestParallelHumanRegistrationCarrierCommit(t *testing.T) {
	for _, profile := range []string{"gen1-enrolled", "full", "before-migration"} {
		t.Run(profile, func(t *testing.T) {
			var r protocolRig
			var seat *kanamepg.Repository
			beforeMigration := profile == "before-migration"
			if profile == "gen1-enrolled" {
				world, enrolled, _ := personalBootstrapTestRig(t, "active", false, nil)
				r, seat = world.r, enrolled
			} else {
				var stage []migrationStage
				if beforeMigration {
					carrier, previous := historicalMigrationStage(t, "_registration_carrier.sql")
					stage = []migrationStage{{source: carrier.source, version: previous}}
				}
				r = writerProtocolRig(t, stage...)
			}

			// Observe the real COMMIT response before the retry runner sees it.
			trace := &carrierCommitTrace{first: make(chan struct{}), release: make(chan struct{})}
			cfg := r.runtime.Config()
			probe := registrationCarrierTracer{}
			if cfg.ConnConfig.Tracer == nil {
				cfg.ConnConfig.Tracer = multitracer.New(trace, probe)
			} else {
				cfg.ConnConfig.Tracer = multitracer.New(cfg.ConnConfig.Tracer, trace, probe)
			}
			runtime, err := pgxpool.NewWithConfig(r.ctx, cfg)
			require.NoError(t, err)
			t.Cleanup(runtime.Close)
			t.Cleanup(trace.resume)
			r.runtime, r.repo = runtime, kanamepg.New(runtime, nil)
			if seat == nil {
				r.repo, _ = fullContractActivate(t, r)
			}
			participant, err := kanamepg.NewHumanAdmissionParticipant(r.ctx, r.repo, r.bundle)
			require.NoError(t, err)
			if seat != nil {
				participant, err = participant.WithPersonalBootstrapExecutor(r.ctx, seat)
				require.NoError(t, err)
			}
			store := kanamepg.NewRegistrationStore(runtime).WithHumanAdmissionParticipant(participant)
			checkRegistrationCarrierCommit(t, r, store, trace, beforeMigration, seat != nil)
			if !beforeMigration {
				checkRegistrationCarrierFinalization(t, r, store, seat != nil)
			}
			if beforeMigration {
				t.Run("carrier-catalog", func(t *testing.T) {
					checkRegistrationCarrierCatalog(t, r)
				})
			}
			if profile == "full" {
				t.Run("cancel", func(t *testing.T) {
					checkRegistrationCarrierCancel(t, r, store)
				})
				t.Run("external-row-lock", func(t *testing.T) {
					checkRegistrationCarrierExternalLock(t, r, store, trace)
				})
				trace.resume()
				for _, lock := range []string{"busy-root", "busy-coordinate", "short-key-share"} {
					t.Run(lock, func(t *testing.T) {
						checkRegistrationCarrierDeadline(t, r, store, lock)
					})
				}
			}
		})
	}
}

func checkRegistrationCarrierCatalog(t *testing.T, r protocolRig) {
	t.Helper()
	const carrier = "kaname.authority_policy_carrier_flush()"
	const epoch = "kaname._authority_parallel_registration_epoch_flush_v1()"
	const registrationState = "kaname._authority_parallel_registration_state_v1()"
	const personalState = "kaname._authority_parallel_personal_state_v2()"
	definition := func(signature string) string {
		t.Helper()
		var ddl string
		require.NoError(t, r.admin.QueryRow(r.ctx, "SELECT pg_get_functiondef($1::regprocedure)", signature).Scan(&ddl))
		return ddl
	}
	open := func() {
		t.Helper()
		participant, err := kanamepg.NewHumanAdmissionParticipant(r.ctx, r.repo, r.bundle)
		require.NoError(t, err)
		require.NotNil(t, participant)
	}
	stage, previous := historicalMigrationStage(t, "_registration_carrier.sql")
	migrator := historicalMigrationProvider(t, r, migrationStage{source: stage.source, version: previous})
	priorCarrier, priorEpoch := definition(carrier), definition(epoch)
	_, err := migrator.UpTo(r.ctx, stage.version)
	require.NoError(t, err)
	open()
	currentCarrier, currentEpoch := definition(carrier), definition(epoch)
	require.NotEqual(t, priorCarrier, currentCarrier)
	require.NotEqual(t, priorEpoch, currentEpoch)
	const pending = "kaname.authority_policy_carrier_pending"
	const rebind = "DROP TRIGGER policy_carrier_flush ON " + pending + ";" +
		"CREATE CONSTRAINT TRIGGER policy_carrier_flush AFTER INSERT ON " + pending +
		" DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION "
	const entryArgs = "(text,text,text,text,text,text,integer)"
	const consumerArgs = "(text,text[],jsonb,text,text,text,text,text,text,jsonb,integer,text[])"
	const protocolArgs = "(text,text[],jsonb,text,text,text,text,integer,text,integer,text[])"
	// A complete Down to v1 also restores both earlier callbacks.
	const hideV2 = "ALTER FUNCTION kaname.authority_parallel_registration_enter_v2" + entryArgs + " RENAME TO test_entry;" +
		"ALTER FUNCTION kaname._authority_parallel_registration_consumer_v2" + consumerArgs + " RENAME TO test_consumer;" +
		"ALTER FUNCTION kaname._authority_parallel_registration_protocol_v2" + protocolArgs + " RENAME TO test_protocol"
	const restoreV2 = "ALTER FUNCTION kaname.test_protocol" + protocolArgs + " RENAME TO _authority_parallel_registration_protocol_v2;" +
		"ALTER FUNCTION kaname.test_consumer" + consumerArgs + " RENAME TO _authority_parallel_registration_consumer_v2;" +
		"ALTER FUNCTION kaname.test_entry" + entryArgs + " RENAME TO authority_parallel_registration_enter_v2"
	for _, change := range []struct{ name, apply, undo string }{
		{"mixed-prior-carrier", priorCarrier, currentCarrier},
		{"mixed-prior-epoch", priorEpoch, currentEpoch},
		{"wrong-trigger-target", rebind + epoch, rebind + carrier},
		{"missing-v2-with-current-carrier", hideV2, restoreV2},
		{"disabled-trigger", "ALTER TABLE " + pending + " DISABLE TRIGGER policy_carrier_flush",
			"ALTER TABLE " + pending + " ENABLE TRIGGER policy_carrier_flush"},
		{"missing-epoch", "ALTER FUNCTION " + epoch + " RENAME TO test_missing_epoch",
			"ALTER FUNCTION kaname.test_missing_epoch() RENAME TO _authority_parallel_registration_epoch_flush_v1"},
		{"changed-registration-state", "CREATE OR REPLACE FUNCTION " + registrationState + " RETURNS jsonb " +
			"LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$ BEGIN RETURN NULL; END; $$",
			definition(registrationState)},
		{"missing-personal-state", "ALTER FUNCTION " + personalState + " RENAME TO test_missing_personal_state",
			"ALTER FUNCTION kaname.test_missing_personal_state() RENAME TO _authority_parallel_personal_state_v2"},
		{"public-carrier", "GRANT EXECUTE ON FUNCTION " + carrier + " TO PUBLIC",
			"REVOKE EXECUTE ON FUNCTION " + carrier + " FROM PUBLIC"},
		{"public-personal-state", "GRANT EXECUTE ON FUNCTION " + personalState + " TO PUBLIC",
			"REVOKE EXECUTE ON FUNCTION " + personalState + " FROM PUBLIC"},
		{"invoker-epoch", "ALTER FUNCTION " + epoch + " SECURITY INVOKER",
			"ALTER FUNCTION " + epoch + " SECURITY DEFINER"},
	} {
		t.Run(change.name, func(t *testing.T) {
			_, err := r.admin.Exec(r.ctx, change.apply)
			require.NoError(t, err)
			participant, cause := kanamepg.NewHumanAdmissionParticipant(r.ctx, r.repo, r.bundle)
			_, err = r.admin.Exec(r.ctx, change.undo)
			require.NoError(t, err)
			require.ErrorIs(t, cause, kaname.ErrSemanticIdentityUnavailable)
			require.Nil(t, participant)
		})
	}
	_, err = migrator.Down(r.ctx)
	require.NoError(t, err)
	open()
}

func checkRegistrationCarrierCommit(t *testing.T, r protocolRig, store *kanamepg.RegistrationStore, trace *carrierCommitTrace, beforeMigration, enrolled bool) {
	t.Helper()
	ctx, cancel := context.WithCancel(r.ctx)
	defer cancel()
	// The carrier flush takes both rows FOR UPDATE NOWAIT before its first
	// UPDATE. Pause exactly one COMMIT inside that UPDATE, while it owns both.
	_, err := r.admin.Exec(ctx, fmt.Sprintf(`
		CREATE SEQUENCE kaname.test_registration_carrier_gate;
		CREATE FUNCTION kaname.test_registration_carrier_gate() RETURNS trigger
		LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
		BEGIN
			IF %t AND kaname._authority_parallel_personal_state_v2()->>'phase' IS DISTINCT FROM 'completed' THEN
				RAISE EXCEPTION 'fixture observed carrier update before personal ticket completion';
			END IF;
			IF lower(trim(current_query())) IN ('commit','commit;')
			   AND nextval('kaname.test_registration_carrier_gate')=1 THEN
				PERFORM pg_advisory_xact_lock(%d,hashtext('%s'));
			END IF;
			RETURN NEW;
		END $$;
		CREATE TRIGGER test_registration_carrier_gate BEFORE UPDATE ON kaname.authority_policy_epoch
		FOR EACH ROW WHEN (OLD.key='carriers:role:%s') EXECUTE FUNCTION kaname.test_registration_carrier_gate();`,
		enrolled, registrationCommitGateClass, registrationCommitGateKey, domain.OwnerRoleID))
	require.NoError(t, err)

	baseline := readRegistrationCarrierRevisions(t, r)
	firstEmail := "carrier-first-" + ids.NewID("tst") + "@example.invalid"
	secondEmail := "carrier-peer-" + ids.NewID("tst") + "@example.invalid"
	first, firstResult := startParallelAdmission(t, ctx, r, store, firstEmail)
	firstCandidate := waitParallelAdmissionApplied(t, "first", first, firstResult)
	second, secondResult := startParallelAdmission(t, ctx, r, store, secondEmail)
	secondCandidate := waitParallelAdmissionApplied(t, "second", second, secondResult)
	firstPID := registrationCarrierBackend(t, r, firstEmail)
	secondPID := registrationCarrierBackend(t, r, secondEmail)
	require.NotEqual(t, firstPID, secondPID)

	holder, err := r.admin.Begin(ctx)
	require.NoError(t, err)
	defer policyFixtureRollback(holder)
	_, err = holder.Exec(ctx, `SELECT pg_advisory_xact_lock($1,hashtext($2))`, registrationCommitGateClass, registrationCommitGateKey)
	require.NoError(t, err)
	watch, err := r.admin.Acquire(ctx)
	require.NoError(t, err)
	defer watch.Release()

	duplicate, duplicateResult := startParallelAdmission(t, ctx, r, store, strings.ToUpper(secondEmail))
	queued, stopQueued := context.WithTimeout(ctx, 5*time.Second)
	defer stopQueued()
	waitRegistrationCarrierBlocker(t, queued, watch, 1262569343, []string{"email:" + secondEmail}, 0, secondPID)
	require.Equal(t, baseline, readRegistrationCarrierRevisions(t, r))

	close(first.resume)
	waitRegistrationCarrierBlocker(t, queued, watch, registrationCommitGateClass, []string{registrationCommitGateKey}, firstPID, int32(holder.Conn().PgConn().PID()))
	for _, role := range []string{domain.OwnerRoleID, domain.ClusterAdminRoleID} {
		_, err := watch.Exec(ctx, `SELECT key FROM kaname.authority_policy_epoch WHERE key='carriers:role:'||$1 FOR UPDATE NOWAIT`, role)
		bindingVerificationSQLState(t, err, "55P03")
	}

	wait, stopWait := context.WithTimeout(ctx, registrationCarrierWait)
	defer stopWait()
	close(second.resume)
	peer, peerResult := second, secondResult
	peerID := secondCandidate.UserID
	rejected, rejectedResult := duplicate, duplicateResult
	if beforeMigration {
		// With the preceding SQL, the same overlap yields a real COMMIT 40001.
		// While its retry is paused, the duplicate takes the vacated address.
		requireRegistrationCarrierConflict(t, wait, trace)
		candidate := waitParallelAdmissionApplied(t, "duplicate after failed COMMIT", duplicate, duplicateResult)
		require.NotEqual(t, secondCandidate.UserID, candidate.UserID)
		peer, peerResult, peerID = duplicate, duplicateResult, candidate.UserID
		rejected, rejectedResult = second, secondResult
		trace.resume()
		require.NoError(t, holder.Rollback(ctx))
	} else {
		waitRegistrationCarrierBlocker(t, wait, watch, registrationCarrierClass,
			[]string{domain.OwnerRoleID, domain.ClusterAdminRoleID}, secondPID, firstPID)
		require.NoError(t, holder.Rollback(wait))
	}

	created := requireFirstRegistrationCommit(t, ctx, first, firstResult)
	require.Equal(t, firstCandidate.UserID, created.View.User.ID)
	if beforeMigration {
		close(peer.resume)
	}
	other := requireFirstRegistrationCommit(t, ctx, peer, peerResult)
	require.Equal(t, peerID, other.View.User.ID)
	require.NotEqual(t, created.View.User.AccountID, other.View.User.AccountID)
	select {
	case <-rejected.applied:
		t.Fatal("a duplicate registration applied its body")
	case result := <-rejectedResult:
		require.ErrorIs(t, result.err, registration.ErrRefused, "store: %v", result.storeErr)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}

	conflicts := int32(0)
	if beforeMigration {
		conflicts = 1
	}
	require.Equal(t, conflicts, trace.conflicts.Load())
	requireRegistrationCarrierAdvance(t, r, baseline, created.View.User.ID, other.View.User.ID)
	requireRegistrationCarrierPublished(t, r, firstEmail, created)
	requireRegistrationCarrierPublished(t, r, secondEmail, other)
	if beforeMigration {
		requireRegistrationCarrierAbsent(t, r, secondCandidate.UserID)
	}
	authorityWaitReleased(t, r.runtime)
}

func registrationCarrierBackend(t *testing.T, r protocolRig, email string) int32 {
	t.Helper()
	var pid int32
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT pid FROM pg_locks
		WHERE locktype='advisory' AND granted AND classid=1262569343 AND objsubid=2
		AND database=(SELECT oid FROM pg_database WHERE datname=current_database())
		AND objid=(hashtext('email:'||$1)::bigint & 4294967295)::oid`, email).Scan(&pid))
	return pid
}

func waitRegistrationCarrierBlocker(t *testing.T, ctx context.Context, observer *pgxpool.Conn, class int32, keys []string, waiter, holder int32) {
	t.Helper()
	for ctx.Err() == nil {
		var waiting bool
		err := observer.QueryRow(ctx, `SELECT EXISTS (
			SELECT FROM pg_locks l WHERE l.locktype='advisory' AND l.classid=$1::integer::oid
			AND database=(SELECT oid FROM pg_database WHERE datname=current_database())
			AND l.objsubid=2 AND l.mode='ExclusiveLock' AND NOT l.granted AND ($3::integer=0 OR l.pid=$3)
			AND l.objid IN (SELECT (hashtext(key)::bigint & 4294967295)::oid FROM unnest($2::text[]) AS keys(key))
			AND pg_blocking_pids(l.pid)=ARRAY[$4::integer])`, class, keys, waiter, holder).Scan(&waiting)
		if ctx.Err() != nil {
			break
		}
		require.NoError(t, err)
		if waiting {
			return
		}
	}
	t.Fatalf("backend %d did not wait on advisory class %d (%v) held by backend %d", waiter, class, keys, holder)
}

func requireFirstRegistrationCommit(t *testing.T, ctx context.Context, attempt *parallelAdmissionBarrier, result <-chan parallelAdmissionResult) registration.Output {
	t.Helper()
	select {
	case <-attempt.applied:
		t.Fatal("registration body ran again")
	case ended := <-result:
		require.NoError(t, ended.err, "store: %v", ended.storeErr)
		require.Empty(t, attempt.applied, "registration body ran again")
		return ended.out
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	return registration.Output{}
}

func requireRegistrationCarrierConflict(t *testing.T, ctx context.Context, trace *carrierCommitTrace) {
	t.Helper()
	select {
	case <-trace.first:
	case <-ctx.Done():
		t.Fatal("expected COMMIT SQLSTATE 40001 (carrier revision is busy) while the row lock is still held")
	}
}

type registrationCarrierRevisions struct {
	owner, admin, root, pending int64
}

func readRegistrationCarrierRevisions(t *testing.T, r protocolRig) registrationCarrierRevisions {
	t.Helper()
	var revisions registrationCarrierRevisions
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT
		(SELECT revision FROM kaname.authority_policy_epoch WHERE key='carriers:role:'||$1),
		(SELECT revision FROM kaname.authority_policy_epoch WHERE key='carriers:role:'||$2),
		(SELECT revision FROM ONLY kaname.authority_binding_epoch WHERE scope=''),
		(SELECT count(*) FROM kaname.authority_policy_carrier_pending)`,
		domain.OwnerRoleID, domain.ClusterAdminRoleID).Scan(&revisions.owner, &revisions.admin, &revisions.root, &revisions.pending))
	require.Zero(t, revisions.pending, "durable pending queue")
	return revisions
}

func requireRegistrationCarrierAdvance(t *testing.T, r protocolRig, baseline registrationCarrierRevisions, users ...domain.UserID) {
	t.Helper()
	after := readRegistrationCarrierRevisions(t, r)
	require.Equal(t, baseline.owner+int64(len(users)), after.owner)
	require.Equal(t, baseline.admin+int64(len(users)), after.admin)

	// Each committed registration contributes exactly one contiguous root
	// journal interval. Its size is the registration's own deferred bump count.
	rows, err := r.admin.Query(r.ctx, `SELECT d.previous_revision,d.revision,d.keys[1]
		FROM kaname_reconcile.binding_registration_delta d JOIN ONLY kaname.authority_binding_epoch e
		  ON e.scope='' AND e.generation=d.generation
		WHERE d.previous_revision >= $1 AND d.revision <= $2 ORDER BY d.previous_revision`, baseline.root, after.root)
	require.NoError(t, err)
	defer rows.Close()
	last := baseline.root
	var published []domain.UserID
	for rows.Next() {
		var before, revision int64
		var user domain.UserID
		require.NoError(t, rows.Scan(&before, &revision, &user))
		require.Equal(t, last, before)
		require.Greater(t, revision, before)
		last = revision
		published = append(published, user)
	}
	require.NoError(t, rows.Err())
	require.Equal(t, after.root, last)
	require.ElementsMatch(t, users, published)
}

func requireRegistrationCarrierPublished(t *testing.T, r protocolRig, address string, out registration.Output) {
	t.Helper()
	admissionAssertBootstrap(t, r, out.View.User.ID)
	var exactlyOnce bool
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT
		(SELECT count(*)=1 AND bool_and(id=$2) FROM kaname.users WHERE lower(email)=lower($1))
		AND (SELECT count(*)=1 FROM kaname.projects WHERE account_id=$3 AND name='default')
		AND (SELECT count(*)=1 FROM kaname.user_login_methods WHERE user_id=$2 AND kind='password')
		AND (SELECT count(*)=1 FROM kaname.human_sessions WHERE user_id=$2)
		AND (SELECT count(*)=1 FROM kaname.email_verification_codes WHERE user_id=$2 AND consumed_at IS NULL)
		AND EXISTS (SELECT FROM kaname.identity_admission_windows WHERE carrier_id=lower($1) AND kind='iam.account' AND admitted=1)
		AND (SELECT count(*)=1 FROM kaname.audit_outbox WHERE event_type=$4 AND event_payload->>'user_id'=$2)
		AND (SELECT count(*)=1 FROM kaname.invite_mail_outbox WHERE event_type='mail.verification.send' AND lower(payload->>'to')=lower($1))`,
		address, out.View.User.ID, out.View.User.AccountID, registration.AuditUserRegistered).Scan(&exactlyOnce))
	require.True(t, exactlyOnce, "identity, bootstrap, quota, session, audit and verification mail must be published once")
}

func requireRegistrationCarrierAbsent(t *testing.T, r protocolRig, user domain.UserID) {
	t.Helper()
	var absent bool
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT
		NOT EXISTS (SELECT FROM kaname.users WHERE id=$1)
		AND NOT EXISTS (SELECT FROM kaname.accounts WHERE owner_user_id=$1)
		AND NOT EXISTS (SELECT FROM kaname.user_login_methods WHERE user_id=$1)
		AND NOT EXISTS (SELECT FROM kaname.human_sessions WHERE user_id=$1)
		AND NOT EXISTS (SELECT FROM kaname.email_verification_codes WHERE user_id=$1)
		AND NOT EXISTS (SELECT FROM kaname_reconcile.binding_registration_delta WHERE keys[1]=$1)
		AND NOT EXISTS (SELECT FROM kaname.audit_outbox WHERE event_payload->>'user_id'=$1)
		AND NOT EXISTS (SELECT FROM kaname.invite_mail_outbox WHERE payload->>'user_id'=$1)`, user).Scan(&absent))
	require.True(t, absent, "aborted attempt must leave no partial registration")
}

func requireRegistrationCarrierRollback(t *testing.T, r protocolRig, before registrationCarrierRevisions, candidate domain.UserID, address string) {
	t.Helper()
	require.Equal(t, before, readRegistrationCarrierRevisions(t, r))
	requireRegistrationCarrierAbsent(t, r, candidate)
	var quotaFree bool
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT NOT EXISTS (
		SELECT FROM kaname.identity_admission_windows WHERE carrier_id=lower($1) AND kind='iam.account')`, address).Scan(&quotaFree))
	require.True(t, quotaFree, "aborted registration must release its quota charge")
}

func checkRegistrationCarrierCancel(t *testing.T, r protocolRig, store *kanamepg.RegistrationStore) {
	t.Helper()
	ctx, cancel := context.WithCancel(r.ctx)
	defer cancel()
	baseline := readRegistrationCarrierRevisions(t, r)
	email := "carrier-cancel-" + ids.NewID("tst") + "@example.invalid"
	attempt, result := startParallelAdmission(t, ctx, r, store, email)
	candidate := waitParallelAdmissionApplied(t, "before cancellation", attempt, result)
	pid := registrationCarrierBackend(t, r, email)

	holder, err := r.admin.Begin(ctx)
	require.NoError(t, err)
	defer policyFixtureRollback(holder)
	// Make the canceled COMMIT acquire one gate key before waiting for the next.
	var key string
	require.NoError(t, holder.QueryRow(ctx, `SELECT role_id FROM unnest($1::text[]) AS roles(role_id)
		ORDER BY hashtext(role_id) DESC LIMIT 1`, []string{domain.OwnerRoleID, domain.ClusterAdminRoleID}).Scan(&key))
	_, err = holder.Exec(ctx, `SELECT pg_advisory_xact_lock($1,hashtext($2))`, registrationCarrierClass, key)
	require.NoError(t, err)
	watch, err := r.admin.Acquire(ctx)
	require.NoError(t, err)
	defer watch.Release()

	// A queued duplicate should own the address after cancellation, even
	// while the external holder still has the second carrier gate key.
	peerCtx, stopPeer := context.WithCancel(r.ctx)
	defer stopPeer()
	peer, peerResult := startParallelAdmission(t, peerCtx, r, store, strings.ToUpper(email))
	queued, stopQueued := context.WithTimeout(ctx, 5*time.Second)
	defer stopQueued()
	waitRegistrationCarrierBlocker(t, queued, watch, 1262569343, []string{"email:" + email}, 0, pid)

	wait, stopWait := context.WithTimeout(ctx, registrationCarrierWait)
	defer stopWait()
	close(attempt.resume)
	waitRegistrationCarrierBlocker(t, wait, watch, registrationCarrierClass, []string{key}, pid, int32(holder.Conn().PgConn().PID()))
	cancel()
	select {
	case ended := <-result:
		require.ErrorIs(t, ended.storeErr, context.Canceled)
		require.Empty(t, attempt.applied)
	case <-r.ctx.Done():
		t.Fatal(r.ctx.Err())
	}
	peerCandidate := waitParallelAdmissionApplied(t, "duplicate after cancellation", peer, peerResult)
	require.NotEqual(t, candidate.UserID, peerCandidate.UserID)
	requireRegistrationCarrierRollback(t, r, baseline, candidate.UserID, email)
	require.NoError(t, holder.Rollback(r.ctx))

	close(peer.resume)
	created := requireFirstRegistrationCommit(t, peerCtx, peer, peerResult)
	require.Equal(t, peerCandidate.UserID, created.View.User.ID)
	requireRegistrationCarrierPublished(t, r, email, created)
	requireRegistrationCarrierAdvance(t, r, baseline, created.View.User.ID)
	authorityWaitReleased(t, r.runtime)
}

func checkRegistrationCarrierExternalLock(t *testing.T, r protocolRig, store *kanamepg.RegistrationStore, trace *carrierCommitTrace) {
	t.Helper()
	ctx, cancel := context.WithCancel(r.ctx)
	defer cancel()
	baseline := readRegistrationCarrierRevisions(t, r)
	email := "carrier-external-" + ids.NewID("tst") + "@example.invalid"
	attempt, result := startParallelAdmission(t, ctx, r, store, email)
	candidate := waitParallelAdmissionApplied(t, "before external row conflict", attempt, result)
	holder, err := r.admin.Begin(ctx)
	require.NoError(t, err)
	defer policyFixtureRollback(holder)
	var key string
	require.NoError(t, holder.QueryRow(ctx, `SELECT key FROM kaname.authority_policy_epoch
		WHERE key='carriers:role:'||$1 FOR UPDATE NOWAIT`, domain.OwnerRoleID).Scan(&key))

	wait, stopWait := context.WithTimeout(ctx, registrationCarrierWait)
	defer stopWait()
	close(attempt.resume)
	requireRegistrationCarrierConflict(t, wait, trace)
	cancel()
	trace.resume()
	select {
	case ended := <-result:
		require.ErrorIs(t, ended.storeErr, context.Canceled)
		require.Empty(t, attempt.applied)
	case <-r.ctx.Done():
		t.Fatal(r.ctx.Err())
	}
	require.EqualValues(t, 1, trace.conflicts.Load())
	require.NoError(t, holder.Rollback(r.ctx))
	authorityWaitReleased(t, r.runtime)
	requireRegistrationCarrierRollback(t, r, baseline, candidate.UserID, email)
}

func checkRegistrationCarrierDeadline(t *testing.T, r protocolRig, store *kanamepg.RegistrationStore, lock string) {
	t.Helper()
	ctx, cancel := context.WithCancel(r.ctx)
	defer cancel()
	probe := &registrationCarrierProbe{stopAfterError: cancel, shortWait: lock == "short-key-share"}
	ctx = context.WithValue(ctx, registrationCarrierProbeKey{}, probe)
	before := readRegistrationCarrierRevisions(t, r)
	address := "carrier-" + lock + "-" + ids.NewID("tst") + "@example.invalid"
	attempt, result := startParallelAdmission(t, ctx, r, store, address)
	candidate := waitParallelAdmissionApplied(t, "before finalizer deadline", attempt, result)
	holder, err := r.admin.Begin(ctx)
	require.NoError(t, err)
	defer policyFixtureRollback(holder)
	if lock == "busy-coordinate" {
		_, err := holder.Exec(ctx, "SELECT pg_advisory_xact_lock($1,hashtext($2))", registrationCarrierClass, domain.OwnerRoleID)
		require.NoError(t, err)
	} else {
		mode := "NO KEY UPDATE"
		if probe.shortWait {
			mode = "KEY SHARE"
		}
		var revision int64
		require.NoError(t, holder.QueryRow(ctx, "SELECT revision FROM ONLY kaname.authority_binding_epoch WHERE scope='' FOR "+mode+" NOWAIT").Scan(&revision))
		require.Equal(t, before.root, revision)
	}
	start := time.Now()
	close(attempt.resume)
	select {
	case response := <-result:
		require.NoError(t, probe.err)
		require.Equal(t, 1, probe.seals)
		require.Equal(t, 1, probe.commits)
		if probe.shortWait {
			require.NoError(t, probe.commitErr)
			require.NoError(t, response.err)
			require.Equal(t, candidate.UserID, response.out.View.User.ID)
			requireRegistrationCarrierAdvance(t, r, before, candidate.UserID)
			requireRegistrationCarrierPublished(t, r, address, response.out)
			return
		}
		require.Error(t, response.err)
	case <-time.After(2 * time.Second):
		t.Fatal("COMMIT did not terminate while the conflicting lock remained held")
	}
	require.GreaterOrEqual(t, time.Since(start), registrationCarrierWait-10*time.Millisecond)
	var status *pgconn.PgError
	require.ErrorAs(t, probe.commitErr, &status)
	require.Equal(t, "40001", status.Code)
	require.Equal(t, "carrier revision is busy", status.Message)
	require.NoError(t, holder.Rollback(r.ctx))
	authorityWaitReleased(t, r.runtime)
	requireRegistrationCarrierRollback(t, r, before, candidate.UserID, address)
}

type registrationCarrierProbeKey struct{}
type registrationCarrierCommitKey struct{}

type registrationCarrierProbe struct {
	stopAfterError context.CancelFunc
	shortWait      bool
	immediate      bool
	before         registrationCarrierSeal
	after          registrationCarrierSeal
	err            error
	seals          int
	commits        int
	commitErr      error
}

type registrationCarrierSeal struct {
	roles              []string
	owner, admin, root int64
	fresh, finished    bool
	ticketPhase        string
}

type registrationCarrierTracer struct{}

func (registrationCarrierTracer) TraceQueryStart(ctx context.Context, conn *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	probe, _ := ctx.Value(registrationCarrierProbeKey{}).(*registrationCarrierProbe)
	if probe == nil {
		return ctx
	}
	switch data.SQL {
	case "SELECT kaname.authority_parallel_registration_seal_v1()":
		probe.seals++
		probe.before, probe.err = readRegistrationCarrierSeal(ctx, conn)
		if probe.err == nil && probe.immediate {
			// Execute on the same finite LOGIN and transaction as the real
			// writer. Leave the constraint IMMEDIATE through seal and COMMIT.
			_, probe.err = conn.Exec(ctx, "SET CONSTRAINTS kaname.policy_carrier_flush IMMEDIATE")
			if probe.err == nil {
				probe.after, probe.err = readRegistrationCarrierSeal(ctx, conn)
			}
		}
		if probe.err == nil && probe.shortWait {
			_, probe.err = conn.Exec(ctx, "SET LOCAL lock_timeout='1ms'")
		}
	case "commit":
		return context.WithValue(ctx, registrationCarrierCommitKey{}, probe)
	}
	return ctx
}

func (registrationCarrierTracer) TraceQueryEnd(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryEndData) {
	if probe, ok := ctx.Value(registrationCarrierCommitKey{}).(*registrationCarrierProbe); ok {
		probe.commits++
		probe.commitErr = data.Err
		if data.Err != nil && probe.stopAfterError != nil {
			probe.stopAfterError()
		}
	}
}

func readRegistrationCarrierSeal(ctx context.Context, conn *pgx.Conn) (registrationCarrierSeal, error) {
	var s registrationCarrierSeal
	err := conn.QueryRow(ctx, "SELECT * FROM kaname.test_registration_carrier_seal()").
		Scan(&s.roles, &s.owner, &s.admin, &s.root, &s.fresh, &s.finished, &s.ticketPhase)
	return s, err
}

func checkRegistrationCarrierFinalization(t *testing.T, r protocolRig, store *kanamepg.RegistrationStore, enrolled bool) {
	t.Helper()
	// The runtime cannot read the private pending queue directly. This
	// fixture exposes only its own transaction's queue and read-only state.
	_, err := r.admin.Exec(r.ctx, fmt.Sprintf(`
		CREATE FUNCTION kaname.test_registration_carrier_seal()
		RETURNS TABLE(roles text[],owner_rev bigint,admin_rev bigint,root_rev bigint,fresh boolean,finished boolean,ticket_phase text)
		LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
			SELECT ARRAY(SELECT role_id FROM kaname.authority_policy_carrier_pending
				WHERE transaction_id=pg_current_xact_id() AND backend_pid=pg_backend_pid() ORDER BY role_id),
				(SELECT revision FROM kaname.authority_policy_epoch WHERE key='carriers:role:%s'),
				(SELECT revision FROM kaname.authority_policy_epoch WHERE key='carriers:role:%s'),
				(SELECT revision FROM ONLY kaname.authority_binding_epoch WHERE scope=''),
				(state#>>'{intent,Fresh}')::boolean,(state->>'finished')::boolean,
				coalesce(kaname._authority_parallel_personal_state_v2()->>'phase','')
			FROM (SELECT kaname._authority_parallel_registration_state_v1() AS state) s
		$$;
		REVOKE ALL ON FUNCTION kaname.test_registration_carrier_seal() FROM PUBLIC;
		GRANT EXECUTE ON FUNCTION kaname.test_registration_carrier_seal() TO %s;`,
		domain.OwnerRoleID, domain.ClusterAdminRoleID, pgx.Identifier{r.role}.Sanitize()))
	require.NoError(t, err)

	t.Run("early-immediate", func(t *testing.T) {
		baseline := readRegistrationCarrierRevisions(t, r)
		probe := &registrationCarrierProbe{immediate: true}
		ctx := context.WithValue(r.ctx, registrationCarrierProbeKey{}, probe)
		email := "carrier-immediate-" + ids.NewID("tst") + "@example.invalid"
		registrar, _, _ := admissionRegistrar(t, r, regStore{inner: store})
		out, err := registrar.Execute(ctx, registration.Input{Email: email, Password: "correct-horse-battery-staple-9"})
		require.NoError(t, probe.err)
		require.NoError(t, err)
		require.NoError(t, probe.commitErr)
		require.Equal(t, 1, probe.seals)
		require.Equal(t, 1, probe.commits)
		requireRegistrationCarrierSeal(t, probe.before, baseline, enrolled, domain.ClusterAdminRoleID, domain.OwnerRoleID)
		require.Equal(t, probe.before, probe.after, "early IMMEDIATE must preserve both pending roles and every revision")
		requireRegistrationCarrierAdvance(t, r, baseline, out.View.User.ID)
		requireRegistrationCarrierPublished(t, r, email, out)
	})

	for _, fault := range []struct {
		name, reject string
		pending      []string
	}{
		{"partial-pair", "NEW.role_id='" + domain.OwnerRoleID + "'", []string{domain.ClusterAdminRoleID}},
		{"missing-pair", "NEW.role_id IN ('" + domain.OwnerRoleID + "','" + domain.ClusterAdminRoleID + "')", nil},
	} {
		t.Run(fault.name, func(t *testing.T) {
			baseline := readRegistrationCarrierRevisions(t, r)
			_, err := r.admin.Exec(r.ctx, fmt.Sprintf(`
				CREATE FUNCTION kaname.test_registration_carrier_drop() RETURNS trigger LANGUAGE plpgsql
				SET search_path=pg_catalog,pg_temp AS $$ BEGIN RETURN NULL; END $$;
				CREATE TRIGGER test_registration_carrier_drop BEFORE INSERT ON kaname.authority_policy_carrier_pending
				FOR EACH ROW WHEN (%s) EXECUTE FUNCTION kaname.test_registration_carrier_drop();`, fault.reject))
			require.NoError(t, err)
			t.Cleanup(func() {
				_, err := r.admin.Exec(r.ctx, `
					DROP TRIGGER test_registration_carrier_drop ON kaname.authority_policy_carrier_pending;
					DROP FUNCTION kaname.test_registration_carrier_drop();`)
				require.NoError(t, err)
			})

			probe := &registrationCarrierProbe{}
			ctx := context.WithValue(r.ctx, registrationCarrierProbeKey{}, probe)
			email := "carrier-" + fault.name + "-" + ids.NewID("tst") + "@example.invalid"
			attempt, result := startParallelAdmission(t, ctx, r, store, email)
			candidate := waitParallelAdmissionApplied(t, "registration with suppressed pending roles", attempt, result)
			close(attempt.resume)
			select {
			case ended := <-result:
				require.Error(t, ended.err)
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			require.NoError(t, probe.err)
			require.Equal(t, 1, probe.seals)
			require.Equal(t, 1, probe.commits)
			requireRegistrationCarrierSeal(t, probe.before, baseline, enrolled, fault.pending...)
			var rejected *pgconn.PgError
			require.ErrorAs(t, probe.commitErr, &rejected)
			require.Equal(t, "42501", rejected.Code)
			require.Equal(t, "registration carrier pair differs", rejected.Message)
			requireRegistrationCarrierRollback(t, r, baseline, candidate.UserID, email)
			authorityWaitReleased(t, r.runtime)
		})
	}
}

func requireRegistrationCarrierSeal(t *testing.T, seen registrationCarrierSeal, baseline registrationCarrierRevisions, enrolled bool, roles ...string) {
	t.Helper()
	require.True(t, seen.fresh)
	require.False(t, seen.finished)
	require.ElementsMatch(t, roles, seen.roles)
	require.Equal(t, baseline.owner, seen.owner)
	require.Equal(t, baseline.admin, seen.admin)
	require.Equal(t, baseline.root, seen.root)
	if enrolled {
		require.Equal(t, "authorized", seen.ticketPhase)
	}
}
