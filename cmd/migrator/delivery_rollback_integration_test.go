// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"fmt"
	"io/fs"
	"net/url"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"

	"github.com/PRO-Robotech/corelib/pgtest"
	"github.com/PRO-Robotech/kaname/internal/migrations"
)

type deliveryRollbackSnapshot struct {
	version                                int64
	generation                             string
	leased, pending                        bool
	reviewColumn, reviewIndex              bool
	retirementGuard                        bool
	addressColumn, addressTrigger          bool
	fenceTriggers                          int
	auditOutbox, mailOutbox, recoveryQueue bool
}

func TestDeliveryRollbackCLIProtectsTheWholeRequestedRange(t *testing.T) {
	if testing.Short() {
		t.Skip("real PostgreSQL migration rollback")
	}
	ctx := t.Context()
	adminDSN := pgtest.NewEmptyDB(t)
	admin, err := pgx.Connect(ctx, adminDSN)
	require.NoError(t, err)
	defer admin.Close(context.Background())
	ownerName := fmt.Sprintf("delivery_rollback_owner_%d", admin.PgConn().PID())
	runtimeName := fmt.Sprintf("delivery_rollback_runtime_%d", admin.PgConn().PID())
	ownerRole := pgx.Identifier{ownerName}.Sanitize()
	runtimeRole := pgx.Identifier{runtimeName}.Sanitize()
	const password = "delivery-rollback-integration"
	_, err = admin.Exec(ctx, fmt.Sprintf(`CREATE ROLE %s LOGIN PASSWORD '%s'; CREATE ROLE %s LOGIN PASSWORD '%s'`,
		ownerRole, password, runtimeRole, password))
	require.NoError(t, err)
	t.Cleanup(func() {
		cleanup, err := pgx.Connect(context.Background(), adminDSN)
		if err == nil {
			defer cleanup.Close(context.Background())
			_, _ = cleanup.Exec(context.Background(), "REASSIGN OWNED BY "+ownerRole+" TO CURRENT_USER; DROP OWNED BY "+ownerRole+", "+runtimeRole+"; DROP ROLE "+ownerRole+", "+runtimeRole)
		}
	})
	_, err = admin.Exec(ctx, "ALTER DATABASE "+pgx.Identifier{admin.Config().Database}.Sanitize()+" OWNER TO "+ownerRole)
	require.NoError(t, err)
	require.NoError(t, admin.Close(ctx))
	ownerURL, err := url.Parse(adminDSN)
	require.NoError(t, err)
	ownerURL.User = url.UserPassword(ownerName, password)
	ownerDSN := ownerURL.String()
	runtimeURL := *ownerURL
	runtimeURL.User = url.UserPassword(runtimeName, password)

	cli := func(args ...string) error {
		_, _, err := runCommandFS(t, migrations.FS, append(args, "--dsn", ownerDSN), nil)
		return err
	}
	withOwner := func(action func(*pgx.Conn)) {
		conn, err := pgx.Connect(ctx, ownerDSN)
		require.NoError(t, err)
		defer conn.Close(context.Background())
		action(conn)
	}
	exec := func(query string) int64 {
		var affected int64
		withOwner(func(conn *pgx.Conn) {
			tag, err := conn.Exec(ctx, query)
			require.NoError(t, err)
			affected = tag.RowsAffected()
		})
		return affected
	}
	snapshot := func() deliveryRollbackSnapshot {
		var s deliveryRollbackSnapshot
		withOwner(func(conn *pgx.Conn) {
			err := conn.QueryRow(ctx, `SELECT
    (SELECT max(version_id) FROM goose_db_version WHERE is_applied),
    p.generation::text,p.leased,p.pending,
    EXISTS (SELECT FROM pg_attribute WHERE attrelid='kaname.delivery_protocol'::regclass
            AND attname='response_review_pending' AND NOT attisdropped),
    to_regclass('kaname.operations_pending_response_review') IS NOT NULL,
    EXISTS (SELECT FROM pg_trigger WHERE tgrelid='kaname.token_signing_keys'::regclass
            AND tgname='signing_retirement_observation' AND tgenabled='O'),
    EXISTS (SELECT FROM pg_attribute WHERE attrelid='kaname.users'::regclass
            AND attname='recovery_address_generation' AND NOT attisdropped),
    EXISTS (SELECT FROM pg_trigger WHERE tgrelid='kaname.users'::regclass
            AND tgname='change_recovery_address_generation' AND tgenabled='O'),
    (SELECT count(*) FROM pg_trigger WHERE tgfoid=to_regprocedure('kaname.guard_delivery_fence_v1()') AND tgenabled='O'),
    to_regclass('kaname.audit_outbox') IS NOT NULL,
    to_regclass('kaname.invite_mail_outbox') IS NOT NULL,
    to_regclass('kaname.recovery_dispatch') IS NOT NULL
    FROM kaname.delivery_protocol AS p WHERE singleton`).Scan(&s.version, &s.generation, &s.leased, &s.pending,
				&s.reviewColumn, &s.reviewIndex, &s.retirementGuard, &s.addressColumn, &s.addressTrigger,
				&s.fenceTriggers, &s.auditOutbox, &s.mailOutbox, &s.recoveryQueue)
			require.NoError(t, err)
		})
		return s
	}

	// Exercise a true one-step rollback at the signing guard's own head
	// before checking the full range from the current release.
	const signingHead = "20261227040000"
	require.NoError(t, cli("up", "--target", signingHead))
	exec("UPDATE kaname.delivery_protocol SET leased=true,pending=false WHERE singleton")
	initial := snapshot()
	require.EqualValues(t, 20261227040000, initial.version)
	require.True(t, initial.retirementGuard)
	require.True(t, initial.reviewColumn && initial.reviewIndex)
	require.True(t, initial.addressColumn && initial.addressTrigger && initial.leased && !initial.pending)
	require.Equal(t, 3, initial.fenceTriggers)
	t.Run("unblock-authority-barrier-skips-unrelated-step", func(t *testing.T) {
		withOwner(func(conn *pgx.Conn) {
			tx, err := conn.Begin(ctx)
			require.NoError(t, err)
			defer tx.Rollback(context.Background())
			_, err = tx.Exec(ctx, "SELECT pg_advisory_xact_lock(1262569283,0)")
			require.NoError(t, err)
			require.NoError(t, cli("down"))
		})
	})
	keysOnly := initial
	keysOnly.version = 20261227030000
	keysOnly.retirementGuard = false
	require.Equal(t, keysOnly, snapshot())
	require.NoError(t, cli("down"))
	reviewOnly := keysOnly
	reviewOnly.version = 20261227020000
	reviewOnly.reviewColumn, reviewOnly.reviewIndex = false, false
	require.Equal(t, reviewOnly, snapshot())
	require.NoError(t, cli("down"))
	addressOnly := reviewOnly
	addressOnly.version = deliveryFenceVersion
	addressOnly.addressColumn, addressOnly.addressTrigger = false, false
	require.Equal(t, addressOnly, snapshot(), "plain Down takes only one step without removing the fence")
	require.NoError(t, cli("up", "--target", signingHead))
	require.Equal(t, initial, snapshot())
	dropFence := func(extra ...string) error {
		return cli(append([]string{"down", "--target", "20261227000000"}, extra...)...)
	}
	const confirmed = "--confirm-delivery-workers-stopped"
	const beforeProtocol = "20261226210000"
	rollbackRange := func() error { return cli("down", "--target", beforeProtocol, confirmed) }
	require.EqualValues(t, 1, exec(`INSERT INTO kaname.operations
    (id,description,done,response_type,response_data,secret_response_state,secret_response_id,
     secret_response_type,secret_response_at,secret_response_hash)
    VALUES ('rollback-review','synthetic response',true,'test.review',''::bytea,1,
            'rollback-review','test.review',now(),pg_catalog.sha256(''::bytea))`))
	// Compare ledger row identities, exact stored state and catalog definitions
	// across a failed rollback without ever printing the contents of responses.
	reviewSnapshot := func() string {
		t.Helper()
		var digest string
		withOwner(func(conn *pgx.Conn) {
			require.NoError(t, conn.QueryRow(ctx, `SELECT encode(pg_catalog.sha256(convert_to(jsonb_build_array(
    (SELECT jsonb_agg(to_jsonb(v) ORDER BY v.id) FROM goose_db_version v),
    (SELECT to_jsonb(o) FROM kaname.operations o WHERE id='rollback-review'),
    (SELECT to_jsonb(p) FROM kaname.delivery_protocol p),
    (SELECT jsonb_agg(to_jsonb(k) ORDER BY kid) FROM kaname.token_signing_keys k),
    (SELECT pg_get_functiondef('kaname.guard_signing_retirement_v1()'::regprocedure)),
    (SELECT pg_get_functiondef('kaname._authority_user_unblock_effect_reserve_v1(uuid,text,text)'::regprocedure)),
    (SELECT pg_get_functiondef('kaname._authority_user_unblock_enrollment_storage_v1()'::regprocedure)),
    (SELECT pg_get_functiondef('kaname.authority_binding_epoch_changed()'::regprocedure)),
    (SELECT to_regclass('kaname_reconcile.binding_verification_delta')::oid),
    (SELECT to_regprocedure('kaname.authority_binding_local_epoch_lock_v3(text[],jsonb,bigint,uuid,integer,integer)')::oid),
    (SELECT to_regprocedure('kaname.authority_binding_stage_rebase_publication_v2(text,text[],jsonb,bigint,uuid,integer,integer)')::oid),
    (SELECT jsonb_agg(jsonb_build_array(pg_get_triggerdef(t.oid),t.tgenabled) ORDER BY t.oid)
        FROM pg_trigger t WHERE t.tgrelid='kaname.token_signing_keys'::regclass),
    (SELECT jsonb_agg(to_jsonb(a) ORDER BY a.attnum) FROM pg_attribute a
        WHERE a.attrelid='kaname.token_signing_keys'::regclass AND NOT a.attisdropped),
    (SELECT jsonb_agg(to_jsonb(a) ORDER BY a.attnum) FROM pg_attribute a
        WHERE a.attrelid='kaname.operations'::regclass AND NOT a.attisdropped),
    (SELECT jsonb_agg(pg_get_indexdef(i.indexrelid) ORDER BY i.indexrelid) FROM pg_index i
        WHERE i.indrelid='kaname.operations'::regclass),
    (SELECT jsonb_agg(pg_get_constraintdef(c.oid) ORDER BY c.oid) FROM pg_constraint c
        WHERE c.conrelid='kaname.operations'::regclass),
    (SELECT jsonb_agg(pg_get_triggerdef(t.oid) ORDER BY t.oid) FROM pg_trigger t
        WHERE t.tgrelid='kaname.operations'::regclass)
    )::text, 'UTF8')), 'hex')`).Scan(&digest))
		})
		return digest
	}
	intact := reviewSnapshot()
	requireSQLState := func(err error, code string) {
		t.Helper()
		var pgErr *pgconn.PgError
		require.ErrorAs(t, err, &pgErr)
		require.Equal(t, code, pgErr.Code, "%v", err)
	}
	requireUnchanged := func(err error, state string) {
		t.Helper()
		requireSQLState(err, state)
		require.Equal(t, initial, snapshot())
		require.Equal(t, intact, reviewSnapshot())
	}

	// The oldest possible local timestamp is not an observation of COMMIT.
	// Exercise both the one-step rollback and the full transaction under the
	// same migration owner before any dependent DDL is allowed.
	require.EqualValues(t, 1, exec(`INSERT INTO kaname.token_signing_keys
    (kid,algorithm,state,public_key_pem,private_key_wrapped,created_at,not_after,retired_at)
    VALUES ('rollback-key','EdDSA','RETIRED','fixture',decode('01','hex'),
            now()-interval '10 days',now()+interval '1 day',now()-interval '2 days')`))
	plainDown := func() error { return cli("down") }
	for _, step := range []string{"unseen", "observed"} {
		if step == "observed" {
			require.EqualValues(t, 1, exec(`UPDATE kaname.token_signing_keys
    SET retirement_seen_at=now()-interval '2 days' WHERE kid='rollback-key'`))
		}
		intact = reviewSnapshot()
		for _, down := range []func() error{plainDown, rollbackRange} {
			err := down()
			require.ErrorContains(t, err, "observed signing key retirement window")
			requireUnchanged(err, "55000")
		}
	}
	withOwner(func(conn *pgx.Conn) {
		tx, err := conn.Begin(ctx)
		require.NoError(t, err)
		defer tx.Rollback(context.Background())
		_, err = tx.Exec(ctx, "LOCK TABLE kaname.token_signing_keys IN ROW EXCLUSIVE MODE")
		require.NoError(t, err)
		requireUnchanged(plainDown(), "55P03")
		requireUnchanged(rollbackRange(), "55P03")
	})
	// Build a separate historical fixture. No client has a JWT for this key.
	ageRetirement := func() {
		exec(`BEGIN;
LOCK TABLE kaname.token_signing_keys IN ACCESS EXCLUSIVE MODE;
ALTER TABLE kaname.token_signing_keys DISABLE TRIGGER signing_retirement_observation;
UPDATE kaname.token_signing_keys SET retirement_seen_at=now()-interval '3 hours' WHERE kid='rollback-key';
ALTER TABLE kaname.token_signing_keys ENABLE TRIGGER signing_retirement_observation;
COMMIT;`)
		require.True(t, snapshot().retirementGuard)
	}
	ageRetirement()
	require.NoError(t, plainDown())
	require.Equal(t, keysOnly, snapshot())
	require.NoError(t, cli("up", "--target", "20261227050000"))
	initial.version = userUnblockReservationVersion
	require.Equal(t, initial, snapshot())
	withOwner(func(conn *pgx.Conn) {
		var preserved bool
		require.NoError(t, conn.QueryRow(ctx, `SELECT state='RETIRED' AND retirement_seen_at IS NULL
            AND retirement_xid IS NULL FROM kaname.token_signing_keys WHERE kid='rollback-key'`).Scan(&preserved))
		require.True(t, preserved)
	})
	ageRetirement()
	intact = reviewSnapshot()

	checkAuthority := func(t *testing.T) {
		withOwner(func(conn *pgx.Conn) {
			tx, err := conn.Begin(ctx)
			require.NoError(t, err)
			defer tx.Rollback(context.Background())
			// The holder already entered authority and also owns a relation
			// lock needed by the group. The authority rejection must win.
			_, err = tx.Exec(ctx, `SET LOCAL idle_in_transaction_session_timeout='10s';
SELECT pg_advisory_xact_lock(1262569283,0);
LOCK TABLE kaname.operations IN ROW EXCLUSIVE MODE`)
			require.NoError(t, err)
			for _, scenario := range []struct {
				name string
				down func() error
			}{{"one-step", plainDown}, {"grouped", rollbackRange}} {
				t.Run(scenario.name, func(t *testing.T) {
					start := time.Now()
					err := scenario.down()
					require.Less(t, time.Since(start), 2*time.Second)
					var busy *pgconn.PgError
					require.ErrorAs(t, err, &busy)
					require.Equal(t, "55P03", busy.Code)
					require.Equal(t, "rollback authority protocol is busy", busy.Message)
					require.Equal(t, initial, snapshot())
					require.Equal(t, intact, reviewSnapshot())
				})
			}
		})
	}
	t.Run("unblock-authority-barrier-refuses-entire-request", checkAuthority)
	require.NoError(t, cli("up"))
	initial.version = bindingVerificationVersion
	require.Equal(t, initial, snapshot())
	intact = reviewSnapshot()
	t.Run("verification-authority-barrier-refuses-entire-request", checkAuthority)
	// An unavailable journal cannot leave either cut half-applied.
	withOwner(func(conn *pgx.Conn) {
		tx, err := conn.Begin(ctx)
		require.NoError(t, err)
		defer tx.Rollback(context.Background())
		_, err = tx.Exec(ctx, "LOCK TABLE kaname_reconcile.binding_verification_delta IN ACCESS SHARE MODE")
		require.NoError(t, err)
		requireUnchanged(plainDown(), "55P03")
	})

	withOwner(func(conn *pgx.Conn) {
		tx, err := conn.Begin(ctx)
		require.NoError(t, err)
		defer tx.Rollback(context.Background())
		_, err = tx.Exec(ctx, `SET LOCAL idle_in_transaction_session_timeout='15s';
LOCK TABLE goose_db_version IN ACCESS EXCLUSIVE MODE`)
		require.NoError(t, err)
		start := time.Now()
		requireSQLState(cli("down"), "55P03")
		requireSQLState(dropFence(confirmed), "55P03")
		require.Less(t, time.Since(start), 8*time.Second)
	})
	require.Equal(t, initial, snapshot())
	withOwner(func(conn *pgx.Conn) {
		tx, err := conn.Begin(ctx)
		require.NoError(t, err)
		defer tx.Rollback(context.Background())
		_, err = tx.Exec(ctx, "LOCK TABLE kaname.operations IN ROW EXCLUSIVE MODE")
		require.NoError(t, err)
		requireUnchanged(rollbackRange(), "55P03")
	})
	for _, queues := range [][2]string{{"audit_outbox", "invite_mail_outbox"}, {"invite_mail_outbox", "audit_outbox"}} {
		withOwner(func(conn *pgx.Conn) {
			tx, err := conn.Begin(ctx)
			require.NoError(t, err)
			defer tx.Rollback(context.Background())
			_, err = tx.Exec(ctx, "LOCK TABLE kaname."+queues[0]+" IN ROW EXCLUSIVE MODE")
			require.NoError(t, err)
			requireUnchanged(dropFence(confirmed), "55P03")
			_, err = tx.Exec(ctx, "LOCK TABLE kaname."+queues[1]+" IN ROW EXCLUSIVE MODE NOWAIT")
			require.NoError(t, err, "Down released its locks on refusal")
		})
	}
	withOwner(func(conn *pgx.Conn) {
		_, err := conn.Exec(ctx, `BEGIN;
SELECT kaname.mark_delivery_fence_generation_v1(generation,'audit') FROM kaname.delivery_protocol;
INSERT INTO kaname.audit_delivery (event_id,generation,lease_token,lease_until)
SELECT 'cli-rollback-audit',generation,gen_random_uuid(),now()+interval '1 hour' FROM kaname.delivery_protocol;
COMMIT;`)
		require.NoError(t, err)
	})
	requireUnchanged(dropFence(confirmed), "55000")
	err = rollbackRange()
	require.ErrorContains(t, err, "resolve outstanding audit attempts")
	requireUnchanged(err, "55000")
	require.EqualValues(t, 1, exec("DELETE FROM kaname.audit_delivery WHERE event_id='cli-rollback-audit'"))
	exec("INSERT INTO kaname.invite_mail_delivery (mail_id) VALUES (951)")
	requireUnchanged(dropFence(confirmed), "55000")
	require.EqualValues(t, 1, exec("DELETE FROM kaname.invite_mail_delivery WHERE mail_id=951"))
	exec(`INSERT INTO kaname.recovery_dispatch (salt,address_witness,requested_at,expires_at,available_at)
VALUES (decode(repeat('00',16),'hex'),decode(repeat('00',32),'hex'),now(),now()+interval '1 hour',now())`)
	requireUnchanged(dropFence(confirmed), "55000")
	require.EqualValues(t, 1, exec("DELETE FROM kaname.recovery_dispatch"))

	// An unexpected DDL dependency in a later step rolls all earlier steps back.
	t.Run("late-refusal-keeps-verification-and-lease", func(t *testing.T) {
		// Produce a witness through the real users transition trigger. The
		// queue key represents an in-flight generation in the same database.
		exec(`BEGIN;
SET CONSTRAINTS ALL DEFERRED;
INSERT INTO kaname.accounts (id,name,owner_user_id)
VALUES ('acc00000000000000mgr','rollback-verify','usr00000000000000mgr');
INSERT INTO kaname.users (id,external_id,email,account_id,invite_status,recovery_path_opened_at)
VALUES ('usr00000000000000mgr','rollback-verify','rollback@example.invalid','acc00000000000000mgr','ACTIVE',now());
UPDATE kaname.users SET email_verified_at=statement_timestamp() WHERE id='usr00000000000000mgr';
INSERT INTO kaname.binding_reconcile_work (binding_id,requested,lease_generation,holder,claimed_at,lease_token,lease_until)
VALUES ('rollback-verification',3,2,'rollback-worker',clock_timestamp(),gen_random_uuid(),clock_timestamp()+interval '5 minutes');
COMMIT;`)
		live := func() string {
			t.Helper()
			var image string
			withOwner(func(conn *pgx.Conn) {
				require.NoError(t, conn.QueryRow(ctx, `SELECT encode(sha256(convert_to(
    jsonb_build_array(d.xmin::text,to_jsonb(d),w.xmin::text,to_jsonb(w))::text,'UTF8')),'hex')
FROM ONLY kaname_reconcile.binding_verification_delta d CROSS JOIN ONLY kaname.binding_reconcile_work w
WHERE d.user_id='usr00000000000000mgr' AND d.account_id='acc00000000000000mgr'
  AND w.binding_id='rollback-verification' AND w.lease_generation=2 AND w.requested=3
  AND w.lease_token IS NOT NULL AND w.lease_until>clock_timestamp()`).Scan(&image))
			})
			return image
		}
		before := live()
		exec("CREATE VIEW kaname.rollback_audit_attempts AS SELECT event_id FROM kaname.audit_delivery")
		defer exec("DROP VIEW kaname.rollback_audit_attempts")
		for _, down := range []func() error{
			func() error { return cli("down", "--target", "20261226220000", confirmed) },
			rollbackRange,
		} {
			failure := down()
			var pgErr *pgconn.PgError
			require.ErrorAs(t, failure, &pgErr)
			require.Equal(t, "2BP01", pgErr.Code)
			require.Equal(t, initial, snapshot())
			require.Equal(t, intact, reviewSnapshot())
			require.Equal(t, before, live())
		}
	})

	err = dropFence()
	require.ErrorContains(t, err, confirmed)
	requireUnchanged(err, "55000")
	exec("GRANT USAGE ON SCHEMA kaname TO " + runtimeRole + "; GRANT SELECT, UPDATE ON kaname.audit_outbox TO " + runtimeRole)
	const legacyClaim = `UPDATE kaname.audit_outbox SET attempts=attempts+1 WHERE false`
	legacy, err := pgx.Connect(ctx, runtimeURL.String())
	require.NoError(t, err)
	defer legacy.Close(context.Background())
	_, err = legacy.Exec(ctx, legacyClaim)
	requireSQLState(err, "55000")
	err = dropFence(confirmed)
	require.ErrorContains(t, err, "close the other database client connections")
	requireUnchanged(err, "55000")
	_, err = legacy.Exec(ctx, legacyClaim)
	requireSQLState(err, "55000")
	require.NoError(t, legacy.Close(ctx))

	require.NoError(t, dropFence(confirmed))
	paused := snapshot()
	require.EqualValues(t, 20261227000000, paused.version)
	require.False(t, paused.addressColumn || paused.addressTrigger || paused.leased || paused.pending)
	require.Zero(t, paused.fenceTriggers)
	require.NotEqual(t, initial.generation, paused.generation)
	require.True(t, paused.auditOutbox && paused.mailOutbox && paused.recoveryQueue)
	// A standalone nextval locks the identity sequence but not the queue.
	// Without a DDL bound this can block a Down after it has locked the ledger.
	withOwner(func(conn *pgx.Conn) {
		tx, err := conn.Begin(ctx)
		require.NoError(t, err)
		defer tx.Rollback(context.Background())
		_, err = tx.Exec(ctx, `SET LOCAL idle_in_transaction_session_timeout='15s';
SELECT nextval(pg_get_serial_sequence('kaname.recovery_dispatch','id'))`)
		require.NoError(t, err)
		start := time.Now()
		requireSQLState(cli("down"), "55P03")
		require.Less(t, time.Since(start), 8*time.Second)
		require.Equal(t, paused, snapshot())
	})
	require.NoError(t, cli("up"))
	initial.generation, initial.leased = paused.generation, false
	require.Equal(t, initial, snapshot(), "reapplying the fence preserves the owner-controlled pause")
	legacy, err = pgx.Connect(ctx, runtimeURL.String())
	require.NoError(t, err)
	defer legacy.Close(context.Background())
	_, err = legacy.Exec(ctx, legacyClaim)
	requireSQLState(err, "55000")
	require.NoError(t, legacy.Close(ctx))

	// Exercise the whole dependent range through the real Goose runner. A
	// second Up must see neither holes nor stale ledger rows from the group.
	// Reinstalling the guard also discarded the previous observation. The
	// grouped rollback must still refuse this key on the paused installation.
	intact = reviewSnapshot()
	err = rollbackRange()
	require.ErrorContains(t, err, "observed signing key retirement window")
	requireUnchanged(err, "55000")
	ageRetirement()
	// Both owners selected the same plan. The first commits its entire
	// rollback before the second starts executing the captured SQL.
	stale, err := deliveryRollbackSource(migrations.FS, beforeProtocol, true)
	require.NoError(t, err)
	script, err := fs.ReadFile(stale, deliveryRollbackSteps[0].file)
	require.NoError(t, err)
	parts, ok := migrations.LocateMigrationSections(script)
	require.True(t, ok)
	require.NoError(t, rollbackRange())
	t.Run("stale-plan-detects-history-before-missing-table", func(t *testing.T) {
		withOwner(func(conn *pgx.Conn) {
			history := func() string {
				var ledger string
				require.NoError(t, conn.QueryRow(ctx, `SELECT jsonb_agg(to_jsonb(v) ORDER BY id)::text
                    FROM goose_db_version v WHERE to_regclass('kaname.audit_delivery') IS NULL`).Scan(&ledger))
				return ledger
			}
			before := history()
			tx, err := conn.Begin(ctx)
			require.NoError(t, err)
			defer tx.Rollback(context.Background())
			_, err = tx.Exec(ctx, string(script[parts.DownBody:]))
			var pgErr *pgconn.PgError
			require.ErrorAs(t, err, &pgErr)
			require.Equal(t, "55000", pgErr.Code)
			require.Contains(t, pgErr.Message, "expected migration history")
			require.NoError(t, tx.Rollback(ctx))
			require.Equal(t, before, history())
		})
	})
	withOwner(func(conn *pgx.Conn) {
		var consistent bool
		require.NoError(t, conn.QueryRow(ctx, `SELECT
    (SELECT max(version_id) FROM goose_db_version WHERE is_applied)=20261226210000
    AND NOT EXISTS (SELECT FROM goose_db_version WHERE version_id>20261226210000)
    AND to_regclass('kaname.delivery_protocol') IS NULL
    AND to_regclass('kaname.audit_delivery') IS NULL
    AND to_regclass('kaname.invite_mail_delivery') IS NULL
    AND to_regclass('kaname.recovery_dispatch') IS NULL
    AND to_regclass('kaname.operations_pending_response_review') IS NULL
    AND to_regprocedure('kaname.guard_signing_retirement_v1()') IS NULL
    AND EXISTS (SELECT FROM kaname.token_signing_keys WHERE kid='rollback-key' AND state='RETIRED')
    AND EXISTS (SELECT FROM kaname.operations WHERE id='rollback-review' AND response_data=''::bytea)
    AND to_regclass('kaname.audit_outbox') IS NOT NULL
    AND to_regclass('kaname.invite_mail_outbox') IS NOT NULL`).Scan(&consistent))
		require.True(t, consistent, "the original outboxes and cleaned response must survive all steps")
	})
	require.NoError(t, cli("up"))
	restored := snapshot()
	require.NotEqual(t, paused.generation, restored.generation)
	require.Equal(t, initial.version, restored.version)
	require.True(t, restored.addressColumn && restored.addressTrigger && restored.recoveryQueue)
	require.Equal(t, initial.fenceTriggers, restored.fenceTriggers)
	require.True(t, restored.reviewColumn && restored.reviewIndex && restored.retirementGuard)
	withOwner(func(conn *pgx.Conn) {
		var awaitingReview bool
		require.NoError(t, conn.QueryRow(ctx, `SELECT p.response_review_pending
    AND EXISTS (SELECT FROM kaname.token_signing_keys WHERE kid='rollback-key' AND state='RETIRED'
                AND retirement_seen_at IS NULL AND retirement_xid IS NULL)
    AND o.response_data=''::bytea AND o.secret_response_state IS NULL AND o.secret_response_id IS NULL
    AND o.secret_response_type IS NULL AND o.secret_response_at IS NULL AND o.secret_response_hash IS NULL
    FROM kaname.operations o CROSS JOIN kaname.delivery_protocol p
    WHERE o.id='rollback-review' AND p.singleton`).Scan(&awaitingReview))
		require.True(t, awaitingReview)
	})
}
