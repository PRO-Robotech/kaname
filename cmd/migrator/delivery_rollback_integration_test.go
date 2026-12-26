// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"fmt"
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
    EXISTS (SELECT FROM pg_attribute WHERE attrelid='kaname.users'::regclass
            AND attname='recovery_address_generation' AND NOT attisdropped),
    EXISTS (SELECT FROM pg_trigger WHERE tgrelid='kaname.users'::regclass
            AND tgname='change_recovery_address_generation' AND tgenabled='O'),
    (SELECT count(*) FROM pg_trigger WHERE tgfoid=to_regprocedure('kaname.guard_delivery_fence_v1()') AND tgenabled='O'),
    to_regclass('kaname.audit_outbox') IS NOT NULL,
    to_regclass('kaname.invite_mail_outbox') IS NOT NULL,
    to_regclass('kaname.recovery_dispatch') IS NOT NULL
    FROM kaname.delivery_protocol AS p WHERE singleton`).Scan(&s.version, &s.generation, &s.leased, &s.pending,
				&s.addressColumn, &s.addressTrigger, &s.fenceTriggers, &s.auditOutbox, &s.mailOutbox, &s.recoveryQueue)
			require.NoError(t, err)
		})
		return s
	}

	require.NoError(t, cli("up"))
	exec("UPDATE kaname.delivery_protocol SET leased=true,pending=false WHERE singleton")
	initial := snapshot()
	require.EqualValues(t, 20261227020000, initial.version)
	require.True(t, initial.addressColumn && initial.addressTrigger && initial.leased && !initial.pending)
	require.Equal(t, 3, initial.fenceTriggers)
	require.NoError(t, cli("down"))
	addressOnly := initial
	addressOnly.version = deliveryFenceVersion
	addressOnly.addressColumn, addressOnly.addressTrigger = false, false
	require.Equal(t, addressOnly, snapshot(), "plain Down takes only one step without removing the fence")
	require.NoError(t, cli("up"))
	require.Equal(t, initial, snapshot())
	dropFence := func(extra ...string) error {
		return cli(append([]string{"down", "--target", "20261227000000"}, extra...)...)
	}
	const confirmed = "--confirm-delivery-workers-stopped"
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
	}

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
	require.EqualValues(t, 1, exec("DELETE FROM kaname.audit_delivery WHERE event_id='cli-rollback-audit'"))
	exec("INSERT INTO kaname.invite_mail_delivery (mail_id) VALUES (951)")
	requireUnchanged(dropFence(confirmed), "55000")
	require.EqualValues(t, 1, exec("DELETE FROM kaname.invite_mail_delivery WHERE mail_id=951"))
	exec(`INSERT INTO kaname.recovery_dispatch (salt,address_witness,requested_at,expires_at,available_at)
VALUES (decode(repeat('00',16),'hex'),decode(repeat('00',32),'hex'),now(),now()+interval '1 hour',now())`)
	requireUnchanged(dropFence(confirmed), "55000")
	require.EqualValues(t, 1, exec("DELETE FROM kaname.recovery_dispatch"))

	// An unexpected DDL dependency in a later step rolls all earlier steps back.
	exec("CREATE VIEW kaname.rollback_audit_attempts AS SELECT event_id FROM kaname.audit_delivery")
	requireUnchanged(cli("down", "--target", "20261226220000", confirmed), "2BP01")
	exec("DROP VIEW kaname.rollback_audit_attempts")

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

	// Exercise all six dependent steps through the real Goose runner. A
	// second Up must see neither holes nor stale ledger rows from the group.
	const beforeProtocol = "20261226210000"
	require.NoError(t, cli("down", "--target", beforeProtocol, confirmed))
	withOwner(func(conn *pgx.Conn) {
		var consistent bool
		require.NoError(t, conn.QueryRow(ctx, `SELECT
    (SELECT max(version_id) FROM goose_db_version WHERE is_applied)=20261226210000
    AND NOT EXISTS (SELECT FROM goose_db_version WHERE version_id>20261226210000)
    AND to_regclass('kaname.delivery_protocol') IS NULL
    AND to_regclass('kaname.audit_delivery') IS NULL
    AND to_regclass('kaname.invite_mail_delivery') IS NULL
    AND to_regclass('kaname.recovery_dispatch') IS NULL
    AND to_regclass('kaname.audit_outbox') IS NOT NULL
    AND to_regclass('kaname.invite_mail_outbox') IS NOT NULL`).Scan(&consistent))
		require.True(t, consistent, "the original outboxes must survive all six steps")
	})
	require.NoError(t, cli("up"))
	restored := snapshot()
	require.NotEqual(t, paused.generation, restored.generation)
	require.Equal(t, initial.version, restored.version)
	require.True(t, restored.addressColumn && restored.addressTrigger && restored.recoveryQueue)
	require.Equal(t, initial.fenceTriggers, restored.fenceTriggers)
}
