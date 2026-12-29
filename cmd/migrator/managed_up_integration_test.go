// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"database/sql"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net/url"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/pressly/goose/v3"
	"github.com/stretchr/testify/require"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/modules/postgres"

	"github.com/PRO-Robotech/corelib/migratorcli"
	"github.com/PRO-Robotech/kaname/internal/migrations"
)

var managedUpFixture = fstest.MapFS{
	"00001_managed_probe.sql": {Data: []byte(`-- +goose Up
-- +goose StatementBegin
DO $$
BEGIN
	IF pg_catalog.pg_current_xact_id_if_assigned() IS NOT NULL OR EXISTS (
		SELECT FROM pg_catalog.pg_locks WHERE pid=pg_catalog.pg_backend_pid() AND locktype='advisory'
	) THEN
		RAISE EXCEPTION 'the migration requires an initially clean transaction';
	END IF;
END
$$;
-- +goose StatementEnd
CREATE TABLE managed_up_probe AS SELECT pg_backend_pid() pid,
	pg_catalog.current_setting('kaname.operation_attachment') AS binding, 1 AS version;
-- +goose Down
DROP TABLE managed_up_probe;
`)},
	"00002_managed_probe_again.sql": {Data: []byte(`-- +goose Up
INSERT INTO managed_up_probe SELECT pg_backend_pid(),pg_catalog.current_setting('kaname.operation_attachment'),2;
-- +goose Down
DELETE FROM managed_up_probe WHERE version=2;
`)},
}

func managedUpTestConn(t *testing.T, dsn string) *pgx.Conn {
	t.Helper()
	conn, err := pgx.Connect(t.Context(), dsn)
	if err != nil {
		t.Fatal("cannot connect to isolated PostgreSQL")
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = conn.Close(ctx)
	})
	return conn
}

func managedUpTestParent(t *testing.T, dsn string, reserved bool) (*pgx.Conn, managedUpTicket) {
	t.Helper()
	parent := managedUpTestConn(t, dsn)
	ticket := managedUpTicket{Reserved: reserved, Challenge: 0x257a1953fedcba98, Binding: strings.Repeat("a", 64)}
	require.NoError(t, parent.QueryRow(t.Context(), `SELECT pg_catalog.pg_backend_pid(),d.oid,r.oid,
		(extract(epoch FROM pg_catalog.pg_postmaster_start_time()) * 1000000)::bigint,
		pg_catalog.host(pg_catalog.inet_server_addr()),pg_catalog.inet_server_port()
		FROM pg_catalog.pg_database d CROSS JOIN pg_catalog.pg_roles r
		WHERE d.datname=pg_catalog.current_database() AND r.rolname=session_user`).Scan(
		&ticket.ParentPID, &ticket.DatabaseOID, &ticket.RoleOID, &ticket.PostmasterMicros, &ticket.Host, &ticket.Port))
	managedUpTestExec(t, parent, `SELECT pg_catalog.pg_advisory_lock($1::integer,$2::integer)`, managedUpLockNamespace, managedUpInitLock)
	managedUpTestExec(t, parent, `SELECT pg_catalog.pg_advisory_lock($1::bigint)`, ticket.Challenge)
	if reserved {
		managedUpTestExec(t, parent, `CREATE SCHEMA kaname_bootstrap;
			CREATE TABLE kaname_bootstrap.creation AS SELECT true AS singleton, 'started'::text AS phase,
				'fixture'::text AS initializer,d.oid AS database_oid,r.oid AS owner_oid,
				20261228044326::bigint AS target_version,NULL::text AS migration_ledger
			FROM pg_catalog.pg_database d CROSS JOIN pg_catalog.pg_roles r
			WHERE d.datname=current_database() AND r.rolname=session_user`)
		managedUpTestExec(t, parent, `SELECT pg_catalog.pg_advisory_lock_shared($1::integer,$2::integer)`, managedUpLockNamespace, managedUpAuthorityLock)
	}
	// Use the launcher's downgrade order.
	managedUpTestExec(t, parent, `SELECT pg_catalog.pg_advisory_lock_shared($1::integer,$2::integer)`, managedUpLockNamespace, managedUpInitLock)
	managedUpTestExec(t, parent, `SELECT pg_catalog.pg_advisory_unlock($1::integer,$2::integer)`, managedUpLockNamespace, managedUpInitLock)
	return parent, ticket
}

func managedUpTestExec(t *testing.T, conn *pgx.Conn, query string, args ...any) {
	t.Helper()
	_, err := conn.Exec(t.Context(), query, args...)
	require.NoError(t, err)
}

func managedUpTestRun(t *testing.T, dsn string, ticket managedUpTicket, source fs.FS) error {
	t.Helper()
	clearAddressEnv(t)
	_, _, err := runCommandFS(t, source, []string{"up", "--dsn", dsn}, map[string]string{
		managedUpEnv: marshalManagedUpTicket(t, ticket),
	})
	return err
}

func managedUpTestNoWrites(t *testing.T, observer *pgx.Conn) {
	t.Helper()
	var absent bool
	require.NoError(t, observer.QueryRow(t.Context(), `SELECT to_regclass('goose_db_version') IS NULL
		AND to_regclass('managed_up_probe') IS NULL`).Scan(&absent))
	require.True(t, absent, "a rejected handoff created the migration ledger or schema")
}

func startManagedUpPostgreSQL(t *testing.T) string {
	t.Helper()
	if testing.Short() {
		t.Skip("integration: PostgreSQL")
	}
	container, err := postgres.Run(t.Context(), "postgres:16",
		postgres.WithDatabase("managed_up_admin"),
		postgres.WithUsername("managed_up_tester"),
		postgres.WithPassword("managed_up_fixture"),
		postgres.BasicWaitStrategies(),
		testcontainers.WithCmd("postgres", "-c", "fsync=on"),
	)
	testcontainers.CleanupContainer(t, container)
	require.NoError(t, err)
	baseDSN, err := container.ConnectionString(t.Context(), "sslmode=disable")
	require.NoError(t, err)
	return baseDSN
}

func TestManagedUpPostgreSQL(t *testing.T) {
	baseDSN := startManagedUpPostgreSQL(t)
	var next int
	newDB := func(t *testing.T) string {
		t.Helper()
		next++
		name := fmt.Sprintf("managed_up_%d", next)
		admin := managedUpTestConn(t, baseDSN)
		managedUpTestExec(t, admin, "CREATE DATABASE "+pgx.Identifier{name}.Sanitize())
		dsn, err := url.Parse(baseDSN)
		if err != nil {
			t.Fatal("invalid isolated PostgreSQL fixture address")
		}
		dsn.Path = "/" + name
		return dsn.String()
	}
	t.Run("handoff", func(t *testing.T) { testManagedUpHandoff(t, newDB) })
	t.Run("session loss", func(t *testing.T) { testManagedUpSessionLoss(t, newDB) })
	t.Run("cancel command before driver begin", func(t *testing.T) {
		dsn := newDB(t)
		_, ticket := managedUpTestParent(t, dsn, true)
		command, cancel := context.WithCancel(t.Context())
		defer cancel()
		db, err := openManagedUpDB(command, dsn, ticket, migratorcli.NewNoticeRelay(serviceName, io.Discard))
		require.NoError(t, err)
		defer db.Close()
		conn, err := db.Conn(t.Context())
		require.NoError(t, err)
		defer conn.Close()
		require.NoError(t, conn.Raw(func(driver any) error {
			managed := driver.(*managedUpConn)
			tx, err := managed.Begin()
			if err != nil {
				return err
			}
			if err := tx.Rollback(); err != nil {
				return err
			}
			cancel()
			tx, err = managed.Begin()
			if tx != nil {
				_ = tx.Rollback()
			}
			require.Nil(t, tx)
			require.ErrorIs(t, err, context.Canceled)
			return nil
		}))
	})
	t.Run("real migration chain and installed origin", func(t *testing.T) {
		dsn := newDB(t)
		parent, ticket := managedUpTestParent(t, dsn, false)
		err := managedUpTestRun(t, dsn, ticket, migrations.FS)
		require.NoError(t, err)
		require.NoError(t, parent.QueryRow(t.Context(), managedUpLedgerQuery).Scan(&ticket.Ledger))
		require.NoError(t, managedUpTestRun(t, dsn, ticket, migrations.FS))
		ticket.Binding = strings.Repeat("b", 64)
		require.ErrorIs(t, managedUpTestRun(t, dsn, ticket, migrations.FS), errManagedUpOrigin)
		var stamp string
		require.NoError(t, parent.QueryRow(t.Context(), managedUpLedgerQuery).Scan(&stamp))
		require.Equal(t, ticket.Ledger, stamp)
	})
}

func testManagedUpHandoff(t *testing.T, newDB func(*testing.T) string) {
	t.Run("same backend across Goose, binding and reserved locks", func(t *testing.T) {
		dsn := newDB(t)
		parent, ticket := managedUpTestParent(t, dsn, true)
		require.NoError(t, managedUpTestRun(t, dsn, ticket, managedUpFixture))
		var backends, rows int
		var binding bool
		require.NoError(t, parent.QueryRow(t.Context(), `SELECT count(DISTINCT pid),count(*),bool_and(binding=$1)
			FROM managed_up_probe`, ticket.Binding).Scan(&backends, &rows, &binding))
		require.Equal(t, 1, backends)
		require.Equal(t, 2, rows)
		require.True(t, binding)
		var recorded bool
		require.NoError(t, parent.QueryRow(t.Context(), "SELECT migration_ledger=("+managedUpLedgerQuery+") FROM ONLY kaname_bootstrap.creation").Scan(&recorded))
		require.True(t, recorded)

		waiter := managedUpTestConn(t, dsn)
		var acquired bool
		require.NoError(t, waiter.QueryRow(t.Context(), `SELECT pg_catalog.pg_try_advisory_lock($1::integer,$2::integer)`,
			managedUpLockNamespace, managedUpInitLock).Scan(&acquired))
		require.False(t, acquired, "parent must still exclude another initializer after child exits")

		// Close can return before PostgreSQL releases the parent's session lock.
		// Wait for INIT in autocommit so this probe releases it before the next try.
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		require.NoError(t, parent.Close(ctx))
		_, err := waiter.Exec(ctx, `SELECT pg_catalog.pg_advisory_xact_lock($1::integer,$2::integer)`,
			managedUpLockNamespace, managedUpInitLock)
		require.NoError(t, err, "INIT must be released after the parent connection closes")
		require.NoError(t, waiter.QueryRow(ctx, `SELECT pg_catalog.pg_try_advisory_lock($1::integer,$2::integer)`,
			managedUpLockNamespace, managedUpInitLock).Scan(&acquired))
		require.True(t, acquired, "another initializer must acquire INIT after the parent exits")
	})

	t.Run("a foreign prefix cannot be checkpointed by the next managed commit", func(t *testing.T) {
		dsn := newDB(t)
		parent, ticket := managedUpTestParent(t, dsn, true)
		require.NoError(t, managedUpTestRun(t, dsn, ticket, managedUpFixture))
		var previous string
		require.NoError(t, parent.QueryRow(t.Context(), "SELECT migration_ledger FROM ONLY kaname_bootstrap.creation").Scan(&previous))
		managedUpTestExec(t, parent, "INSERT INTO public.goose_db_version(version_id,is_applied) VALUES (1,true)")
		require.NoError(t, parent.QueryRow(t.Context(), managedUpLedgerQuery).Scan(&ticket.Ledger))
		require.NotEqual(t, previous, ticket.Ledger)
		db := openManagedUpTestDB(t, dsn, ticket)
		tx, err := db.BeginTx(t.Context(), nil)
		require.NoError(t, err)
		defer tx.Rollback()
		_, err = tx.ExecContext(t.Context(), "CREATE TABLE must_rollback (k integer); INSERT INTO public.goose_db_version(version_id,is_applied) VALUES (3,true)")
		require.NoError(t, err)
		require.ErrorIs(t, tx.Commit(), errManagedUpLedger)
		var unchanged bool
		require.NoError(t, parent.QueryRow(t.Context(), "SELECT migration_ledger=$1 AND ("+managedUpLedgerQuery+")=$2 AND to_regclass('must_rollback') IS NULL FROM ONLY kaname_bootstrap.creation", previous, ticket.Ledger).Scan(&unchanged))
		require.True(t, unchanged)
	})

	t.Run("wrong database", func(t *testing.T) {
		dsn, otherDSN := newDB(t), newDB(t)
		parent, ticket := managedUpTestParent(t, dsn, false)
		observer := managedUpTestConn(t, otherDSN)
		require.ErrorIs(t, managedUpTestRun(t, otherDSN, ticket, managedUpFixture), errManagedUpTarget)
		managedUpTestNoWrites(t, parent)
		managedUpTestNoWrites(t, observer)
	})

	t.Run("wrong backend and advisory key space", func(t *testing.T) {
		dsn := newDB(t)
		parent, ticket := managedUpTestParent(t, dsn, true)
		observer := managedUpTestConn(t, dsn)
		ticket.ParentPID = int32(observer.PgConn().PID())
		require.ErrorIs(t, managedUpTestRun(t, dsn, ticket, managedUpFixture), errManagedUpOwner)
		managedUpTestNoWrites(t, parent)

		ticket.ParentPID = int32(parent.PgConn().PID())
		managedUpTestExec(t, parent, `SELECT pg_catalog.pg_advisory_unlock($1::bigint)`, ticket.Challenge)
		managedUpTestExec(t, parent, `SELECT pg_catalog.pg_advisory_lock($1::integer,$2::integer)`, int32(ticket.Challenge>>32), int32(ticket.Challenge))
		require.ErrorIs(t, managedUpTestRun(t, dsn, ticket, managedUpFixture), errManagedUpOwner)
		managedUpTestNoWrites(t, parent)
	})

	t.Run("exclusive initialization has not downgraded", func(t *testing.T) {
		dsn := newDB(t)
		parent, ticket := managedUpTestParent(t, dsn, false)
		managedUpTestExec(t, parent, `SELECT pg_catalog.pg_advisory_lock($1::integer,$2::integer)`, managedUpLockNamespace, managedUpInitLock)
		require.ErrorIs(t, managedUpTestRun(t, dsn, ticket, managedUpFixture), errManagedUpBarrier)
		managedUpTestNoWrites(t, parent)
		managedUpTestExec(t, parent, `SELECT pg_catalog.pg_advisory_unlock($1::integer,$2::integer)`, managedUpLockNamespace, managedUpInitLock)
		require.NoError(t, managedUpTestRun(t, dsn, ticket, managedUpFixture))
	})

	t.Run("ledger stamp, foreign version and allowed missing version", func(t *testing.T) {
		dsn := newDB(t)
		parent, ticket := managedUpTestParent(t, dsn, false)
		ticket.Ledger = strings.Repeat("b", 64)
		require.ErrorIs(t, managedUpTestRun(t, dsn, ticket, managedUpFixture), errManagedUpLedger)
		managedUpTestNoWrites(t, parent)

		managedUpTestExec(t, parent, `CREATE TABLE goose_db_version (
			id integer GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
			version_id bigint NOT NULL, is_applied boolean NOT NULL, tstamp timestamp NOT NULL DEFAULT now());
			INSERT INTO goose_db_version(version_id,is_applied) VALUES (0,true),(2,true),(77,true)`)
		require.ErrorIs(t, managedUpTestRun(t, dsn, ticket, managedUpFixture), errManagedUpLedger)
		require.NoError(t, parent.QueryRow(t.Context(), managedUpLedgerQuery).Scan(&ticket.Ledger))
		require.ErrorIs(t, managedUpTestRun(t, dsn, ticket, managedUpFixture), errManagedUpVersion)
		var absent bool
		require.NoError(t, parent.QueryRow(t.Context(), `SELECT to_regclass('managed_up_probe') IS NULL`).Scan(&absent))
		require.True(t, absent)

		managedUpTestExec(t, parent, `INSERT INTO goose_db_version(version_id,is_applied) VALUES (77,false)`)
		require.NoError(t, parent.QueryRow(t.Context(), managedUpLedgerQuery).Scan(&ticket.Ledger))
		require.NoError(t, managedUpTestRun(t, dsn, ticket, managedUpFixture))
		var applied bool
		require.NoError(t, parent.QueryRow(t.Context(), `SELECT EXISTS (SELECT FROM goose_db_version WHERE version_id=1 AND is_applied)`).Scan(&applied))
		require.True(t, applied)
	})

	t.Run("legacy inactive rows prevent Goose from skipping a required reapply", func(t *testing.T) {
		dsn := newDB(t)
		parent, ticket := managedUpTestParent(t, dsn, false)
		require.NoError(t, managedUpTestRun(t, dsn, ticket, managedUpFixture))
		standalone, err := sql.Open("pgx", dsn)
		require.NoError(t, err)
		t.Cleanup(func() { _ = standalone.Close() })
		require.NoError(t, goose.DownContext(t.Context(), standalone, defaultMigrationsDir))
		// Actual Goose Down deletes version 2. A legacy append-only history
		// instead leaves a later false row, which Up mistakenly treats as applied.
		managedUpTestExec(t, parent, `INSERT INTO goose_db_version(version_id,is_applied) VALUES (2,true),(2,false)`)
		require.NoError(t, parent.QueryRow(t.Context(), managedUpLedgerQuery).Scan(&ticket.Ledger))
		extended := maps.Clone(managedUpFixture)
		extended["00003_probe.sql"] = &fstest.MapFile{Data: []byte(`-- +goose Up
CREATE TABLE managed_up_third(id int);
-- +goose Down
DROP TABLE managed_up_third;
`)}
		require.ErrorIs(t, managedUpTestRun(t, dsn, ticket, extended), errManagedUpLedgerHistory)
		var thirdAbsent bool
		var stamp string
		require.NoError(t, parent.QueryRow(t.Context(), "SELECT pg_catalog.to_regclass('managed_up_third') IS NULL,("+managedUpLedgerQuery+")").Scan(&thirdAbsent, &stamp))
		require.True(t, thirdAbsent)
		require.Equal(t, ticket.Ledger, stamp)

		managedUpTestExec(t, parent, `DELETE FROM goose_db_version WHERE version_id=2`)
		require.NoError(t, parent.QueryRow(t.Context(), managedUpLedgerQuery).Scan(&ticket.Ledger))
		require.NoError(t, managedUpTestRun(t, dsn, ticket, extended))
		var secondApplied, thirdExists bool
		require.NoError(t, parent.QueryRow(t.Context(), `SELECT EXISTS (SELECT FROM managed_up_probe WHERE version=2),
			pg_catalog.to_regclass('managed_up_third') IS NOT NULL`).Scan(&secondApplied, &thirdExists))
		require.True(t, secondApplied && thirdExists)
	})

	t.Run("inherited ledger rows cannot participate in a managed plan", func(t *testing.T) {
		dsn := newDB(t)
		parent, ticket := managedUpTestParent(t, dsn, false)
		managedUpTestExec(t, parent, `CREATE TABLE goose_db_version (
			id integer GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
			version_id bigint NOT NULL, is_applied boolean NOT NULL, tstamp timestamp NOT NULL DEFAULT now());
			INSERT INTO goose_db_version(version_id,is_applied) VALUES (0,true);
			CREATE TABLE inherited_versions () INHERITS (goose_db_version);
			INSERT INTO inherited_versions (id,version_id,is_applied) VALUES (77,2,true)`)
		require.NoError(t, parent.QueryRow(t.Context(), managedUpLedgerQuery).Scan(&ticket.Ledger))
		require.ErrorIs(t, managedUpTestRun(t, dsn, ticket, managedUpFixture), errManagedUpLedgerRelation)
		var absent bool
		require.NoError(t, parent.QueryRow(t.Context(), `SELECT pg_catalog.to_regclass('managed_up_probe') IS NULL`).Scan(&absent))
		require.True(t, absent)
	})

	t.Run("nontransactional plan cannot create ledger", func(t *testing.T) {
		dsn := newDB(t)
		parent, ticket := managedUpTestParent(t, dsn, false)
		source := fstest.MapFS{"00001_no_transaction.sql": {Data: []byte(`-- +goose no transaction
-- +goose Up
CREATE TABLE managed_up_probe (id int);
-- +goose Down
SELECT 1;
`)}}
		require.ErrorContains(t, managedUpTestRun(t, dsn, ticket, source), "requires transactional SQL")
		managedUpTestNoWrites(t, parent)
	})
}

func openManagedUpTestDB(t *testing.T, dsn string, ticket managedUpTicket) *sql.DB {
	t.Helper()
	db, err := openManagedUpDB(t.Context(), dsn, ticket, migratorcli.NewNoticeRelay(serviceName, io.Discard))
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	require.NoError(t, verifyManagedUpConnection(t.Context(), db, ticket))
	return db
}

func testManagedUpSessionLoss(t *testing.T, newDB func(*testing.T) string) {
	t.Run("lost child before Goose", func(t *testing.T) {
		dsn := newDB(t)
		parent, ticket := managedUpTestParent(t, dsn, true)
		db := openManagedUpTestDB(t, dsn, ticket)
		var pid int32
		require.NoError(t, db.QueryRowContext(t.Context(), `SELECT pg_backend_pid()`).Scan(&pid))
		var terminated bool
		require.NoError(t, parent.QueryRow(t.Context(), `SELECT pg_terminate_backend($1,5000)`, pid).Scan(&terminated))
		require.True(t, terminated)
		require.NoError(t, migratorcli.SetupGoose(managedUpFixture, migratorcli.SpecPostgres))
		require.Error(t, goose.UpContext(t.Context(), db, defaultMigrationsDir, goose.WithAllowMissing()))
		require.ErrorIs(t, db.QueryRowContext(t.Context(), `SELECT pg_backend_pid()`).Scan(&pid), errManagedUpConnectionLost)
		managedUpTestNoWrites(t, parent)
	})

	t.Run("parent exits between DDL and commit", func(t *testing.T) {
		dsn := newDB(t)
		_, ticket := managedUpTestParent(t, dsn, true)
		db := openManagedUpTestDB(t, dsn, ticket)
		tx, err := db.BeginTx(t.Context(), nil)
		require.NoError(t, err)
		defer tx.Rollback()
		_, err = tx.ExecContext(t.Context(), `CREATE TABLE goose_db_version (id int);
			CREATE TABLE managed_up_probe (id int); INSERT INTO managed_up_probe VALUES (1)`)
		require.NoError(t, err)
		observer := managedUpTestConn(t, dsn)
		var terminated bool
		require.NoError(t, observer.QueryRow(t.Context(), `SELECT pg_terminate_backend($1,5000)`, ticket.ParentPID).Scan(&terminated))
		require.True(t, terminated)
		require.ErrorIs(t, tx.Commit(), errManagedUpOwner)
		managedUpTestNoWrites(t, observer)
		_, err = db.BeginTx(t.Context(), nil)
		require.ErrorIs(t, err, errManagedUpOwner)
	})

	t.Run("exclusive initializer waits for parent and child fails closed", func(t *testing.T) {
		dsn := newDB(t)
		parent, ticket := managedUpTestParent(t, dsn, false)
		db := openManagedUpTestDB(t, dsn, ticket)
		tx, err := db.BeginTx(t.Context(), nil)
		require.NoError(t, err)
		defer tx.Rollback()
		_, err = tx.ExecContext(t.Context(), `CREATE TABLE managed_up_probe (id int)`)
		require.NoError(t, err)

		waiter := managedUpTestConn(t, dsn)
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		waiterDone := make(chan error, 1)
		waiterPID := int32(waiter.PgConn().PID())
		waiterFinished := false
		go func() {
			_, err := waiter.Exec(ctx, `SELECT pg_catalog.pg_advisory_lock($1::integer,$2::integer)`,
				managedUpLockNamespace, managedUpInitLock)
			waiterDone <- err
		}()
		defer func() {
			cancel()
			if !waiterFinished {
				<-waiterDone
			}
		}()
		require.Eventually(t, func() bool {
			var waits bool
			err := parent.QueryRow(ctx, `SELECT EXISTS (SELECT FROM pg_catalog.pg_locks
				WHERE locktype='advisory' AND pid=$1::integer AND mode='ExclusiveLock' AND NOT granted)`,
				waiterPID).Scan(&waits)
			return err == nil && waits
		}, 3*time.Second, 10*time.Millisecond)
		require.ErrorIs(t, tx.Commit(), errManagedUpBarrier)
		managedUpTestNoWrites(t, parent)
		require.NoError(t, parent.Close(t.Context()))
		select {
		case err := <-waiterDone:
			waiterFinished = true
			require.NoError(t, err)
		case <-ctx.Done():
			t.Fatal("competing initializer did not acquire INIT after parent closed")
		}
	})
}
