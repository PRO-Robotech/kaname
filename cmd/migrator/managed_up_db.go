// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"sync/atomic"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"

	"github.com/PRO-Robotech/corelib/migratorcli"
)

const (
	managedUpLockNamespace = int32(0x4b414e41)
	managedUpInitLock      = int32(0x494e4954)
	managedUpAuthorityLock = int32(0x41555448)
)

var (
	errManagedUpConnectionLost = errors.New("managed migration cannot replace its PostgreSQL session")
	errManagedUpOutsideTx      = errors.New("managed migration SQL writes require a guarded transaction")
)

func openManagedUpDB(commandCtx context.Context, dsn string, ticket managedUpTicket, notices *migratorcli.NoticeRelay) (*sql.DB, error) {
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		return nil, errors.New("invalid managed migration PostgreSQL connection configuration")
	}
	cfg.OnNotice = notices.Handler()
	connector := stdlib.GetConnector(*cfg, stdlib.OptionResetSession(func(ctx context.Context, conn *pgx.Conn) error {
		_, err := conn.Exec(ctx, "RESET client_min_messages")
		if err != nil {
			return driver.ErrBadConn
		}
		return nil
	}))
	db := sql.OpenDB(&managedUpConnector{Connector: connector, ticket: ticket, commandCtx: commandCtx})
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	return db, nil
}

type managedUpConnector struct {
	driver.Connector
	commandCtx context.Context
	ticket     managedUpTicket
	used       atomic.Bool
}

func (c *managedUpConnector) Connect(ctx context.Context) (driver.Conn, error) {
	if !c.used.CompareAndSwap(false, true) {
		// database/sql retries ErrBadConn. A different backend has never
		// verified this handoff, even if the new connection uses the same DSN.
		return nil, errManagedUpConnectionLost
	}
	conn, err := c.Connector.Connect(ctx)
	if err != nil {
		return nil, errors.New("managed migration PostgreSQL connection failed")
	}
	return &managedUpConn{Conn: conn.(*stdlib.Conn), ticket: c.ticket, commandCtx: c.commandCtx}, nil
}

type managedUpConn struct {
	*stdlib.Conn
	// This connection belongs to exactly one invocation. The context passed to
	// Connect can end as soon as the driver returns the session to database/sql.
	commandCtx context.Context
	ticket     managedUpTicket
}

func (c *managedUpConn) Begin() (driver.Tx, error) {
	return c.BeginTx(c.commandCtx, driver.TxOptions{})
}

func (c *managedUpConn) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	if err := checkManagedUpParent(ctx, c.Conn.Conn(), c.ticket); err != nil {
		return nil, err
	}
	tx, err := c.Conn.BeginTx(ctx, opts)
	if err != nil {
		return nil, err
	}
	return &managedUpTx{Tx: tx, ctx: ctx, conn: c.Conn.Conn(), ticket: c.ticket}, nil
}

func (c *managedUpConn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	if c.Conn.Conn().PgConn().TxStatus() != 'T' {
		return nil, errManagedUpOutsideTx
	}
	return c.Conn.ExecContext(ctx, query, args)
}

type managedUpTx struct {
	driver.Tx
	ctx    context.Context
	conn   *pgx.Conn
	ticket managedUpTicket
}

func (tx *managedUpTx) Commit() error {
	if tx.conn.PgConn().TxStatus() != 'T' {
		return errors.Join(errManagedUpOutsideTx, tx.Rollback())
	}
	// Some migrations start by checking that this backend holds no advisory
	// locks. Acquire our shared locks after all statements, and keep them
	// through commit so another initializer cannot acquire its exclusive lock
	// between this check and commit even if the parent exits.
	if err := tryManagedUpBarrier(tx.conn.QueryRow(tx.ctx, managedUpTryBarrierSQL, managedUpBarrierArgs(tx.ticket)...)); err != nil {
		return errors.Join(err, tx.Rollback())
	}
	if err := checkManagedUpParent(tx.ctx, tx.conn, tx.ticket); err != nil {
		return errors.Join(err, tx.Rollback())
	}
	if tx.ticket.Reserved {
		if err := tx.checkpointCreation(); err != nil {
			return errors.Join(err, tx.Rollback())
		}
		if err := checkManagedUpParent(tx.ctx, tx.conn, tx.ticket); err != nil {
			return errors.Join(err, tx.Rollback())
		}
	}
	return tx.Tx.Commit()
}

// Only the initializer that reserved a new initdb can checkpoint a prefix.
// Goose inserts each version in the same transaction as its SQL. Remove
// exactly this transaction's additions to verify the *preceding* checkpoint
// before advancing it. A standalone Up cannot silently extend this chain.
func (tx *managedUpTx) checkpointCreation() error {
	if _, err := tx.conn.Exec(tx.ctx, `LOCK TABLE ONLY public.goose_db_version IN SHARE ROW EXCLUSIVE MODE NOWAIT`); err != nil {
		return err
	}
	const record = `WITH history AS MATERIALIZED (
		SELECT (` + managedUpLedgerQuery + `) AS applied,
			(` + managedUpLedgerQuery + ` WHERE xmin<>pg_catalog.pg_current_xact_id()::xid) AS previous,
			NOT EXISTS (SELECT FROM ONLY public.goose_db_version WHERE xmin<>pg_catalog.pg_current_xact_id()::xid)
				AND EXISTS (SELECT FROM ONLY public.goose_db_version WHERE version_id=0 AND is_applied) AS initial
	)
	UPDATE ONLY kaname_bootstrap.creation c SET migration_ledger=h.applied
	FROM history h
	WHERE c.singleton AND c.phase IN ('started','migrated') AND c.initializer IS NOT NULL
		AND c.database_oid=$1::oid AND c.owner_oid=$2::oid
		AND c.target_version=$3 AND pg_catalog.to_regclass('goose_db_version')='public.goose_db_version'::regclass
		AND (c.migration_ledger=h.previous OR (c.migration_ledger IS NULL AND h.initial))
	RETURNING EXISTS (SELECT FROM ONLY public.goose_db_version WHERE version_id=$3 AND is_applied
		AND xmin=pg_catalog.pg_current_xact_id()::xid)`
	var installed bool
	err := tx.conn.QueryRow(tx.ctx, record, tx.ticket.DatabaseOID, tx.ticket.RoleOID, operationExecutionVersion).Scan(&installed)
	if errors.Is(err, pgx.ErrNoRows) {
		return errManagedUpLedger
	}
	if err != nil || !installed {
		return err
	}
	// This transaction still owns the DDL and the ledger insertion. Only
	// release a migrated witness if both identities remain pinned.
	if _, err := tx.conn.Exec(tx.ctx, `LOCK TABLE ONLY kaname.authority_role_actor_login IN SHARE MODE NOWAIT`); err != nil {
		return err
	}
	tag, err := tx.conn.Exec(tx.ctx, `UPDATE ONLY kaname_bootstrap.creation AS c
		SET phase='migrated', operation_instance=p.operation_instance, operation_epoch=p.operation_epoch
		FROM ONLY kaname.delivery_protocol AS p
		WHERE c.singleton AND c.phase='started' AND c.initializer<>''
			AND c.operation_instance IS NULL AND c.operation_epoch IS NULL
			AND p.singleton AND p.response_review_pending AND p.operation_approved_epoch IS NULL
			AND p.operation_attachment=$1 AND p.operation_seal IS NULL
			AND NOT EXISTS (SELECT FROM ONLY kaname.authority_role_actor_login)
			AND NOT EXISTS (SELECT FROM pg_catalog.pg_class g CROSS JOIN LATERAL pg_catalog.aclexplode(g.relacl) a
				WHERE g.oid='public.goose_db_version'::regclass AND a.privilege_type='SELECT' AND a.grantee<>g.relowner)
			AND NOT EXISTS (SELECT FROM pg_catalog.pg_attribute x CROSS JOIN LATERAL pg_catalog.aclexplode(x.attacl) a
				WHERE x.attrelid='public.goose_db_version'::regclass AND x.attname IN ('version_id','is_applied')
					AND a.privilege_type='SELECT' AND a.grantee<>c.owner_oid)
			AND (p.operation_instance,p.operation_timeline)=(SELECT instance_id,primary_timeline FROM kaname.operation_execution_instance)
			AND kaname_reconcile._operation_bootstrap_origin_v1()`, tx.ticket.Binding)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return errManagedUpOrigin
	}
	return nil
}

const managedUpTargetSQL = `SELECT EXISTS (
	SELECT FROM pg_catalog.pg_database d CROSS JOIN pg_catalog.pg_roles r
	WHERE d.datname=pg_catalog.current_database() AND d.oid=$1::oid
	AND r.rolname=session_user AND r.oid=$2::oid
	AND r.rolcanlogin AND current_user=session_user AND pg_catalog.current_setting('role')='none'
	AND (extract(epoch FROM pg_catalog.pg_postmaster_start_time()) * 1000000)::bigint=$3::bigint
	AND pg_catalog.host(pg_catalog.inet_server_addr())=$4::text
	AND pg_catalog.inet_server_port()=$5::integer
	AND NOT pg_catalog.pg_is_in_recovery()
	AND pg_catalog.current_setting('transaction_read_only')='off'
	AND pg_catalog.current_setting('fsync')='on'
	AND pg_catalog.current_setting('synchronous_commit')<>'off'
)`

const managedUpTryBarrierSQL = `WITH barrier AS MATERIALIZED (
	SELECT pg_catalog.pg_try_advisory_xact_lock_shared($1::integer,$2::integer) AS init
)
SELECT init, CASE WHEN init AND $3::boolean
	THEN pg_catalog.pg_try_advisory_xact_lock_shared($1::integer,$4::integer)
	ELSE true END FROM barrier`

type managedUpRow interface {
	Scan(...any) error
}

func managedUpBarrierArgs(t managedUpTicket) []any {
	return []any{managedUpLockNamespace, managedUpInitLock, t.Reserved, managedUpAuthorityLock}
}

func tryManagedUpBarrier(row managedUpRow) error {
	var init, auth bool
	if err := row.Scan(&init, &auth); err != nil {
		return fmt.Errorf("verify managed migration barriers: %w", err)
	}
	if !init || !auth {
		return errManagedUpBarrier
	}
	return nil
}

// PostgreSQL encodes bigint advisory lock keys with objsubid=1 and int4
// pairs with objsubid=2. Read all three locks via the same parent PID.
const managedUpParentSQL = `WITH held AS MATERIALIZED (
	SELECT mode,objsubid,classid,objid FROM pg_catalog.pg_locks
	WHERE locktype='advisory' AND database=$1::oid AND pid=$2::integer
	AND pid<>pg_catalog.pg_backend_pid() AND granted
)
SELECT EXISTS (SELECT FROM held WHERE mode='ShareLock' AND objsubid=2 AND classid=$3::oid AND objid=$4::oid)
	AND (NOT $5::boolean OR EXISTS (
		SELECT FROM held WHERE mode='ShareLock' AND objsubid=2 AND classid=$3::oid AND objid=$6::oid
	))
	AND EXISTS (SELECT FROM held WHERE mode='ExclusiveLock' AND objsubid=1 AND classid=$7::oid AND objid=$8::oid)`

func managedUpParentArgs(t managedUpTicket) []any {
	return []any{t.DatabaseOID, t.ParentPID, uint32(managedUpLockNamespace), uint32(managedUpInitLock),
		t.Reserved, uint32(managedUpAuthorityLock), uint32(t.Challenge >> 32), uint32(t.Challenge)}
}

func verifyManagedUpConnection(ctx context.Context, db *sql.DB, ticket managedUpTicket) error {
	var same bool
	if err := db.QueryRowContext(ctx, managedUpTargetSQL, ticket.DatabaseOID, ticket.RoleOID, ticket.PostmasterMicros,
		ticket.Host, ticket.Port).Scan(&same); err != nil {
		return fmt.Errorf("verify managed migration target: %w", err)
	}
	if !same {
		return errManagedUpTarget
	}
	// In autocommit the try locks are released before the owner's locks are
	// read. Begin and Commit independently recheck the owner's handoff.
	if err := tryManagedUpBarrier(db.QueryRowContext(ctx, managedUpTryBarrierSQL, managedUpBarrierArgs(ticket)...)); err != nil {
		return err
	}
	return scanManagedUpParent(db.QueryRowContext(ctx, managedUpParentSQL, managedUpParentArgs(ticket)...))
}

func checkManagedUpParent(ctx context.Context, conn *pgx.Conn, ticket managedUpTicket) error {
	return scanManagedUpParent(conn.QueryRow(ctx, managedUpParentSQL, managedUpParentArgs(ticket)...))
}

func scanManagedUpParent(row managedUpRow) error {
	var held bool
	if err := row.Scan(&held); err != nil {
		return fmt.Errorf("verify managed migration parent: %w", err)
	}
	if !held {
		return errManagedUpOwner
	}
	return nil
}
