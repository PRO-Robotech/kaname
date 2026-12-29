// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

const managedAuthorityEnv = "KANAME_MANAGED_AUTHORITY_V1"

var errManagedAuthorityTarget = errors.New("authority PostgreSQL target or LOGIN differs from the initialization handoff")

type managedAuthorityLogin struct {
	Name string `json:"name"`
	OID  uint32 `json:"oid"`
}

// Keep the post-Up delivery, including every subprocess, on the PostgreSQL
// primary that admitted this initialization. The DSNs still use normal TLS
// hostname validation. PostgreSQL proves which target the connection reached.
type managedAuthorityHandoff struct {
	Up            managedUpHandoff      `json:"up"`
	Owner         string                `json:"owner"`
	Runtime       managedAuthorityLogin `json:"runtime"`
	Executor      managedAuthorityLogin `json:"executor"`
	AuthorityMode string                `json:"authorityMode,omitempty"`

	fullOriginConsumed bool
	fullApprovalID     string
}

func (h managedAuthorityHandoff) owner() managedAuthorityLogin {
	return managedAuthorityLogin{Name: h.Owner, OID: h.Up.RoleOID}
}

func prepareManagedAuthority(ctx context.Context, lock *pgx.Conn, b *operationBootstrap, up managedUpHandoff) (*managedAuthorityHandoff, error) {
	handoff := &managedAuthorityHandoff{
		Up: up, Owner: b.owner.User,
		Runtime:       managedAuthorityLogin{Name: b.runtime.User, OID: b.runtime.Target.RoleOID},
		Executor:      managedAuthorityLogin{Name: b.executor.User, OID: b.executor.Target.RoleOID},
		AuthorityMode: b.authorityMode, fullOriginConsumed: b.fullOriginConsumed,
	}
	if !up.Reserved {
		// An importer may already hold AUTH and be waiting for Up to finish.
		// Queue on the original primary. Hold AUTH from the end of import
		// through all owner writes and downgrade it for guarded child commits.
		wait, cancel := context.WithTimeout(ctx, 5*time.Minute)
		defer cancel()
		if _, err := lock.Exec(wait, `SELECT pg_catalog.pg_advisory_lock($1,$2)`,
			initializationLockNamespace, authorityHandoffKey); err != nil {
			return nil, authorityDatabaseError("wait for the pre-activation import", err)
		}
		if err := downgradeInitializationLock(wait, lock, authorityHandoffKey); err != nil {
			return nil, err
		}
		handoff.Up.Reserved = true
	}
	check, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	if err := handoff.check(check, lock, handoff.owner(), true); err != nil {
		return nil, err
	}
	return handoff, nil
}

func (h managedAuthorityHandoff) connect(ctx context.Context, dsn string, login managedAuthorityLogin) (*pgx.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		return nil, errManagedAuthorityTarget
	}
	if err := h.check(ctx, conn, login, false); err != nil {
		_ = conn.Close(ctx)
		return nil, err
	}
	return conn, nil
}

func (h managedAuthorityHandoff) check(ctx context.Context, conn authorityCompletionReader, login managedAuthorityLogin, parent bool) error {
	const target = `SELECT EXISTS (
		SELECT FROM pg_catalog.pg_database d CROSS JOIN pg_catalog.pg_roles r
		WHERE d.datname=pg_catalog.current_database() AND d.oid=$1::oid
		AND r.rolname=session_user AND r.oid=$2::oid AND session_user::text=$6
		AND r.rolcanlogin AND current_user=session_user AND pg_catalog.current_setting('role')='none'
		AND (extract(epoch FROM pg_catalog.pg_postmaster_start_time()) * 1000000)::bigint=$3::bigint
		AND pg_catalog.host(pg_catalog.inet_server_addr())=$4::text
		AND pg_catalog.inet_server_port()=$5::integer
		AND NOT pg_catalog.pg_is_in_recovery()
		AND pg_catalog.current_setting('transaction_read_only')='off'
		AND pg_catalog.current_setting('fsync')='on'
		AND pg_catalog.current_setting('synchronous_commit')<>'off'
		AND EXISTS (SELECT FROM pg_catalog.pg_roles WHERE oid=$7::oid AND rolname::text=$8 AND rolcanlogin)
		AND EXISTS (SELECT FROM pg_catalog.pg_roles WHERE oid=$9::oid AND rolname::text=$10 AND rolcanlogin)
		AND EXISTS (SELECT FROM pg_catalog.pg_roles WHERE oid=$11::oid AND rolname::text=$12 AND rolcanlogin)
	)`
	var same bool
	if err := conn.QueryRow(ctx, target, h.Up.DatabaseOID, login.OID, h.Up.PostmasterMicros, h.Up.Host, h.Up.Port,
		login.Name, h.Up.RoleOID, h.Owner, h.Runtime.OID, h.Runtime.Name, h.Executor.OID, h.Executor.Name).Scan(&same); err != nil || !same {
		return errManagedAuthorityTarget
	}
	const held = `WITH locks AS MATERIALIZED (
		SELECT mode,objsubid,classid,objid FROM pg_catalog.pg_locks
		WHERE locktype='advisory' AND database=$1::oid AND pid=$2::integer
		AND (pid=pg_catalog.pg_backend_pid())=$3::boolean AND granted
	)
	SELECT EXISTS (SELECT FROM locks WHERE mode='ShareLock' AND objsubid=2 AND classid=$4::oid AND objid=$5::oid)
		AND EXISTS (SELECT FROM locks WHERE mode='ShareLock' AND objsubid=2 AND classid=$4::oid AND objid=$6::oid)
		AND EXISTS (SELECT FROM locks WHERE mode='ExclusiveLock' AND objsubid=2 AND classid=$4::oid AND objid=$7::oid)
		AND EXISTS (SELECT FROM locks WHERE mode='ExclusiveLock' AND objsubid=1 AND classid=$8::oid AND objid=$9::oid)`
	var owned bool
	if err := conn.QueryRow(ctx, held, h.Up.DatabaseOID, h.Up.ParentPID, parent, uint32(initializationLockNamespace),
		uint32(initializationLockKey), uint32(authorityHandoffKey), uint32(migrationTurnstile),
		uint32(h.Up.Challenge>>32), uint32(h.Up.Challenge)).Scan(&owned); err != nil || !owned {
		return errInitializationLockLost
	}
	return nil
}

type authorityWriteConnection interface {
	authorityCompletionReader
	Begin(context.Context) (pgx.Tx, error)
	BeginTx(context.Context, pgx.TxOptions) (pgx.Tx, error)
}

type managedAuthorityOwner struct {
	*pgx.Conn
	handoff *managedAuthorityHandoff
	parent  bool
}

func (c managedAuthorityOwner) Begin(ctx context.Context) (pgx.Tx, error) {
	return c.BeginTx(ctx, pgx.TxOptions{})
}

func (c managedAuthorityOwner) BeginTx(ctx context.Context, options pgx.TxOptions) (pgx.Tx, error) {
	tx, err := c.Conn.BeginTx(ctx, options)
	if err != nil {
		return nil, err
	}
	if err := c.handoff.check(ctx, tx, c.handoff.owner(), c.parent); err != nil {
		return nil, errors.Join(err, rollbackManagedAuthority(ctx, tx))
	}
	return managedAuthorityTx{Tx: tx, owner: c}, nil
}

type managedAuthorityTx struct {
	pgx.Tx
	owner managedAuthorityOwner
}

func (tx managedAuthorityTx) Commit(ctx context.Context) error {
	if !tx.owner.parent {
		// Acquire the locks after the product's fresh-transaction entry.
		// They keep other initializers out through COMMIT if the parent exits
		// after the final ownership check.
		var init, auth bool
		const barrier = `WITH init AS MATERIALIZED (SELECT pg_catalog.pg_try_advisory_xact_lock_shared($1,$2) AS held)
			SELECT held, CASE WHEN held THEN pg_catalog.pg_try_advisory_xact_lock_shared($1,$3) ELSE false END FROM init`
		if err := tx.QueryRow(ctx, barrier, initializationLockNamespace, initializationLockKey, authorityHandoffKey).
			Scan(&init, &auth); err != nil || !init || !auth {
			return errors.Join(errInitializationLockLost, rollbackManagedAuthority(ctx, tx.Tx))
		}
	}
	if err := tx.owner.handoff.check(ctx, tx.Tx, tx.owner.handoff.owner(), tx.owner.parent); err != nil {
		return errors.Join(err, rollbackManagedAuthority(ctx, tx.Tx))
	}
	return tx.Tx.Commit(ctx)
}

func rollbackManagedAuthority(ctx context.Context, tx pgx.Tx) error {
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	return tx.Rollback(cleanup)
}
