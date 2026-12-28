// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"os/exec"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

const (
	managedUpEnv       = "KANAME_MANAGED_UP_V1"
	migrationTurnstile = int32(0x4d494752)
)

var errManagedUpPrimary = errors.New("PostgreSQL initialization handoff requires the validated writable primary and logins")

type managedUpHandoff struct {
	ParentPID        int32  `json:"parentPid"`
	Challenge        int64  `json:"challenge"`
	Reserved         bool   `json:"reserved"`
	DatabaseOID      uint32 `json:"databaseOID"`
	RoleOID          uint32 `json:"roleOID"`
	PostmasterMicros int64  `json:"postmasterMicros"`
	Host             string `json:"host"`
	Port             int32  `json:"port"`
	Ledger           string `json:"ledger"`
	Binding          string `json:"binding"`
}

func launchEnvironment() []string {
	return slices.DeleteFunc(os.Environ(), func(item string) bool {
		return strings.HasPrefix(item, managedUpEnv+"=")
	})
}

func runManagedMigrator(ctx context.Context, command *exec.Cmd, handoff managedUpHandoff) error {
	data, err := json.Marshal(handoff)
	if err != nil {
		return errors.New("could not encode the managed migration handoff")
	}
	command.Env = append(command.Environ(), managedUpEnv+"="+string(data))
	return runMigratorCommand(ctx, command, "kaname-migrator up")
}

func acquireInitializationLocks(ctx context.Context, lock *pgx.Conn, managed bool) error {
	fmt.Println("Waiting for the PostgreSQL initialization lock")
	if managed {
		// New launchers queue on this key. Queuing an exclusive INIT on the
		// handoff key would interfere with the running child's shared commit.
		if err := acquireInitializationLock(ctx, lock, migrationTurnstile); err != nil {
			return err
		}
	}
	return acquireInitializationLock(ctx, lock, initializationLockKey)
}

func acquireInitializationLock(ctx context.Context, lock *pgx.Conn, key int32) error {
	if _, err := lock.Exec(ctx, `SELECT pg_catalog.pg_advisory_lock($1,$2)`, initializationLockNamespace, key); err != nil {
		if ctx.Err() != nil {
			return fmt.Errorf("waiting for the PostgreSQL initialization lock: %w", ctx.Err())
		}
		return authorityDatabaseError("acquire the PostgreSQL initialization lock", err)
	}
	return nil
}

func migrateUnderInitializationLock(ctx context.Context, lock *pgx.Conn, b *operationBootstrap, marker string,
	migrate func(context.Context, *managedUpHandoff) error) error {
	managed := len(b.versions) != 0
	var handoff *managedUpHandoff
	var binding string
	var operationWriterVerified bool
	return migrateWithDeliveryPreflight(func() error {
		if managed {
			if err := verifyManagedUpPrimary(ctx, lock, b); err != nil {
				return err
			}
			current, err := operationWriterBinding()
			if err != nil {
				return err
			}
			if handoff != nil && handoff.Binding != current {
				return errOperationRestoreRequired
			}
			binding = current
		}
		schema, err := preflightDeliveryProtocol(ctx, lock, marker)
		if err != nil || !managed {
			return err
		}
		if handoff == nil {
			if err := verifyManagedUpCatalog(ctx, lock, b.versions, schema); err != nil {
				return err
			}
			operationWriterVerified = schema.operationColumns == operationProtocolColumns
			return nil
		}
		if !slices.Equal(schema.versions, b.versions) {
			return errMissingOperationRelease
		}
		return verifyManagedUpCompletion(ctx, lock, b.versions, *handoff)
	}, func() error {
		if err := b.start(ctx, lock, operationWriterVerified); err != nil {
			return err
		}
		if managed {
			ticket, err := prepareManagedUpHandoff(ctx, lock, b.owner.Target, b.reserved, binding)
			if err != nil {
				return err
			}
			handoff = &ticket
		}
		return withInitializationMonitor(ctx, lock, func(ctx context.Context) error {
			return migrate(ctx, handoff)
		})
	})
}

func verifyManagedUpPrimary(ctx context.Context, lock *pgx.Conn, b *operationBootstrap) error {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	t := b.owner.Target
	if !t.samePrimary(b.executor.Target) ||
		(!b.runtimeCheckStale && !t.samePrimary(b.runtime.Target)) {
		return errManagedUpPrimary
	}
	var allowed bool
	err := lock.QueryRow(ctx, `SELECT EXISTS (
		SELECT FROM pg_catalog.pg_database d CROSS JOIN pg_catalog.pg_roles owner
		WHERE d.oid=$1::oid AND d.datname=pg_catalog.current_database()
		AND owner.oid=$2::oid AND owner.rolname=$6 AND owner.rolname=session_user AND owner.rolcanlogin
		AND current_user=session_user AND pg_catalog.current_setting('role')='none'
		AND (extract(epoch FROM pg_catalog.pg_postmaster_start_time()) * 1000000)::bigint=$3
		AND pg_catalog.host(pg_catalog.inet_server_addr())=$4 AND pg_catalog.inet_server_port()=$5
		AND NOT pg_catalog.pg_is_in_recovery() AND pg_catalog.current_setting('transaction_read_only')='off'
		AND pg_catalog.current_setting('fsync')='on' AND pg_catalog.current_setting('synchronous_commit')<>'off'
		AND EXISTS (SELECT FROM pg_catalog.pg_roles WHERE oid=$7::oid AND rolname=$8 AND rolcanlogin)
		AND EXISTS (SELECT FROM pg_catalog.pg_roles WHERE oid=$9::oid AND rolname=$10 AND rolcanlogin)
	)`, t.DatabaseOID, t.RoleOID, t.PostmasterMicros, t.Host, t.Port, b.owner.User,
		b.runtime.Target.RoleOID, b.runtime.User, b.executor.Target.RoleOID, b.executor.User).Scan(&allowed)
	if err != nil {
		return authorityDatabaseError("verify the PostgreSQL migration target", err)
	}
	if !allowed {
		return errManagedUpPrimary
	}
	return nil
}

func verifyManagedUpCatalog(ctx context.Context, lock *pgx.Conn, versions []int64, schema deliveryProtocolSchema) error {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	return pgx.BeginFunc(ctx, lock, func(tx pgx.Tx) error {
		history, err := operationHistory(ctx, tx)
		if err != nil {
			return authorityDatabaseError("check the PostgreSQL migration ledger before initialization", err)
		}
		for _, version := range history {
			if _, known := slices.BinarySearch(versions, version); !known {
				return errOperationBootstrapChanged
			}
		}
		if err := verifyManagedUpLedgerLayout(ctx, tx, versions); err != nil {
			return err
		}
		var origin bool
		if err := tx.QueryRow(ctx, `SELECT pg_catalog.to_regclass('kaname.operation_execution_instance') IS NOT NULL`).Scan(&origin); err != nil {
			return authorityDatabaseError("locate the PostgreSQL operation origin", err)
		}
		installed := schema.operationColumns == operationProtocolColumns
		if installed != origin || installed != slices.Contains(history, operationMigrationVersion) {
			return errOperationRestoreRequired
		}
		return nil
	})
}

// Reject histories that the child cannot feed to legacy Goose before offering
// to refresh a runtime check. Refreshing a Pod cannot fix these ledger states.
func verifyManagedUpLedgerLayout(ctx context.Context, tx pgx.Tx, versions []int64) error {
	var standalone *bool
	if err := tx.QueryRow(ctx, `SELECT c.relkind='r' AND c.relpersistence='p' AND NOT c.relispartition AND NOT EXISTS (
		SELECT FROM pg_catalog.pg_inherits WHERE inhparent=c.oid OR inhrelid=c.oid
	) FROM (SELECT pg_catalog.to_regclass('goose_db_version') AS oid) ledger
	LEFT JOIN pg_catalog.pg_class c ON c.oid=ledger.oid`).Scan(&standalone); err != nil {
		return authorityDatabaseError("check PostgreSQL migration ledger layout", err)
	}
	if standalone == nil {
		return nil
	}
	if !*standalone {
		return errOperationBootstrapChanged
	}
	var incompatible bool
	err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT FROM (
		SELECT DISTINCT ON (version_id) version_id,is_applied
		FROM ONLY goose_db_version ORDER BY version_id,id DESC
	) AS latest WHERE is_applied IS NOT TRUE AND (version_id=0 OR version_id=ANY($1::bigint[])))`, versions).Scan(&incompatible)
	if err != nil {
		return authorityDatabaseError("check PostgreSQL migration ledger compatibility", err)
	}
	if incompatible {
		return errOperationBootstrapChanged
	}
	return nil
}

func prepareManagedUpHandoff(ctx context.Context, lock *pgx.Conn, t databaseTarget, reserved bool, binding string) (managedUpHandoff, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	var ticket managedUpHandoff
	ticket.DatabaseOID, ticket.RoleOID, ticket.PostmasterMicros = t.DatabaseOID, t.RoleOID, t.PostmasterMicros
	ticket.Host, ticket.Port = t.Host, t.Port
	ticket.Reserved, ticket.Binding = reserved, binding
	if err := lock.QueryRow(ctx, `SELECT pg_catalog.pg_backend_pid()`).Scan(&ticket.ParentPID); err != nil {
		return managedUpHandoff{}, authorityDatabaseError("identify the PostgreSQL initialization session", err)
	}
	var ledger bool
	if err := lock.QueryRow(ctx, `SELECT pg_catalog.to_regclass('goose_db_version') IS NOT NULL`).Scan(&ledger); err != nil {
		return managedUpHandoff{}, authorityDatabaseError("locate the PostgreSQL migration ledger", err)
	}
	if ledger {
		if err := lock.QueryRow(ctx, "SELECT "+operationLedgerStamp).Scan(&ticket.Ledger); err != nil {
			return managedUpHandoff{}, authorityDatabaseError("read the PostgreSQL migration ledger", err)
		}
	}
	var bytes [8]byte
	if _, err := rand.Read(bytes[:]); err != nil {
		return managedUpHandoff{}, errors.New("could not create a PostgreSQL migration challenge")
	}
	ticket.Challenge = int64(binary.BigEndian.Uint64(bytes[:]) & math.MaxInt64)
	if ticket.Challenge == 0 {
		return managedUpHandoff{}, errors.New("could not create a nonzero PostgreSQL migration challenge")
	}
	var acquired bool
	if err := lock.QueryRow(ctx, `SELECT pg_catalog.pg_try_advisory_lock($1::bigint)`, ticket.Challenge).Scan(&acquired); err != nil {
		return managedUpHandoff{}, authorityDatabaseError("reserve the PostgreSQL migration challenge", err)
	}
	if !acquired {
		return managedUpHandoff{}, errors.New("could not reserve the PostgreSQL migration challenge")
	}
	if err := downgradeInitializationLock(ctx, lock, initializationLockKey); err != nil {
		return managedUpHandoff{}, err
	}
	if reserved {
		if err := downgradeInitializationLock(ctx, lock, authorityHandoffKey); err != nil {
			return managedUpHandoff{}, err
		}
	}
	return ticket, nil
}

func downgradeInitializationLock(ctx context.Context, lock *pgx.Conn, key int32) error {
	// Taking SHARE on a session that already owns EXCLUSIVE cannot block
	// behind a waiter. There is no interval without the session-level lock.
	if _, err := lock.Exec(ctx, `SELECT pg_catalog.pg_advisory_lock_shared($1,$2)`, initializationLockNamespace, key); err != nil {
		return authorityDatabaseError("downgrade the PostgreSQL initialization lock", err)
	}
	var released bool
	if err := lock.QueryRow(ctx, `SELECT pg_catalog.pg_advisory_unlock($1,$2)`, initializationLockNamespace, key).Scan(&released); err != nil {
		return authorityDatabaseError("release the exclusive PostgreSQL initialization lock", err)
	}
	if !released {
		return errInitializationLockLost
	}
	return nil
}

func verifyManagedUpCompletion(ctx context.Context, lock *pgx.Conn, versions []int64, ticket managedUpHandoff) error {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	var held bool
	err := lock.QueryRow(ctx, `WITH locks AS MATERIALIZED (
		SELECT mode,objsubid,classid,objid FROM pg_catalog.pg_locks
		WHERE locktype='advisory' AND database=$1::oid AND pid=$2::integer
		AND pid=pg_catalog.pg_backend_pid() AND granted
	)
	SELECT EXISTS (SELECT FROM locks WHERE mode='ShareLock' AND objsubid=2 AND classid=$3::oid AND objid=$4::oid)
	AND (NOT $5::boolean OR EXISTS (
		SELECT FROM locks WHERE mode='ShareLock' AND objsubid=2 AND classid=$3::oid AND objid=$6::oid
	))
	AND EXISTS (SELECT FROM locks WHERE mode='ExclusiveLock' AND objsubid=2 AND classid=$3::oid AND objid=$7::oid)
	AND EXISTS (SELECT FROM locks WHERE mode='ExclusiveLock' AND objsubid=1 AND classid=$8::oid AND objid=$9::oid)`,
		ticket.DatabaseOID, ticket.ParentPID, uint32(initializationLockNamespace), uint32(initializationLockKey),
		ticket.Reserved, uint32(authorityHandoffKey), uint32(migrationTurnstile),
		uint32(ticket.Challenge>>32), uint32(ticket.Challenge)).Scan(&held)
	if err != nil {
		return authorityDatabaseError("verify the PostgreSQL initialization handoff locks", err)
	}
	if !held {
		return errInitializationLockLost
	}
	return pgx.BeginFunc(ctx, lock, func(tx pgx.Tx) error {
		history, err := operationHistory(ctx, tx)
		if err != nil {
			return authorityDatabaseError("verify the completed PostgreSQL migration ledger", err)
		}
		if !slices.Equal(history, versions) {
			return errOperationBootstrapChanged
		}
		return nil
	})
}
