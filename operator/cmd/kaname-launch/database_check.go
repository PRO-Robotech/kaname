// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"errors"
	"net"
	"os"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

type databaseRole int

const (
	runtimeDatabaseRole databaseRole = iota
	migratorDatabaseRole
	roleWriterDatabaseRole
)

type databaseTarget struct {
	DatabaseOID      uint32
	RoleOID          uint32
	PostmasterMicros int64
	Host             string
	Port             int32
}

func (t databaseTarget) hasPrimaryIdentity() bool {
	return t.DatabaseOID != 0 && t.PostmasterMicros > 0 &&
		net.ParseIP(t.Host) != nil && t.Port > 0 && t.Port <= 65535
}

func (t databaseTarget) samePrimary(other databaseTarget) bool {
	return t.hasPrimaryIdentity() && t.DatabaseOID == other.DatabaseOID &&
		t.PostmasterMicros == other.PostmasterMicros && t.Host == other.Host && t.Port == other.Port
}

type databaseAccess struct {
	evidence             databaseEvidence
	database             string
	writable             bool
	directLogin          bool
	elevated             bool
	canUseTemporary      bool
	ownsDatabase         bool
	canCreateSchemas     bool
	canManageSchema      bool
	inheritsOrHasRoles   bool
	hasMembers           bool
	canPrepareMigrations bool
}

// Gen1 requires the two application logins to have NOINHERIT and no role
// memberships. The dedicated role writer also cannot be granted to other roles.
// Check this before the authority schema is present so migrations need not run
// to discover a misconfigured login.
const databaseAccessFields = `
	SELECT r.rolname, d.datname,
		EXISTS (SELECT FROM pg_catalog.pg_namespace WHERE nspname = 'kaname'),
		NOT pg_catalog.pg_is_in_recovery() AND pg_catalog.current_setting('transaction_read_only') = 'off',
		r.rolcanlogin AND current_user = session_user AND pg_catalog.current_setting('role') = 'none',
		r.rolsuper OR r.rolcreaterole OR r.rolcreatedb OR r.rolreplication OR r.rolbypassrls,
		pg_catalog.has_database_privilege(r.oid, d.oid, 'TEMPORARY'),
		d.datdba = r.oid,
		pg_catalog.has_database_privilege(r.oid, d.oid, 'CREATE'),
		EXISTS (
			SELECT FROM pg_catalog.pg_namespace n
			WHERE n.nspname IN ('public', 'kaname')
			  AND (n.nspowner = r.oid OR pg_catalog.has_schema_privilege(r.oid, n.oid, 'CREATE'))
		) OR EXISTS (
			SELECT FROM pg_catalog.pg_class c
			JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
			WHERE n.nspname = 'kaname' AND (c.relowner = r.oid OR
				(c.relkind IN ('r', 'p') AND pg_catalog.has_table_privilege(r.oid, c.oid, 'TRIGGER')))
		) OR EXISTS (
			SELECT FROM pg_catalog.pg_proc f
			JOIN pg_catalog.pg_namespace n ON n.oid = f.pronamespace
			WHERE n.nspname = 'kaname' AND f.proowner = r.oid
		),
		r.rolinherit OR EXISTS (SELECT FROM pg_catalog.pg_auth_members WHERE member = r.oid),
		EXISTS (SELECT FROM pg_catalog.pg_auth_members WHERE roleid = r.oid),
		CASE WHEN pg_catalog.to_regclass('goose_db_version') IS NOT NULL THEN
			EXISTS (
				SELECT FROM pg_catalog.pg_class c
				JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
				WHERE c.oid = pg_catalog.to_regclass('goose_db_version')
				  AND n.nspname IN ('public', 'kaname') AND c.relkind = 'r'
				  AND c.relowner = r.oid
				  AND pg_catalog.has_table_privilege(r.oid, c.oid, 'SELECT')
				  AND pg_catalog.has_table_privilege(r.oid, c.oid, 'INSERT')
			)
		ELSE
			EXISTS (
				SELECT FROM pg_catalog.pg_namespace n
				WHERE n.nspname = pg_catalog.current_schema()
				  AND n.nspname IN ('public', 'kaname')
				  AND pg_catalog.has_schema_privilege(r.oid, n.oid, 'CREATE')
			)
		END AND NOT EXISTS (
			SELECT FROM pg_catalog.pg_namespace n
			WHERE n.nspname = 'kaname'
			  AND (n.nspowner <> r.oid
				OR NOT pg_catalog.has_schema_privilege(r.oid, n.oid, 'USAGE')
				OR NOT pg_catalog.has_schema_privilege(r.oid, n.oid, 'CREATE'))
		),
		d.oid, r.oid, pg_catalog.pg_postmaster_start_time(),
		COALESCE(pg_catalog.host(pg_catalog.inet_server_addr()), ''),
		COALESCE(pg_catalog.inet_server_port(), 0)
	FROM pg_catalog.pg_roles r
	JOIN pg_catalog.pg_database d ON d.datname = pg_catalog.current_database()
	`

const databaseAccessQuery = databaseAccessFields + `WHERE r.rolname = session_user`
const databaseRuntimeAccessQuery = databaseAccessFields + `
	WHERE r.oid = $1::oid AND r.rolname = $2
	AND pg_catalog.has_database_privilege(r.oid, d.oid, 'CONNECT')`

func scanDatabaseAccess(row pgx.Row) (databaseAccess, error) {
	var access databaseAccess
	var postmasterStart time.Time
	target := &access.evidence.Target
	if err := row.Scan(
		&access.evidence.User, &access.database, &access.evidence.HasSchema, &access.writable,
		&access.directLogin, &access.elevated, &access.canUseTemporary, &access.ownsDatabase, &access.canCreateSchemas,
		&access.canManageSchema, &access.inheritsOrHasRoles, &access.hasMembers, &access.canPrepareMigrations,
		&target.DatabaseOID, &target.RoleOID, &postmasterStart, &target.Host, &target.Port,
	); err != nil {
		return databaseAccess{}, err
	}
	target.PostmasterMicros = postmasterStart.UnixMicro()
	return access, nil
}

func readDatabaseContinuity(ctx context.Context, db authorityCompletionReader, roleOID uint32) (databaseContinuity, error) {
	var evidence databaseContinuity
	var allowed bool
	if err := db.QueryRow(ctx, `SELECT
		EXISTS (SELECT FROM pg_catalog.pg_namespace WHERE nspname='kaname_bootstrap'),
		NOT pg_catalog.pg_is_in_recovery() AND NOT EXISTS (
			SELECT FROM (VALUES ('pg_catalog.pg_control_system()'), ('pg_catalog.pg_current_wal_insert_lsn()'),
				('pg_catalog.pg_walfile_name(pg_catalog.pg_lsn)')) AS f(signature)
			WHERE NOT pg_catalog.has_function_privilege(current_user, f.signature, 'EXECUTE')
				OR NOT pg_catalog.has_function_privilege($1::oid, f.signature, 'EXECUTE')
		)`, roleOID).Scan(&evidence.HasBootstrap, &allowed); err != nil || !allowed {
		return evidence, err
	}
	// These functions are optional for login checks. Start a new statement
	// only after checking grants, so a restricted role can skip all of them.
	err := db.QueryRow(ctx, `SELECT system_identifier,
		pg_catalog.left(pg_catalog.pg_walfile_name(pg_catalog.pg_current_wal_insert_lsn()), 8)
		FROM pg_catalog.pg_control_system()`).Scan(&evidence.SystemID, &evidence.Timeline)
	return evidence, err
}

func openCheckedConnection(ctx context.Context, dsn string, role databaseRole) (*pgx.Conn, databaseEvidence, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		return nil, databaseEvidence{}, errors.New("PostgreSQL connection or certificate verification failed")
	}
	access, err := scanDatabaseAccess(conn.QueryRow(ctx, databaseAccessQuery))
	if err != nil {
		_ = conn.Close(ctx)
		return nil, databaseEvidence{}, authorityDatabaseError("inspect PostgreSQL connection and role privileges", err)
	}
	if err := access.validate(os.Getenv("KANAME_PG_DATABASE"), conn.Config().User, role); err != nil {
		_ = conn.Close(ctx)
		return nil, databaseEvidence{}, err
	}
	continuity, err := readDatabaseContinuity(ctx, conn, access.evidence.Target.RoleOID)
	if err != nil {
		var permission *pgconn.PgError
		if !errors.As(err, &permission) || permission.Code != "42501" {
			_ = conn.Close(ctx)
			return nil, databaseEvidence{}, authorityDatabaseError("inspect PostgreSQL restart evidence", err)
		}
		// A concurrent revoke can take effect after the ACL read.
		continuity.SystemID, continuity.Timeline = 0, ""
	}
	access.evidence.Continuity = continuity
	return conn, access.evidence, nil
}

func checkConnection(ctx context.Context, dsn string, role databaseRole) (databaseEvidence, error) {
	conn, evidence, err := openCheckedConnection(ctx, dsn, role)
	if err != nil {
		return databaseEvidence{}, err
	}
	_ = conn.Close(ctx)
	return evidence, nil
}

func (access databaseAccess) validate(database, user string, role databaseRole) error {
	switch {
	case access.database != database || !access.writable:
		return errors.New("PostgreSQL target is unavailable as a writable database")
	case access.evidence.User != user || !access.directLogin:
		return errors.New("PostgreSQL session does not use the configured direct login")
	case access.elevated:
		return errors.New("PostgreSQL login has elevated role attributes")
	case !access.canUseTemporary:
		return errors.New("PostgreSQL login requires TEMPORARY on the database")
	}
	if role == migratorDatabaseRole {
		if !access.ownsDatabase {
			return errors.New("PostgreSQL migration login must own the database")
		}
		if !access.canCreateSchemas {
			return errors.New("PostgreSQL migration login requires database CREATE")
		}
		if !access.canPrepareMigrations {
			return errors.New("PostgreSQL migration login needs permission to prepare the Kaname schema and version table")
		}
		return nil
	}
	switch {
	case access.ownsDatabase || access.canCreateSchemas || access.canManageSchema:
		return errors.New("PostgreSQL application login has permanent DDL privileges on the database or application schema")
	case access.inheritsOrHasRoles:
		return errors.New("PostgreSQL application login must use NOINHERIT and have no role memberships")
	case role == roleWriterDatabaseRole && access.hasMembers:
		return errors.New("PostgreSQL role-writer login must not be granted to other roles")
	}
	return nil
}
