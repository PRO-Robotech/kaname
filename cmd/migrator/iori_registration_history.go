// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// The owner explicitly starts a new history. A migration of an existing or
// previously restored installation never creates evidence of completeness.
func migrateWithFreshIORIHistory(ctx context.Context, opts *rootOptions, apply func() error) error {
	dsn, err := validatedMigrationDSN(opts)
	if err != nil {
		return err
	}
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		return err
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_ = conn.Close(cleanup)
	}()
	return runFreshIORIBootstrap(ctx, conn, apply)
}

func runFreshIORIBootstrap(ctx context.Context, conn *pgx.Conn, apply func() error) error {
	if _, err := conn.Exec(ctx, `SELECT pg_advisory_lock(1262569292, 4)`); err != nil {
		return err
	}
	complete, err := freshIORIHistoryComplete(ctx, conn)
	if err != nil || complete {
		return err
	}
	if err := recordFreshIORIBootstrap(ctx, conn); err != nil {
		return err
	}
	if err := apply(); err != nil {
		return err
	}
	_, err = conn.Exec(ctx, `SELECT kaname.iori_registration_begin_history()`)
	return err
}

// Only the owner on the original primary can resolve a lost commit response.
// Check for the functions first because the virgin database has no Kaname schema.
func freshIORIHistoryComplete(ctx context.Context, conn *pgx.Conn) (bool, error) {
	var installed bool
	err := conn.QueryRow(ctx, `SELECT session_user = current_user
		AND to_regprocedure('kaname.iori_registration_history_ready()') IS NOT NULL
		AND EXISTS (SELECT FROM pg_class c
			WHERE c.oid = to_regclass('kaname.authority_iori_registration_history')
			  AND c.relkind = 'r' AND c.relpersistence = 'p'
			  AND c.relowner = (SELECT oid FROM pg_roles WHERE rolname = session_user))`).Scan(&installed)
	if err != nil || !installed {
		return false, err
	}
	var ready bool
	err = conn.QueryRow(ctx, `SELECT kaname.iori_registration_history_ready()`).Scan(&ready)
	return ready, err
}

func recordFreshIORIBootstrap(ctx context.Context, conn *pgx.Conn) error {
	var initial, pending bool
	err := conn.QueryRow(ctx, `SELECT CASE WHEN pg_is_in_recovery() THEN false ELSE
		to_regnamespace('kaname') IS NULL AND to_regclass('public.goose_db_version') IS NULL
		AND left(pg_walfile_name(pg_current_wal_insert_lsn()),8) = '00000001' END,
		to_regclass('public.kaname_iori_history_bootstrap') IS NOT NULL`).Scan(&initial, &pending)
	if err != nil {
		return err
	}
	if pending {
		var samePrimary bool
		err = conn.QueryRow(ctx, `SELECT EXISTS (
			SELECT FROM ONLY public.kaname_iori_history_bootstrap b
			JOIN pg_database d ON d.oid = b.database_oid AND d.datname = current_database()
			CROSS JOIN pg_control_system() s
			WHERE b.singleton AND NOT pg_is_in_recovery() AND b.system_identifier = s.system_identifier
			  AND left(pg_walfile_name(pg_current_wal_insert_lsn()),8) = '00000001'
			  AND (SELECT relowner FROM pg_class WHERE oid = 'public.kaname_iori_history_bootstrap'::regclass)
			      = (SELECT oid FROM pg_roles WHERE rolname = current_user)
		)`).Scan(&samePrimary)
		if err != nil {
			return err
		}
		if samePrimary {
			return nil
		}
	}
	if !initial || pending {
		return errors.New("registration history bootstrap requires the unmigrated initial primary or its pending owner proof")
	}
	return pgx.BeginFunc(ctx, conn, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `CREATE TABLE public.kaname_iori_history_bootstrap (
			singleton boolean PRIMARY KEY DEFAULT true CHECK(singleton),
			system_identifier bigint NOT NULL, database_oid oid NOT NULL
		);
		REVOKE ALL ON public.kaname_iori_history_bootstrap FROM PUBLIC;
		DO $$ DECLARE role_name text; BEGIN
			FOR role_name IN SELECT r.rolname FROM pg_class c CROSS JOIN LATERAL aclexplode(c.relacl) a
			JOIN pg_roles r ON r.oid = a.grantee
			WHERE c.oid = 'public.kaname_iori_history_bootstrap'::regclass AND a.grantee <> c.relowner LOOP
				EXECUTE format('REVOKE ALL ON public.kaname_iori_history_bootstrap FROM %I',role_name);
			END LOOP;
		END $$;
		INSERT INTO public.kaname_iori_history_bootstrap(system_identifier,database_oid)
		SELECT s.system_identifier,d.oid FROM pg_control_system() s CROSS JOIN pg_database d WHERE d.datname = current_database();`)
		return err
	})
}
