// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package iamtemplate prepares empty pgtest templates for tests of active
// Kaname. Tests that exercise migration or recovery use their own setup.
package iamtemplate

import (
	"context"
	"fmt"
	"io/fs"
	"slices"
	"strings"
	"time"

	"github.com/PRO-Robotech/corelib/pgtest"
	"github.com/jackc/pgx/v5"
	"github.com/pressly/goose/v3"

	"github.com/PRO-Robotech/kaname/internal/migrations"
)

const operationExecutionVersion = 20261228044326

// Migrate prepares a newly created pgtest template with the full Kaname schema
// and enables operation admission for its test clones.
func Migrate(ctx context.Context, dsn string) error {
	return WithOperationProtocol(pgtest.Goose(migrations.FS))(ctx, dsn)
}

// WithOperationProtocol wraps a pgtest.Config.Migrate callback that builds the
// full embedded Kaname schema. It verifies the empty template before running
// migrations so eligibility does not depend on finding empty tables afterward.
func WithOperationProtocol(migrate func(context.Context, string) error) func(context.Context, string) error {
	return func(ctx context.Context, dsn string) error {
		cfg, err := pgx.ParseConfig(dsn)
		if err != nil {
			return fmt.Errorf("parse test template connection: %w", err)
		}
		if !strings.HasPrefix(cfg.Database, "kacho_") || !strings.HasSuffix(cfg.Database, "_template") {
			return fmt.Errorf("operation protocol setup requires a pgtest template database")
		}

		conn, err := pgx.ConnectConfig(ctx, cfg)
		if err != nil {
			return fmt.Errorf("connect to test template: %w", err)
		}
		defer func() { _ = conn.Close(context.Background()) }()

		// Keep this session open across Up to bind the preflight and activation
		// to one database, even if a different database reuses its name.
		var databaseOID uint32
		err = conn.QueryRow(ctx, `
SELECT oid FROM pg_catalog.pg_database
WHERE datname=pg_catalog.current_database() AND datdba=current_user::regrole
  AND current_user=session_user AND NOT pg_catalog.pg_is_in_recovery()
  AND EXISTS (SELECT FROM pg_catalog.pg_roles WHERE rolname=session_user AND rolsuper)
  AND pg_catalog.to_regnamespace('kaname') IS NULL
  AND pg_catalog.to_regnamespace('kaname_reconcile') IS NULL
  AND pg_catalog.to_regclass('public.goose_db_version') IS NULL`).Scan(&databaseOID)
		if err != nil {
			return fmt.Errorf("verify empty test template and its administrator: %w", err)
		}
		if err := migrate(ctx, dsn); err != nil {
			return err
		}
		return activate(ctx, conn, databaseOID)
	}
}

func activate(ctx context.Context, conn *pgx.Conn, databaseOID uint32) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	tx, err := conn.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin test operation protocol activation: %w", err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()

	_, err = tx.Exec(ctx, `
LOCK TABLE ONLY kaname.operations, ONLY kaname.delivery_protocol,
  ONLY kaname.operation_admissions, ONLY kaname_reconcile.operation_revocation,
  ONLY kaname.authority_role_actor_login, ONLY public.goose_db_version
IN SHARE ROW EXCLUSIVE MODE NOWAIT`)
	if err != nil {
		return fmt.Errorf("lock test template activation inputs: %w", err)
	}
	if err := verifyMigrations(ctx, tx); err != nil {
		return err
	}

	var instance, epoch string
	err = tx.QueryRow(ctx, `
SELECT p.operation_instance::text,p.operation_epoch::text
FROM ONLY kaname.delivery_protocol p
WHERE p.singleton AND p.leased AND NOT p.pending AND p.response_review_pending
  AND (p.operation_instance,p.operation_timeline)=(SELECT instance_id,primary_timeline FROM kaname.operation_execution_instance)
  AND p.operation_epoch<>'00000000-0000-0000-0000-000000000000'::uuid
  AND EXISTS (SELECT FROM pg_catalog.pg_database WHERE oid=$1
    AND datname=pg_catalog.current_database() AND datdba=current_user::regrole)
  AND EXISTS (SELECT FROM pg_catalog.pg_class WHERE oid=p.tableoid AND relowner=current_user::regrole)
  AND EXISTS (SELECT FROM pg_catalog.pg_trigger
    WHERE tgrelid='kaname.operations'::regclass AND tgname='operation_execution_admission'
      AND tgfoid='kaname.initialize_operation_execution()'::regprocedure
      AND tgtype=7 AND tgenabled='A' AND NOT tgisinternal)
  AND NOT EXISTS (SELECT FROM kaname.operations)
  AND NOT EXISTS (SELECT FROM kaname.operation_admissions)
  AND NOT EXISTS (SELECT FROM kaname_reconcile.operation_revocation)
  AND NOT EXISTS (SELECT FROM kaname.authority_role_actor_login)`, databaseOID).Scan(&instance, &epoch)
	if err != nil {
		return fmt.Errorf("verify pending operation protocol for a fresh test template: %w", err)
	}

	tag, err := tx.Exec(ctx, `
UPDATE ONLY kaname.delivery_protocol SET response_review_pending=false,
  operation_attachment=encode(sha256(convert_to('isolated-test/'||operation_instance::text, 'UTF8')), 'hex'),
  operation_approved_epoch=operation_epoch
WHERE singleton AND leased AND NOT pending AND response_review_pending
  AND operation_instance=$1::uuid AND operation_epoch=$2::uuid
  AND (operation_instance,operation_timeline)=(SELECT instance_id,primary_timeline FROM kaname.operation_execution_instance)`, instance, epoch)
	if err != nil {
		return fmt.Errorf("activate operation protocol in test template: %w", err)
	}
	if tag.RowsAffected() != 1 {
		return fmt.Errorf("operation protocol instance or epoch changed during test template activation")
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit operation protocol activation in test template: %w", err)
	}
	return nil
}

func verifyMigrations(ctx context.Context, tx pgx.Tx) error {
	entries, err := fs.ReadDir(migrations.FS, ".")
	if err != nil {
		return fmt.Errorf("read embedded schema versions: %w", err)
	}
	expected := []int64{0}
	for _, entry := range entries {
		version, err := goose.NumericComponent(entry.Name())
		if err != nil {
			return fmt.Errorf("read embedded migration version: %w", err)
		}
		expected = append(expected, version)
	}
	slices.Sort(expected)

	var versions []int64
	var applied bool
	err = tx.QueryRow(ctx, `
SELECT array_agg(version_id ORDER BY version_id),coalesce(bool_and(is_applied),false)
FROM ONLY public.goose_db_version`).Scan(&versions, &applied)
	if err != nil {
		return fmt.Errorf("read test template schema versions: %w", err)
	}
	if !slices.Contains(expected, operationExecutionVersion) || !applied || !slices.Equal(versions, expected) {
		return fmt.Errorf("test template requires one application of every embedded migration including %d", operationExecutionVersion)
	}
	return nil
}
