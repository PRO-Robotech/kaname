// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/pressly/goose/v3"
	"github.com/spf13/cobra"

	"github.com/PRO-Robotech/corelib/migratorcli/cobraargs"
)

var (
	errWriterUnconfirmed = errors.New("the database is not an unbound original installation awaiting owner review")
	errWriterChanged     = errors.New("the reviewed database or intended writer has changed; inspect the original installation again")
)

// Plain Up cannot infer the Kubernetes installation from a DSN. Allow the
// database owner to bind that one pending installation. This command cannot
// activate a generation, transfer a writer, or reconcile a restored copy.
func newOperationWriterCmd(opts *rootOptions, source fs.FS) *cobra.Command {
	var binding, review string
	group := &cobra.Command{
		Use:   "operation-writer",
		Short: "Bind a PostgreSQL writer, transfer a primary or review a sealed backup",
		Args:  cobraargs.OnlyKnownCommands,
	}
	group.PersistentFlags().StringVar(&binding, "binding", "", "writer binding from the intended initialization container")
	run := func(cmd *cobra.Command, _ []string) error {
		attach := cmd.Name() == "attach"
		if !managedUpDigest(binding) || (attach && !managedUpDigest(review)) || opts.dialect != defaultDialect {
			return errors.New("provide the PostgreSQL writer binding and, for attach, the exact review digest from inspect")
		}
		dsn, err := validatedMigrationDSN(opts)
		if err != nil {
			return err
		}
		result, err := bindOriginalWriter(cmd.Context(), source, dsn, binding, review)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(cmd.OutOrStdout(), result)
		return err
	}
	inspect := &cobra.Command{
		Use: "inspect", Short: "Print the owner review digest or confirm an existing binding",
		Args: cobraargs.NoExtraArguments, RunE: run,
	}
	attach := &cobra.Command{
		Use: "attach", Short: "Bind a reviewed original database without enabling operations",
		Args: cobraargs.NoExtraArguments, RunE: run,
	}
	attach.Flags().StringVar(&review, "review", "", "owner-reviewed digest for the original database and intended installation")
	group.AddCommand(inspect, attach, newOperationTransferCmd(opts, source), newOperationRestoreCmd(opts, source))
	return group
}

func operationWriterVersions(source fs.FS) ([]int64, error) {
	files, err := fs.Glob(source, "*.sql")
	if err != nil {
		return nil, err
	}
	versions := []int64{0}
	for _, path := range files {
		version, err := goose.NumericComponent(path)
		if err != nil {
			return nil, err
		}
		versions = append(versions, version)
	}
	slices.Sort(versions)
	if !slices.Contains(versions, operationExecutionVersion) {
		return nil, errWriterUnconfirmed
	}
	return versions, nil
}

func bindOriginalWriter(ctx context.Context, source fs.FS, dsn, binding, review string) (string, error) {
	expected, err := operationWriterVersions(source)
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		return "", errors.New("cannot connect to the original PostgreSQL writer")
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = conn.Close(cleanup)
	}()
	tx, err := conn.Begin(ctx)
	if err != nil {
		return "", err
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = tx.Rollback(cleanup)
	}()

	if _, err := tx.Exec(ctx, `SET LOCAL search_path=pg_catalog,public,pg_temp;
		SET LOCAL lock_timeout='1s'; SET LOCAL statement_timeout='10s'`); err != nil {
		return "", err
	}
	var owner bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (
		SELECT FROM pg_database d JOIN pg_roles r ON r.oid=d.datdba
		WHERE d.datname=current_database() AND r.rolname=session_user AND current_user=session_user
			AND NOT pg_is_in_recovery() AND current_setting('transaction_read_only')='off'
			AND NOT EXISTS (SELECT FROM pg_prepared_xacts WHERE database=current_database())
		)`).Scan(&owner); err != nil {
		return "", err
	}
	if !owner {
		return "", errWriterUnconfirmed
	}

	// Use the launcher's order and refuse a busy initialization. No session
	// survives COMMIT and there is no external call inside these locks.
	for _, key := range []int32{managedUpInitLock, managedUpAuthorityLock} {
		var acquired bool
		if err := tx.QueryRow(ctx, `SELECT pg_try_advisory_xact_lock($1,$2)`, managedUpLockNamespace, key).Scan(&acquired); err != nil {
			return "", err
		}
		if !acquired {
			return "", errors.New("initialization or authority handoff is busy")
		}
	}
	if _, err := tx.Exec(ctx, `LOCK TABLE ONLY public.goose_db_version IN SHARE MODE NOWAIT;
		LOCK TABLE ONLY kaname.delivery_protocol IN SHARE ROW EXCLUSIVE MODE NOWAIT`); err != nil {
		return "", err
	}
	var versions []int64
	var stamp string
	if err := tx.QueryRow(ctx, `SELECT ARRAY(SELECT version_id FROM (
			SELECT DISTINCT ON (version_id) version_id, is_applied FROM ONLY public.goose_db_version
			ORDER BY version_id,id DESC
		) latest WHERE is_applied ORDER BY version_id), (`+managedUpLedgerQuery+`)`).Scan(&versions, &stamp); err != nil {
		return "", err
	}
	if !slices.Equal(expected, versions) {
		return "", errWriterUnconfirmed
	}

	var digest string
	var attached bool
	err = tx.QueryRow(ctx, inspectOriginalWriter, binding, stamp).Scan(&digest, &attached)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", errWriterUnconfirmed
	}
	if err != nil {
		return "", err
	}
	if attached {
		return "attached", nil
	}
	if review == "" {
		return digest, nil
	}
	if review != digest {
		return "", errWriterChanged
	}
	tag, err := tx.Exec(ctx, `UPDATE ONLY kaname.delivery_protocol p SET operation_attachment=$1
		WHERE p.singleton AND p.response_review_pending AND p.operation_approved_epoch IS NULL
			AND p.operation_seal IS NULL AND p.operation_attachment IS NULL
			AND (p.operation_instance,p.operation_timeline)=(SELECT instance_id,primary_timeline FROM kaname.operation_execution_instance)`, binding)
	if err != nil {
		return "", err
	}
	if tag.RowsAffected() != 1 {
		return "", errWriterChanged
	}
	if err := tx.Commit(ctx); err != nil {
		return "", errors.New("writer attachment outcome is uncertain; inspect the original writer before continuing")
	}
	return "attached", nil
}

// Bind the review to this connection target, an exact protocol row, every
// ledger entry and the intended installation. The digest is a change detector.
// The owner independently confirms the original endpoint and isolation.
const inspectOriginalWriter = `SELECT encode(sha256(convert_to(jsonb_build_array(
	'operation-writer/v1', $1::text, $2::text, current_database(), d.oid, d.datdba,
	inet_server_addr(), inet_server_port(), extract(epoch FROM pg_postmaster_start_time()),
	p.tableoid,p.xmin::text,p.generation,p.operation_instance,p.operation_epoch,p.operation_timeline
	)::text, 'UTF8')), 'hex'), p.operation_attachment IS NOT NULL
FROM ONLY kaname.delivery_protocol p
JOIN pg_database d ON d.datname=current_database()
JOIN pg_class c ON c.oid=p.tableoid AND c.relowner=d.datdba AND c.relkind='r' AND c.relpersistence='p'
JOIN pg_class g ON g.oid='public.goose_db_version'::regclass AND g.relowner=d.datdba AND g.relkind='r' AND g.relpersistence='p'
WHERE p.singleton AND p.operation_seal IS NULL
	AND (p.operation_instance,p.operation_timeline)=(SELECT instance_id,primary_timeline FROM kaname.operation_execution_instance)
	AND (p.operation_attachment COLLATE "C"=$1 OR
		(p.operation_attachment IS NULL AND p.response_review_pending AND p.operation_approved_epoch IS NULL
		 AND NOT EXISTS (SELECT FROM ONLY kaname.operations WHERE execution_due_at IS NOT NULL)))
FOR UPDATE OF p NOWAIT`
