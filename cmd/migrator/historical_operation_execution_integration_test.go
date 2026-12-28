// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"io"
	"io/fs"
	"maps"
	"testing"
	"testing/fstest"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"

	"github.com/PRO-Robotech/corelib/pgtest"
	"github.com/PRO-Robotech/kaname/internal/migrations"
)

func TestHistoricalOperationExecutionMigrationCLIRoundTrip(t *testing.T) {
	if testing.Short() {
		t.Skip("requires an isolated PostgreSQL 16 database")
	}
	source, versions := historicalOperationMigrations(t)
	dsn := pgtest.NewEmptyDB(t)
	observer := historicalOperationDatabase(t, dsn, source, versions)

	up := func() error { return historicalOperationCLI(t, source, dsn, "up") }
	assertBlocked := func(t *testing.T, command func() error) {
		t.Helper()
		before := historicalOperationSnapshot(t, observer)
		holder := managedUpTestConn(t, dsn)
		lock, err := holder.Begin(t.Context())
		require.NoError(t, err)
		defer func() { _ = lock.Rollback(t.Context()) }()
		// An independent operation writer is inside its transaction. The
		// observer can still read all the source rows under this row lock.
		var id string
		require.NoError(t, lock.QueryRow(t.Context(), `SELECT id FROM ONLY kaname.operations
			WHERE id='historical-operation-pending' FOR UPDATE`).Scan(&id))
		require.Equal(t, "historical-operation-pending", id)
		historicalOperationRequireSQLState(t, command(), "55P03")
		historicalOperationAssertUnchanged(t, before, historicalOperationSnapshot(t, observer))
		require.NoError(t, lock.Rollback(t.Context()))
	}

	predecessorCatalog := historicalOperationCatalog(t, observer)
	predecessorLedger := historicalOperationRows(t, observer, "public", "goose_db_version", nil)
	originalRows := historicalOperationSourceRows(t, observer)
	assertBlocked(t, up)
	require.NoError(t, up())
	historicalOperationAssertVersions(t, observer, versions)
	historicalOperationAssertInstalled(t, observer)
	require.Equal(t, originalRows, historicalOperationSourceRows(t, observer), "Up preserves predecessor operation rows")
	successorCatalog := historicalOperationCatalog(t, observer)

	downCommands := []struct {
		name string
		args []string
	}{
		{"single-down", []string{"down"}},
		{"targeted-down", []string{"down", "--target", historicalOperationPredecessor}},
	}
	for _, down := range downCommands {
		t.Run(down.name, func(t *testing.T) {
			command := func() error { return historicalOperationCLI(t, source, dsn, down.args...) }
			assertBlocked(t, command)
			before := historicalOperationSnapshot(t, observer)
			err := command()
			historicalOperationRequireSQLState(t, err, "55000")
			require.ErrorContains(t, err, "resolve pending operations before rollback")
			historicalOperationAssertUnchanged(t, before, historicalOperationSnapshot(t, observer))
		})
	}

	// The fixture owns the unexecuted predecessor operation. The historical
	// terminal trigger authorizes its schema owner to settle it during review.
	settled, err := observer.Exec(t.Context(), `UPDATE ONLY kaname.operations
		SET done=true, modified_at=clock_timestamp(), error_code=1
		WHERE id='historical-operation-pending' AND NOT done AND execution_due_at IS NULL`)
	require.NoError(t, err)
	require.EqualValues(t, 1, settled.RowsAffected())
	settledRows := historicalOperationSourceRows(t, observer)
	require.NotEqual(t, originalRows, settledRows)

	for _, down := range downCommands {
		t.Run(down.name+"-round-trip", func(t *testing.T) {
			require.NoError(t, historicalOperationCLI(t, source, dsn, down.args...))
			historicalOperationAssertVersions(t, observer, versions[:199+1])
			require.Equal(t, predecessorLedger, historicalOperationRows(t, observer, "public", "goose_db_version", nil))
			historicalOperationAssertCatalog(t, predecessorCatalog, historicalOperationCatalog(t, observer))
			require.Equal(t, settledRows, historicalOperationSourceRows(t, observer))
			require.NoError(t, historicalOperationCLI(t, source, dsn, "up"))
			historicalOperationAssertVersions(t, observer, versions)
			historicalOperationAssertInstalled(t, observer)
			historicalOperationAssertCatalog(t, successorCatalog, historicalOperationCatalog(t, observer))
			require.Equal(t, settledRows, historicalOperationSourceRows(t, observer))
		})
	}
}

func TestManagedUpRejectsHistoricalOperationExecutionLedger(t *testing.T) {
	if testing.Short() {
		t.Skip("requires an isolated PostgreSQL 16 database")
	}
	source, versions := historicalOperationMigrations(t)
	// The managed handoff requires fsync=on. Use the existing managed Up
	// fixture, which starts its own PostgreSQL with that setting.
	dsn := startManagedUpPostgreSQL(t)
	observer := historicalOperationDatabase(t, dsn, source, versions)

	assertRefused := func(t *testing.T, want error) {
		t.Helper()
		parent, ticket := managedUpTestParent(t, dsn, false)
		require.NoError(t, parent.QueryRow(t.Context(), managedUpLedgerQuery).Scan(&ticket.Ledger))
		require.True(t, managedUpDigest(ticket.Ledger))

		before := historicalOperationSnapshot(t, observer)
		err := managedUpTestRun(t, dsn, ticket, migrations.FS)
		require.ErrorIs(t, err, want)
		require.Equal(t, exitFinding, exitCodeFor(err))
		historicalOperationAssertUnchanged(t, before, historicalOperationSnapshot(t, observer))
		require.NoError(t, parent.Close(t.Context()))
	}
	if !t.Run("foreign-199-ledger", func(t *testing.T) {
		assertRefused(t, errManagedUpVersion)
	}) {
		return
	}
	t.Run("foreign-200-origin", func(t *testing.T) {
		// The execution origin is present after historical Up. The current
		// managed migrator requires its corresponding current version.
		require.NoError(t, historicalOperationCLI(t, source, dsn, "up"))
		historicalOperationAssertVersions(t, observer, versions)
		historicalOperationAssertInstalled(t, observer)
		assertRefused(t, errManagedUpOrigin)
	})
}

func historicalOperationDatabase(t *testing.T, dsn string, source fstest.MapFS, versions []int64) *pgx.Conn {
	t.Helper()
	clearAddressEnv(t)
	conn := managedUpTestConn(t, dsn)
	var serverVersion int
	require.NoError(t, conn.QueryRow(t.Context(), "SELECT current_setting('server_version_num')::integer").Scan(&serverVersion))
	require.Equal(t, 16, serverVersion/10000)
	predecessor := maps.Clone(source)
	delete(predecessor, historicalOperationFile)
	require.NoError(t, historicalOperationCLI(t, predecessor, dsn, "up"))
	historicalOperationAssertVersions(t, conn, versions[:199+1])

	managedUpTestExec(t, conn, `INSERT INTO kaname.operations(id,description,done,metadata_type,metadata_data)
		VALUES ('historical-operation-pending','synthetic interrupted operation',false,'fixture',decode('01','hex')),
		       ('historical-operation-terminal','synthetic completed operation',true,'fixture',decode('02','hex'))`)
	// PostgreSQL sequence changes survive rollback, so even an attempted
	// DDL followed by an error increments this database-local witness.
	managedUpTestExec(t, conn, `CREATE SEQUENCE public.historical_operation_ddl_starts;
		CREATE FUNCTION public.historical_operation_record_ddl() RETURNS event_trigger
		LANGUAGE plpgsql AS $body$
		BEGIN PERFORM pg_catalog.nextval('public.historical_operation_ddl_starts'); END
		$body$;
		CREATE EVENT TRIGGER historical_operation_ddl_start ON ddl_command_start
		EXECUTE FUNCTION public.historical_operation_record_ddl()`)
	managedUpTestExec(t, conn, "CREATE TABLE public.historical_operation_ddl_control (id integer)")
	require.EqualValues(t, 1, historicalOperationDDL(t, conn), "the DDL witness counts an actual command")
	managedUpTestExec(t, conn, "DROP TABLE public.historical_operation_ddl_control")
	return conn
}

func historicalOperationCLI(t *testing.T, source fs.FS, dsn string, args ...string) error {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	cmd := newRootCmd(source)
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)
	cmd.SetArgs(append([]string{"--dsn", dsn}, args...))
	return cmd.ExecuteContext(ctx)
}

func historicalOperationRequireSQLState(t *testing.T, err error, state string) {
	t.Helper()
	var pgErr *pgconn.PgError
	require.ErrorAs(t, err, &pgErr)
	require.Equal(t, state, pgErr.Code)
	require.Equal(t, exitFinding, exitCodeFor(err))
}

func historicalOperationAssertVersions(t *testing.T, conn *pgx.Conn, want []int64) {
	t.Helper()
	var applied, all int64
	var versions []int64
	require.NoError(t, conn.QueryRow(t.Context(), `SELECT count(*) FILTER (WHERE is_applied),count(*),
		array_agg(version_id ORDER BY id) FROM ONLY public.goose_db_version`).Scan(&applied, &all, &versions))
	require.EqualValues(t, len(want), applied)
	require.Equal(t, applied, all)
	require.Equal(t, want, versions)
}

func historicalOperationAssertInstalled(t *testing.T, conn *pgx.Conn) {
	t.Helper()
	var reviewPending, signedTriggers, hasPendingIndex bool
	require.NoError(t, conn.QueryRow(t.Context(), `SELECT response_review_pending AND operation_approved_epoch IS NULL
		AND operation_epoch IS NOT NULL AND operation_attachment IS NULL
		AND (operation_instance,operation_timeline)=(SELECT instance_id,primary_timeline FROM kaname.operation_execution_instance),
		kaname._authority_metadata_user_operation_triggers_v1(),
		to_regclass('kaname.operations_pending_execution') IS NOT NULL
		FROM ONLY kaname.delivery_protocol WHERE singleton`).Scan(&reviewPending, &signedTriggers, &hasPendingIndex))
	require.True(t, reviewPending, "historical Up keeps review pending and binds the epoch to this database origin")
	require.True(t, signedTriggers)
	require.True(t, hasPendingIndex)

	var untracked bool
	require.NoError(t, conn.QueryRow(t.Context(), `SELECT bool_and(execution_due_at IS NULL AND execution_token IS NULL
		AND execution_started_at IS NULL AND execution_effect IS NULL AND execution_review IS NULL
		AND execution_instance IS NULL AND execution_epoch IS NULL)
		FROM ONLY kaname.operations`).Scan(&untracked))
	require.True(t, untracked, "the predecessor operations keep their original evidence")
}

func historicalOperationDDL(t *testing.T, conn *pgx.Conn) int64 {
	t.Helper()
	var attempts int64
	require.NoError(t, conn.QueryRow(t.Context(), `SELECT CASE WHEN is_called THEN last_value ELSE 0 END
		FROM public.historical_operation_ddl_starts`).Scan(&attempts))
	return attempts
}

func historicalOperationSourceRows(t *testing.T, conn *pgx.Conn) string {
	t.Helper()
	return historicalOperationRows(t, conn, "kaname", "operations", []string{
		"execution_due_at", "execution_token", "execution_started_at", "execution_effect",
		"execution_review", "execution_instance", "execution_epoch",
	})
}

func historicalOperationRows(t *testing.T, conn *pgx.Conn, schema, name string, ignore []string) string {
	t.Helper()
	var rows string
	require.NoError(t, conn.QueryRow(t.Context(), `SELECT coalesce(jsonb_agg(v ORDER BY v::text),'[]')::text
		FROM (SELECT jsonb_build_array(xmin::text,to_jsonb(r)-coalesce($1::text[],ARRAY[]::text[])) AS v
		FROM ONLY `+pgx.Identifier{schema, name}.Sanitize()+` r) s`, ignore).Scan(&rows))
	return rows
}

type historicalOperationState struct {
	catalog        map[string]string
	rows           map[string]string
	ddl, ledgerSeq int64
	ledgerSeqUsed  bool
}

func historicalOperationSnapshot(t *testing.T, conn *pgx.Conn) historicalOperationState {
	t.Helper()
	state := historicalOperationState{
		catalog: historicalOperationCatalog(t, conn),
		ddl:     historicalOperationDDL(t, conn),
		rows:    make(map[string]string),
	}
	require.NoError(t, conn.QueryRow(t.Context(), `SELECT last_value,is_called
		FROM public.goose_db_version_id_seq`).Scan(&state.ledgerSeq, &state.ledgerSeqUsed))
	for _, table := range [][2]string{
		{"public", "goose_db_version"},
		{"kaname", "operations"},
		{"kaname", "delivery_protocol"},
		{"kaname", "operation_admissions"},
		{"kaname", "operation_live_instances"},
		{"kaname", "resource_mirror"},
		{"kaname_reconcile", "operation_transfer_receipt"},
		{"kaname_reconcile", "operation_revocation"},
	} {
		name := pgx.Identifier{table[0], table[1]}.Sanitize()
		var exists bool
		require.NoError(t, conn.QueryRow(t.Context(), "SELECT to_regclass($1) IS NOT NULL", name).Scan(&exists))
		if exists {
			state.rows[name] = historicalOperationRows(t, conn, table[0], table[1], nil)
		}
	}
	return state
}

func historicalOperationCatalog(t *testing.T, conn *pgx.Conn) map[string]string {
	t.Helper()
	// Compare named logical objects, including live column order. PostgreSQL
	// keeps physical slots for dropped columns and allocates new slots on Up.
	rows, err := conn.Query(t.Context(), `WITH namespaces AS (
		SELECT * FROM pg_namespace WHERE nspname IN ('public','kaname') OR left(nspname,7)='kaname_'
	), relations AS (
		SELECT c.*,format('%I.%I',n.nspname,c.relname) AS qualified
		FROM pg_class c JOIN namespaces n ON n.oid=c.relnamespace
	), catalog(name, definition) AS (
		SELECT 'schema '||nspname, jsonb_build_array(pg_get_userbyid(nspowner),nspacl) FROM namespaces
		UNION ALL
		SELECT 'relation '||qualified, jsonb_build_array(relkind,pg_get_userbyid(relowner),relacl,relpersistence,
			relrowsecurity,relforcerowsecurity,
			CASE WHEN relkind IN ('i','I') THEN pg_get_indexdef(oid) WHEN relkind IN ('v','m') THEN pg_get_viewdef(oid) END)
		FROM relations
		UNION ALL
		SELECT 'column '||r.qualified||'.'||quote_ident(a.attname),
			jsonb_build_array(row_number() OVER (PARTITION BY r.oid ORDER BY a.attnum),
				format_type(a.atttypid,a.atttypmod),a.attnotnull,a.attidentity,a.attgenerated,a.attacl,pg_get_expr(d.adbin,d.adrelid))
		FROM pg_attribute a JOIN relations r ON r.oid=a.attrelid LEFT JOIN pg_attrdef d
			ON (d.adrelid,d.adnum)=(a.attrelid,a.attnum)
		WHERE a.attnum>0 AND NOT a.attisdropped AND r.relkind NOT IN ('i','I')
		UNION ALL
		SELECT 'function '||format('%I.%I(%s)',n.nspname,p.proname,pg_get_function_identity_arguments(p.oid)),
			jsonb_build_array(pg_get_userbyid(p.proowner),pg_get_functiondef(p.oid),p.proacl)
		FROM pg_proc p JOIN namespaces n ON n.oid=p.pronamespace WHERE p.prokind<>'a'
		UNION ALL
		SELECT 'constraint '||r.qualified||'.'||quote_ident(c.conname),
			jsonb_build_array(pg_get_constraintdef(c.oid),c.convalidated)
		FROM pg_constraint c JOIN relations r ON r.oid=c.conrelid
		UNION ALL
		SELECT 'trigger '||r.qualified||'.'||quote_ident(g.tgname),jsonb_build_array(pg_get_triggerdef(g.oid),g.tgenabled)
		FROM pg_trigger g JOIN relations r ON r.oid=g.tgrelid WHERE NOT g.tgisinternal
		UNION ALL
		SELECT 'default ACL '||pg_get_userbyid(d.defaclrole)||'.'||coalesce(n.nspname,'')||'.'||d.defaclobjtype::text,
			to_jsonb(d.defaclacl)
		FROM pg_default_acl d LEFT JOIN namespaces n ON n.oid=d.defaclnamespace
		WHERE d.defaclnamespace=0 OR n.oid IS NOT NULL
	) SELECT name,encode(sha256(convert_to(definition::text,'UTF8')),'hex') FROM catalog`)
	require.NoError(t, err)
	defer rows.Close()
	catalog := make(map[string]string)
	for rows.Next() {
		var name, definition string
		require.NoError(t, rows.Scan(&name, &definition))
		_, duplicate := catalog[name]
		require.False(t, duplicate, "duplicate catalog entry for %s", name)
		catalog[name] = definition
	}
	require.NoError(t, rows.Err())
	require.NotEmpty(t, catalog)
	return catalog
}

func historicalOperationAssertCatalog(t *testing.T, want, got map[string]string) {
	t.Helper()
	for name, definition := range want {
		require.Equal(t, definition, got[name], "definition, owner or ACL for %s", name)
	}
	require.Len(t, got, len(want), "unexpected objects in catalog")
}

func historicalOperationAssertUnchanged(t *testing.T, before, after historicalOperationState) {
	t.Helper()
	require.Equal(t, before.ddl, after.ddl, "the refused command attempted DDL")
	require.Equal(t, before.ledgerSeq, after.ledgerSeq, "the refused command advanced the ledger sequence")
	require.Equal(t, before.ledgerSeqUsed, after.ledgerSeqUsed)
	for name, rows := range before.rows {
		require.Equal(t, rows, after.rows[name], "the refused command changed source rows in %s", name)
	}
	require.Len(t, after.rows, len(before.rows))
	historicalOperationAssertCatalog(t, before.catalog, after.catalog)
}
