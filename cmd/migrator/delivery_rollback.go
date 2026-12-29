// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/pressly/goose/v3"

	"github.com/PRO-Robotech/corelib/migratorcli"
	"github.com/PRO-Robotech/corelib/tokenpolicy"
	"github.com/PRO-Robotech/kaname/internal/migrations"
)

const (
	deliveryProtocolVersion          = 20261228044112
	deliveryFenceVersion             = 20261228044116
	userUnblockReservationVersion    = 20261228044120
	bindingVerificationVersion       = 20261228044256
	invitationDeliveryVersion        = 20261228044259
	registrationOrderVersion         = 20261228044302
	registrationCarrierVersion       = 20261228044305
	bearerLetterRetentionVersion     = 20261228044308
	roleOutputReservationVersion     = 20261228044311
	bindingPublicationFullVersion    = 20261228044314
	bindingAccountCreateVersion      = 20261228044317
	bindingInviteConfirmationVersion = 20261228044320
	bindingAccountCertificateVersion = 20261228044323
	operationExecutionVersion        = 20261228044326
	registrationSIEMVersion          = 20261228044329
	providerReplacementVersion       = 20261228044332
	bindingEmptyAccountVersion       = 20261228044335
	bindingProjectProjectionVersion  = 20261228044338
	bindingTargetProjectVersion      = 20261229001342
)

// The delivery fence rejects every other backend. Read the baseline and
// registration lineage on the same connection Goose will use for Down.
func runMigrationDown(ctx context.Context, opts *rootOptions, source fs.FS, target string, workersStopped bool) error {
	down := *opts
	down.rollback = true
	var db *sql.DB
	var spec migratorcli.DialectSpec
	notices := migratorcli.NewNoticeRelay(serviceName, os.Stderr)
	open := func(ctx context.Context) error {
		if db != nil {
			return nil
		}
		var err error
		spec, err = migratorcli.ResolveDialectSpec(down.dialect)
		if err != nil {
			return err
		}
		dsn, err := validatedMigrationDSN(&down)
		if err != nil {
			return err
		}
		db, err = migratorcli.OpenDB(ctx, dsn, spec, notices)
		if err != nil {
			return err
		}
		db.SetMaxOpenConns(1)
		return nil
	}
	defer func() {
		if db != nil {
			notices.WriteCensus()
			_ = db.Close()
		}
	}()

	readHead := func(ctx context.Context) (int64, error) {
		if err := open(ctx); err != nil {
			return 0, err
		}
		if err := migratorcli.SetupGoose(source, spec); err != nil {
			return 0, err
		}
		return goose.GetDBVersionContext(ctx, db)
	}
	if err := refuseRollbackOfTheBaseline(ctx, source, target, readHead); err != nil {
		return err
	}
	if err := open(ctx); err != nil {
		return err
	}
	source, err := registrationMigrationSource(ctx, &down, source, target, true, db)
	if err != nil {
		return err
	}
	source, err = deliveryRollbackSource(source, target, workersStopped)
	if err != nil {
		return err
	}
	if err := migratorcli.SetupGoose(source, spec); err != nil {
		return err
	}
	if target == "" {
		return goose.DownContext(ctx, db, defaultMigrationsDir)
	}
	version, err := migratorcli.ParseTargetVersion(target)
	if err != nil {
		return err
	}
	return goose.DownToContext(ctx, db, defaultMigrationsDir, version)
}

// Goose and both lineage checks read the ledger before the transactional
// Down. Bound those reads too, including when another session holds the
// ledger in ACCESS EXCLUSIVE mode. Keep the single resolved DSN source.
func rollbackDSN(dsn string) (string, error) {
	if !strings.HasPrefix(dsn, "postgres://") && !strings.HasPrefix(dsn, "postgresql://") {
		return dsn + " lock_timeout=1s", nil
	}
	u, err := url.Parse(dsn)
	if err != nil {
		return "", errors.New("invalid PostgreSQL rollback connection URL")
	}
	params, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return "", errors.New("invalid PostgreSQL rollback connection parameters")
	}
	limit := params.Get("lock_timeout")
	if strings.Trim(limit, "0123456789") == "" {
		limit += "ms"
	}
	if duration, err := time.ParseDuration(limit); err == nil && duration > 0 && duration <= time.Second {
		return dsn, nil
	}
	params.Set("lock_timeout", "1s")
	u.RawQuery = params.Encode()
	return u.String(), nil
}

type deliveryRollbackStep struct {
	version int64
	file    string
	tables  []string
}

var deliveryRollbackSteps = []deliveryRollbackStep{
	{bindingTargetProjectVersion, "20261229001342_binding_target_project.sql", []string{"operations", "delivery_protocol"}},
	{bindingProjectProjectionVersion, "20261228044338_binding_project_projection.sql", []string{"operations", "delivery_protocol"}},
	{bindingEmptyAccountVersion, "20261228044335_binding_empty_account.sql", []string{"operations", "delivery_protocol"}},
	{providerReplacementVersion, "20261228044332_provider_replacement_order.sql", []string{"operations", "delivery_protocol"}},
	{registrationSIEMVersion, "20261228044329_registration_siem.sql", []string{"operations", "delivery_protocol", "audit_outbox", "audit_outbox_sink_deliveries", "workload_siem_budget"}},
	{operationExecutionVersion, "20261228044326_operation_execution.sql", []string{"operations", "delivery_protocol"}},
	{bindingAccountCertificateVersion, "20261228044323_binding_account_certificate.sql", nil},
	{bindingInviteConfirmationVersion, "20261228044320_binding_invite_confirmation_delta.sql", []string{"binding_invite_confirmation_delta"}},
	{bindingAccountCreateVersion, "20261228044317_binding_account_create_delta.sql", []string{"binding_account_create_delta"}},
	{bindingPublicationFullVersion, "20261228044314_binding_publication_full.sql", nil},
	{roleOutputReservationVersion, "20261228044311_role_output_reservation.sql", nil},
	{bearerLetterRetentionVersion, "20261228044308_bearer_letter_retention.sql", []string{"invite_mail_outbox"}},
	{registrationCarrierVersion, "20261228044305_registration_carrier.sql", nil},
	{registrationOrderVersion, "20261228044302_registration_order.sql", nil},
	{invitationDeliveryVersion, "20261228044259_invitation_delivery.sql", nil},
	// The verification journal must survive if a later delivery preflight
	// refuses the same request. Both cuts drain authority before the ledger.
	{bindingVerificationVersion, "20261228044256_binding_verification_delta.sql", []string{"binding_verification_delta"}},
	// A targeted rollback past the reservation change must not revert its
	// two catalog pins before the delivery and key preflights have passed.
	{userUnblockReservationVersion, "20261228044120_user_unblock_effect_reservation.sql", nil},
	{20261228044119, "20261228044119_signing_retirement_observation.sql", []string{"token_signing_keys"}},
	{20261228044118, "20261228044118_operation_response_review.sql", []string{"operations", "delivery_protocol"}},
	{20261228044117, "20261228044117_recovery_address_generation.sql", []string{"recovery_dispatch", "users"}},
	{deliveryFenceVersion, "20261228044116_delivery_fence.sql", []string{
		"delivery_protocol", "audit_outbox", "audit_delivery", "invite_mail_outbox", "invite_mail_delivery",
	}},
	{20261228044115, "20261228044115_recovery_dispatch.sql", []string{"recovery_dispatch"}},
	{20261228044114, "20261228044114_audit_delivery.sql", []string{
		"delivery_protocol", "audit_outbox", "audit_delivery", "invite_mail_outbox", "invite_mail_delivery",
	}},
	{20261228044113, "20261228044113_invite_mail_delivery.sql", []string{
		"delivery_protocol", "invite_mail_outbox", "invite_mail_delivery",
	}},
	{deliveryProtocolVersion, "20261228044112_delivery_protocol.sql", []string{"delivery_protocol"}},
}

var deliveryRollbackTables = []struct {
	name string
	debt string
}{
	{"operations", ""},
	{"token_signing_keys", ""},
	{"delivery_protocol", ""},
	{"audit_outbox", ""},
	{"audit_outbox_sink_deliveries", ""},
	{"workload_siem_budget", ""},
	{"audit_delivery", "resolve outstanding audit attempts before rollback"},
	{"invite_mail_outbox", ""},
	{"invite_mail_delivery", "resolve pending mail delivery stamps before rollback"},
	{"recovery_dispatch", "drain recovery requests before rollback"},
	{"users", ""},
}

// Goose commits each SQL migration separately. For these dependent delivery
// migrations, present the requested suffix as one transactional Down so that
// the preflight, original DDL and ledger updates use the same locks and commit.
// The FS overlay is used only by down and leaves earlier migrations to Goose.
type deliveryRollbackFS struct {
	fs.FS
	target                 int64
	single                 bool
	deliveryWorkersStopped bool
}

func deliveryRollbackSource(source fs.FS, target string, deliveryWorkersStopped bool) (fs.FS, error) {
	var version int64
	if target != "" {
		var err error
		version, err = migratorcli.ParseTargetVersion(target)
		if err != nil {
			return nil, err
		}
	}
	return deliveryRollbackFS{FS: source, target: version, single: target == "", deliveryWorkersStopped: deliveryWorkersStopped}, nil
}

func (f deliveryRollbackFS) Open(name string) (fs.File, error) {
	first := slices.IndexFunc(deliveryRollbackSteps, func(step deliveryRollbackStep) bool { return step.file == name })
	if first < 0 || (!f.single && deliveryRollbackSteps[first].version <= f.target) {
		return f.FS.Open(name)
	}
	oldest := deliveryRollbackSteps[first].version - 1
	if !f.single {
		oldest = max(f.target, deliveryProtocolVersion-1)
	}

	var bodies bytes.Buffer
	var head []byte
	var versions []string
	var tables []string
	var removeFence, drainAuthority bool
	var letterGuard, registrationQueueGuard []byte
	for _, step := range deliveryRollbackSteps[first:] {
		if step.version <= oldest {
			break
		}
		body, err := fs.ReadFile(f.FS, step.file)
		if err != nil {
			return nil, err
		}
		sections, ok := migrations.LocateMigrationSections(body)
		if !ok || !transactionalDeliveryMigration(body) {
			return nil, fmt.Errorf("%s: expected one transactional Goose Up and Down", step.file)
		}
		version := fmt.Sprint(step.version)
		down := body[sections.DownBody:]
		if step.version == bearerLetterRetentionVersion {
			// Move the same lock and debt check ahead of every Down in the
			// group. A non-bearer delivery can survive this particular cut.
			cut := bytes.Index(down, []byte("ALTER TRIGGER bearer_letter_retention "))
			if cut < 0 || !bytes.Contains(down[:cut], []byte("DO $retention$")) ||
				!bytes.Contains(down[:cut], []byte("IN ACCESS EXCLUSIVE MODE NOWAIT")) {
				return nil, fmt.Errorf("%s: missing bearer letter preflight", step.file)
			}
			letterGuard, down = down[:cut], down[cut:]
		}
		if step.version == 20261228044113 {
			// A new CLI can also start from an intermediate rollback where
			// only the compatibility guard survived the earlier downgrade.
			bodies.WriteString(`
DROP TRIGGER IF EXISTS bearer_letter_retention_legacy ON kaname.invite_mail_outbox;
DROP FUNCTION IF EXISTS kaname.guard_bearer_letter_retention_v1();
DROP FUNCTION IF EXISTS kaname.bearer_letter_deadline_v1(text,jsonb,text,timestamptz);
`)
		}
		switch step.version {
		case bindingEmptyAccountVersion, bindingProjectProjectionVersion, bindingTargetProjectVersion:
			// The single migration can wait for admitted writers. In a CLI
			// rollback we already take AUTH before Goose and debt locks; keep
			// the CLI's shorter DDL timeout for the entire requested range.
			remainder, ok := bytes.CutPrefix(bytes.TrimLeft(down, " \r\t\n"), []byte("SET LOCAL lock_timeout = '10s';\n"))
			if !ok || !bytes.HasPrefix(remainder, []byte("SELECT kaname.authority_protocol_require_owner();\nSELECT pg_catalog.pg_advisory_xact_lock(1262569283,0);\n")) {
				return nil, fmt.Errorf("%s: expected binding authority guard", step.file)
			}
			down = remainder
		case bindingVerificationVersion, bindingPublicationFullVersion, bindingAccountCreateVersion,
			bindingInviteConfirmationVersion, bindingAccountCertificateVersion, registrationSIEMVersion:
			// The original drain requires a fresh transaction. Move it to
			// the front of the combined request and verify its complete lock
			// set here, immediately before the original catalog checks.
			remainder, ok := bytes.CutPrefix(bytes.TrimLeft(down, " \r\t\n"), []byte("SELECT kaname.authority_protocol_drain();\n"))
			if !ok {
				return nil, fmt.Errorf("%s: expected initial authority drain", step.file)
			}
			bodies.WriteString("SELECT kaname.authority_protocol_require_drain();\n")
			down = remainder
			drainAuthority = true
		}
		if step.version == registrationSIEMVersion {
			const start = migrations.SectionMarkerStem + "StatementBegin\nDO $registration_siem_queue$\n"
			const end = "$registration_siem_queue$;\n" + migrations.SectionMarkerStem + "StatementEnd\n"
			prefix, queue, found := bytes.Cut(down, []byte(start))
			guard, remainder, ended := bytes.Cut(queue, []byte(end))
			if !found || !ended || !bytes.Contains(guard, []byte("pg_catalog.pg_try_advisory_xact_lock(1262569344,0)")) {
				return nil, fmt.Errorf("%s: expected registration SIEM queue guard", step.file)
			}
			registrationQueueGuard = down[len(prefix) : len(down)-len(remainder)]
			bodies.Write(prefix)
			down = remainder
		}
		bodies.Write(down)
		bodies.WriteByte('\n')
		if len(versions) == 0 {
			head = body[:sections.DownBody]
		} else {
			// Match Goose's PostgreSQL Down ledger operation for each extra step.
			fmt.Fprintf(&bodies, "\nDELETE FROM goose_db_version WHERE version_id=%s;\n", version)
		}
		versions = append(versions, version)
		tables = append(tables, step.tables...)
		removeFence = removeFence || step.version == deliveryFenceVersion
	}
	predecessor, err := deliveryRollbackPredecessor(f.FS, oldest)
	if err != nil {
		return nil, err
	}
	info, err := fs.Stat(f.FS, name)
	if err != nil {
		return nil, err
	}
	var result bytes.Buffer
	result.Write(head)
	f.writeDeliveryRollbackPreflight(&result, oldest, predecessor, versions, tables, removeFence, drainAuthority,
		deliveryRollbackSteps[first].version, registrationQueueGuard)
	result.Write(letterGuard)
	result.Write(bodies.Bytes())
	return &migrationSourceFile{Reader: bytes.NewReader(result.Bytes()), info: migrationSourceInfo{FileInfo: info, size: int64(result.Len())}}, nil
}

// The caller's target may fall between files, or below this overlay's
// range. The last file at or below the effective bound must stay applied.
func deliveryRollbackPredecessor(source fs.FS, bound int64) (int64, error) {
	files, err := fs.Glob(source, "*.sql")
	if err != nil {
		return 0, err
	}
	var predecessor int64
	for _, file := range files {
		version, err := goose.NumericComponent(file)
		if err != nil {
			return 0, err
		}
		if version <= bound {
			predecessor = max(predecessor, version)
		}
	}
	return predecessor, nil
}

func transactionalDeliveryMigration(body []byte) bool {
	for line := range bytes.Lines(body) {
		comment, ok := strings.CutPrefix(strings.TrimSpace(string(line)), "--")
		if !ok {
			continue
		}
		_, command, ok := strings.Cut(comment, "+goose")
		if !ok {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(command)) {
		case "up", "down", "statementbegin", "statementend":
		default:
			return false
		}
	}
	return true
}

// Binding snapshots can read dependency tables before entering the authority
// protocol, and in a different order from the lifecycle drain. Never wait
// with a partially acquired set. Mirror the owner, freshness and guard checks
// of the 20261113190000 drain. The original Down still requires every lock.
func writeRollbackAuthority(w *bytes.Buffer) {
	w.WriteString(migrations.SectionMarkerStem + "StatementBegin\n")
	w.WriteString(`DO $delivery_authority$
DECLARE
    previous_path text := pg_catalog.current_setting('search_path');
    expected text[];
    dependency text;
    actual text[];
    complete boolean;
BEGIN
    PERFORM pg_catalog.set_config('search_path','pg_catalog,pg_temp',true);
    PERFORM kaname.authority_protocol_require_owner();
    expected := kaname.authority_protocol_tables();
    IF pg_catalog.current_setting('transaction_isolation') <> 'read committed'
       OR pg_catalog.pg_current_xact_id_if_assigned() IS NOT NULL
       OR EXISTS (SELECT FROM pg_catalog.pg_locks WHERE pid=pg_catalog.pg_backend_pid()
                  AND (locktype='advisory' OR (locktype='relation' AND mode<>'AccessShareLock'))) THEN
        RAISE EXCEPTION 'authority drain requires fresh transaction' USING ERRCODE='25001';
    END IF;
    IF NOT pg_catalog.pg_try_advisory_xact_lock(1262569283, 0) THEN
        RAISE EXCEPTION 'rollback authority protocol is busy' USING ERRCODE='55P03';
    END IF;
    BEGIN
        FOREACH dependency IN ARRAY expected LOOP
            EXECUTE pg_catalog.format('LOCK TABLE kaname.%I IN ACCESS EXCLUSIVE MODE NOWAIT', dependency);
        END LOOP;
    EXCEPTION WHEN lock_not_available THEN
        RAISE EXCEPTION 'rollback authority dependencies are busy' USING ERRCODE='55P03';
    END;

    SELECT pg_catalog.array_agg(name ORDER BY name COLLATE pg_catalog."C"),
           pg_catalog.bool_and(statements=1 AND rows_guarded=1)
      INTO actual, complete
      FROM (
        SELECT c.relname::text AS name,
            count(*) FILTER (WHERE t.tgfoid='kaname.authority_protocol_statement_guard()'::regprocedure
                AND t.tgtype=62 AND t.tgenabled IN ('O','A') AND NOT t.tgisinternal) AS statements,
            count(*) FILTER (WHERE t.tgfoid='kaname.authority_protocol_row_guard()'::regprocedure
                AND t.tgtype=31 AND t.tgenabled IN ('O','A') AND NOT t.tgisinternal) AS rows_guarded
        FROM pg_catalog.pg_trigger t JOIN pg_catalog.pg_class c ON c.oid=t.tgrelid
        JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
        WHERE n.nspname='kaname'
          AND t.tgfoid IN ('kaname.authority_protocol_statement_guard()'::regprocedure,
                           'kaname.authority_protocol_row_guard()'::regprocedure)
        GROUP BY c.relname
      ) AS guards;
    IF actual IS DISTINCT FROM expected THEN
        RAISE EXCEPTION 'authority guard footprint changed' USING ERRCODE='55000';
    END IF;
    IF complete IS NOT TRUE THEN
        RAISE EXCEPTION 'authority guards are incomplete or disabled' USING ERRCODE='55000';
    END IF;
    PERFORM pg_catalog.set_config('search_path',previous_path,true);
END
$delivery_authority$;
`)
	w.WriteString(migrations.SectionMarkerStem + "StatementEnd\n")
}

// Lock only the journals being removed. The two trigger drops also need
// the epoch table, which is outside the shared authority guard set. Resolve
// the names only once the locked ledger has confirmed the expected suffix.
func writeRollbackDependencies(w *bytes.Buffer, affected []string) {
	var locks []string
	if slices.Contains(affected, "binding_invite_confirmation_delta") || slices.Contains(affected, "binding_account_create_delta") {
		locks = append(locks, "kaname.authority_binding_epoch")
	}
	for _, journal := range []string{"binding_invite_confirmation_delta", "binding_account_create_delta", "binding_verification_delta"} {
		if slices.Contains(affected, journal) {
			locks = append(locks, "kaname_reconcile."+journal)
		}
	}
	if len(locks) == 0 {
		return
	}
	w.WriteString(migrations.SectionMarkerStem + "StatementBegin\n")
	fmt.Fprintf(w, `DO $delivery_dependencies$
BEGIN
    LOCK TABLE %s IN ACCESS EXCLUSIVE MODE NOWAIT;
EXCEPTION WHEN lock_not_available THEN
    RAISE EXCEPTION 'rollback authority dependencies are busy' USING ERRCODE='55P03';
END
$delivery_dependencies$;
`, strings.Join(locks, ", "))
	w.WriteString(migrations.SectionMarkerStem + "StatementEnd\n")
}

func (f deliveryRollbackFS) writeDeliveryRollbackPreflight(
	w *bytes.Buffer, oldest, predecessor int64, versions, affected []string,
	removeFence, drainAuthority bool, latest int64, registrationQueueGuard []byte,
) {
	// An exclusive ledger lock permits status reads and rejects competing writes.
	// Verify the actual history under the lock, including the head that must
	// remain applied after the generated plan.
	w.WriteString("SET TRANSACTION ISOLATION LEVEL READ COMMITTED;\n")
	// NOWAIT covers the listed relations. PostgreSQL also locks dependent
	// objects during DDL, including the sequence owned by recovery_dispatch.
	w.WriteString("SET LOCAL lock_timeout = '1s';\n")
	// Invitation, binding and unblock writers enter authority before relation locks.
	// Follow that order for the whole group, including the locks taken by preflight.
	if drainAuthority {
		writeRollbackAuthority(w)
	} else if (latest >= bindingTargetProjectVersion && oldest < bindingTargetProjectVersion) ||
		(latest >= bindingProjectProjectionVersion && oldest < bindingProjectProjectionVersion) ||
		(latest >= bindingEmptyAccountVersion && oldest < bindingEmptyAccountVersion) ||
		(latest >= providerReplacementVersion && oldest < providerReplacementVersion) ||
		(latest >= roleOutputReservationVersion && oldest < roleOutputReservationVersion) ||
		(latest >= bearerLetterRetentionVersion && oldest < bearerLetterRetentionVersion) ||
		(latest >= registrationCarrierVersion && oldest < registrationCarrierVersion) ||
		(latest >= registrationOrderVersion && oldest < registrationOrderVersion) ||
		(latest >= invitationDeliveryVersion && oldest < invitationDeliveryVersion) ||
		(latest >= userUnblockReservationVersion && oldest < userUnblockReservationVersion) {
		w.WriteString(migrations.SectionMarkerStem + "StatementBegin\n")
		w.WriteString(`DO $delivery_authority$
BEGIN
    IF NOT pg_catalog.pg_try_advisory_xact_lock(1262569283, 0) THEN
        RAISE EXCEPTION 'rollback authority protocol is busy' USING ERRCODE='55P03';
    END IF;
END
$delivery_authority$;
`)
		w.WriteString(migrations.SectionMarkerStem + "StatementEnd\n")
	}
	w.WriteString("LOCK TABLE goose_db_version IN EXCLUSIVE MODE NOWAIT;\n")
	// A competing Down may already have removed a table in our plan.
	// Establish the expected versions before resolving those table names.
	w.WriteString(migrations.SectionMarkerStem + "StatementBegin\n")
	fmt.Fprintf(w, `DO $delivery_history$
BEGIN
    IF (SELECT array_agg(version_id ORDER BY version_id DESC)
        FROM (SELECT DISTINCT ON (version_id) version_id, is_applied FROM goose_db_version
              WHERE version_id >= %d ORDER BY version_id, id DESC) AS latest
        WHERE is_applied) IS DISTINCT FROM ARRAY[%s, %d]::bigint[] THEN
        RAISE EXCEPTION 'delivery rollback requires the expected migration history; inspect status before retrying'
            USING ERRCODE='55000';
    END IF;
END
$delivery_history$;
`, predecessor, strings.Join(versions, ","), predecessor)
	w.WriteString(migrations.SectionMarkerStem + "StatementEnd\n")
	// A v2 registration can hold the queue key while waiting for its identity
	// before ROOT. Keep the SIEM Down's try after ROOT and the locked history,
	// ahead of delivery locks and the first DDL in the whole request.
	w.Write(registrationQueueGuard)
	// Registered operations must remain settled for every rollback
	// starting on the execution protocol, including its new callbacks.
	writeRollbackDependencies(w, affected)
	var locks []string
	for _, table := range deliveryRollbackTables {
		if slices.Contains(affected, table.name) {
			locks = append(locks, "kaname."+table.name)
		}
	}
	if len(locks) > 0 {
		fmt.Fprintf(w, "LOCK TABLE %s IN ACCESS EXCLUSIVE MODE NOWAIT;\n", strings.Join(locks, ", "))
	}
	if latest >= operationExecutionVersion {
		w.WriteString("LOCK TABLE ONLY kaname_reconcile.operation_transfer_receipt IN ACCESS EXCLUSIVE MODE NOWAIT;\n")
	}
	w.WriteString(migrations.SectionMarkerStem + "StatementBegin\n")
	w.WriteString("DO $delivery_rollback$\nBEGIN\n")
	if latest >= operationExecutionVersion {
		w.WriteString(`    IF EXISTS (SELECT FROM ONLY kaname_reconcile.operation_transfer_receipt WHERE target_timeline IS NULL)
        OR NOT EXISTS (SELECT FROM ONLY kaname.delivery_protocol WHERE singleton AND operation_seal IS NULL
        AND (operation_instance,operation_timeline)=(SELECT instance_id,primary_timeline FROM kaname.operation_execution_instance)) THEN
        RAISE EXCEPTION 'resolve operation transfer before rollback' USING ERRCODE='55000';
    END IF;
    IF EXISTS (SELECT FROM ONLY kaname.operations WHERE NOT done) THEN
        RAISE EXCEPTION 'resolve pending operations before rollback' USING ERRCODE='55000';
    END IF;
`)
	}
	for _, table := range deliveryRollbackTables {
		if table.debt != "" && slices.Contains(affected, table.name) {
			fmt.Fprintf(w, "    IF EXISTS (SELECT FROM kaname.%s) THEN\n        RAISE EXCEPTION '%s' USING ERRCODE='55000';\n    END IF;\n", table.name, table.debt)
		}
	}
	if slices.Contains(affected, "token_signing_keys") {
		fmt.Fprintf(w, `    IF EXISTS (SELECT FROM ONLY kaname.token_signing_keys WHERE state='RETIRED'
               AND (retirement_seen_at IS NULL OR greatest(created_at,activated_at,retired_at,retirement_seen_at)
                    > clock_timestamp() - interval '%d seconds')) THEN
        RAISE EXCEPTION 'complete the observed signing key retirement window before rollback' USING ERRCODE='55000';
    END IF;
`, tokenpolicy.KeyRemovalGrace/time.Second)
	}
	if removeFence {
		// PostgreSQL can hide backend_type from the migration owner. A
		// client still has a visible session user, unlike autovacuum.
		w.WriteString(`    PERFORM pg_catalog.pg_stat_clear_snapshot();
    IF EXISTS (SELECT FROM pg_catalog.pg_stat_activity
               WHERE datname=pg_catalog.current_database() AND pid<>pg_catalog.pg_backend_pid()
                 AND (backend_type='client backend' OR (backend_type IS NULL AND usesysid IS NOT NULL))) THEN
        RAISE EXCEPTION 'close the other database client connections before removing the delivery fence'
            USING ERRCODE='55000';
    END IF;
`)
		// A disconnected worker might still be in transport. The schema owner
		// must keep every delivery generation stopped through the change.
		if !f.deliveryWorkersStopped {
			w.WriteString(`    RAISE EXCEPTION 'stop all delivery workers and reconcile external attempts, then pass --confirm-delivery-workers-stopped'
        USING ERRCODE='55000';
`)
		}
	}
	w.WriteString("END\n$delivery_rollback$;\n")
	w.WriteString(migrations.SectionMarkerStem + "StatementEnd\n")
}
