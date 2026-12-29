// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"net"
	"os"
	"strings"

	"github.com/pressly/goose/v3"

	"github.com/PRO-Robotech/corelib/dropguard"
	"github.com/PRO-Robotech/corelib/migratorcli"
)

const managedUpEnv = "KANAME_MANAGED_UP_V1"

var (
	errManagedUpCommand        = errors.New("managed migration requires full PostgreSQL up")
	errManagedUpTicket         = errors.New("invalid managed migration handoff")
	errManagedUpTarget         = errors.New("managed migration database identity or write settings differ")
	errManagedUpOwner          = errors.New("managed migration parent does not hold the handoff locks")
	errManagedUpBarrier        = errors.New("managed migration barrier is busy")
	errManagedUpLedger         = errors.New("managed migration ledger differs")
	errManagedUpVersion        = errors.New("managed migration ledger contains a foreign active version")
	errManagedUpLedgerHistory  = errors.New("managed migration cannot reapply a version whose latest legacy ledger row is inactive")
	errManagedUpLedgerRelation = errors.New("managed migration requires a standalone Goose ledger table")
	errManagedUpOrigin         = errors.New("managed migration operation origin is not active and attached")
)

type managedUpTicket struct {
	ParentPID        int32
	Challenge        int64
	Reserved         bool
	DatabaseOID      uint32
	RoleOID          uint32
	PostmasterMicros int64
	Host             string
	Port             int32
	Ledger           string
	Binding          string
}

// decodeManagedFields rejects missing, duplicate, mis-cased and null
// fields. Only explicitly optional fields may be omitted.
func decodeManagedFields(raw string, keys map[string]any, optional ...string) bool {
	d := json.NewDecoder(strings.NewReader(raw))
	if token, err := d.Token(); err != nil || token != json.Delim('{') {
		return false
	}
	for d.More() {
		token, err := d.Token()
		key, ok := token.(string)
		dst, known := keys[key]
		if err != nil || !ok || !known {
			return false
		}
		delete(keys, key)
		var value json.RawMessage
		if err := d.Decode(&value); err != nil || string(value) == "null" || json.Unmarshal(value, dst) != nil {
			return false
		}
	}
	if token, err := d.Token(); err != nil || token != json.Delim('}') {
		return false
	}
	if _, err := d.Token(); !errors.Is(err, io.EOF) {
		return false
	}
	for _, k := range optional {
		delete(keys, k)
	}
	return len(keys) == 0
}

func parseManagedUpTicket(raw string) (managedUpTicket, error) {
	var t managedUpTicket
	keys := map[string]any{
		"parentPid": &t.ParentPID, "challenge": &t.Challenge, "reserved": &t.Reserved,
		"databaseOID": &t.DatabaseOID, "roleOID": &t.RoleOID, "postmasterMicros": &t.PostmasterMicros,
		"host": &t.Host, "port": &t.Port, "ledger": &t.Ledger, "binding": &t.Binding,
	}
	if !decodeManagedFields(raw, keys) {
		return managedUpTicket{}, errManagedUpTicket
	}
	if t.ParentPID <= 0 || t.Challenge <= 0 || t.DatabaseOID == 0 || t.RoleOID == 0 ||
		t.PostmasterMicros <= 0 || net.ParseIP(t.Host) == nil || t.Port <= 0 || t.Port > 65535 ||
		(t.Ledger != "" && !managedUpDigest(t.Ledger)) || !managedUpDigest(t.Binding) {
		return managedUpTicket{}, errManagedUpTicket
	}
	return t, nil
}

func managedUpDigest(s string) bool {
	if len(s) != 64 {
		return false
	}
	return strings.Trim(s, "0123456789abcdef") == ""
}

func runManagedUp(ctx context.Context, opts *rootOptions, source fs.FS, raw string) error {
	ticket, err := parseManagedUpTicket(raw)
	if err != nil {
		return err
	}
	dsn, err := validatedMigrationDSN(opts)
	if err != nil {
		return err
	}
	if err := (migratorcli.RunnerPreconditions{
		Service: serviceName, DialectSet: true, DialectSpecName: defaultDialect,
		DSN: dsn, DSNExtraSources: dsnExtraSources, MigrationsFSSet: source != nil, MigrationsDir: defaultMigrationsDir,
	}).Validate(); err != nil {
		return err
	}

	notices := migratorcli.NewNoticeRelay(serviceName, os.Stderr)
	db, err := openManagedUpDB(ctx, dsn, ticket, notices)
	if err != nil {
		return err
	}
	defer func() {
		notices.WriteCensus()
		_ = db.Close()
	}()

	if err := verifyManagedUpConnection(ctx, db, ticket); err != nil {
		return err
	}
	versions, err := readManagedUpLedger(ctx, db, ticket.Ledger)
	if err != nil {
		return err
	}
	if err := verifyManagedUpOrigin(ctx, db, ticket.Binding, versions); err != nil {
		return err
	}

	source, err = registrationMigrationSource(ctx, opts, source, "", false, db)
	if err != nil {
		return err
	}
	if err := migratorcli.SetupGoose(source, migratorcli.SpecPostgres); err != nil {
		return err
	}
	if err := verifyManagedUpMigrations(source, versions); err != nil {
		return err
	}
	if err := dropguard.Gate(ctx, db, serviceName, source, os.Stderr, dropguard.WholeChain()); err != nil {
		return err
	}
	var binding string
	if err := db.QueryRowContext(ctx, `SELECT pg_catalog.set_config('kaname.operation_attachment',$1,false)`,
		ticket.Binding).Scan(&binding); err != nil {
		return fmt.Errorf("set managed migration operation attachment: %w", err)
	}
	if err := scanManagedUpParent(db.QueryRowContext(ctx, managedUpParentSQL, managedUpParentArgs(ticket)...)); err != nil {
		return err
	}
	return goose.UpContext(ctx, db, defaultMigrationsDir, goose.WithAllowMissing())
}

// Match the launcher's operationLedgerStamp, including the relation OID and
// every historical row. An absent ledger is the only empty stamp.
const managedUpLedgerQuery = `SELECT pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(
	'goose_db_version'::regclass::oid::text || '/' ||
	coalesce(pg_catalog.string_agg(id::text || ':' || version_id::text || ':' || is_applied::text, ',' ORDER BY id),''),
	'UTF8')), 'hex') FROM ONLY goose_db_version`

func readManagedUpLedger(ctx context.Context, db *sql.DB, expected string) (map[int64]bool, error) {
	var exists, standalone bool
	if err := db.QueryRowContext(ctx, `SELECT c.oid IS NOT NULL,
		COALESCE(c.relkind='r' AND c.relpersistence='p' AND NOT c.relispartition AND NOT EXISTS (
			SELECT FROM pg_catalog.pg_inherits WHERE inhparent=c.oid OR inhrelid=c.oid
		), false)
		FROM (SELECT pg_catalog.to_regclass('goose_db_version') AS oid) ledger
		LEFT JOIN pg_catalog.pg_class c ON c.oid=ledger.oid`).Scan(&exists, &standalone); err != nil {
		return nil, fmt.Errorf("locate managed migration ledger: %w", err)
	}
	if !exists {
		if expected != "" {
			return nil, errManagedUpLedger
		}
		return nil, nil
	}
	if !standalone {
		// The pinned Goose queries are unqualified by ONLY. An inherited
		// ledger would expose rows that our stamped relation never contained.
		return nil, errManagedUpLedgerRelation
	}
	var stamp string
	var latestJSON []byte
	if err := db.QueryRowContext(ctx, `SELECT (`+managedUpLedgerQuery+`),
		COALESCE(pg_catalog.json_object_agg(version_id,is_applied), '{}'::json) FROM (
			SELECT DISTINCT ON (version_id) version_id,is_applied
			FROM ONLY goose_db_version ORDER BY version_id,id DESC
		) AS latest`).Scan(&stamp, &latestJSON); err != nil {
		return nil, fmt.Errorf("read managed migration ledger: %w", err)
	}
	if expected == "" || stamp != expected {
		return nil, errManagedUpLedger
	}
	var latest map[int64]bool
	if err := json.Unmarshal(latestJSON, &latest); err != nil {
		return nil, fmt.Errorf("read managed migration versions: %w", err)
	}
	return latest, nil
}

func verifyManagedUpOrigin(ctx context.Context, db *sql.DB, binding string, versions map[int64]bool) error {
	var fields int
	var view bool
	if err := db.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM pg_catalog.pg_attribute
		WHERE attrelid=pg_catalog.to_regclass('kaname.delivery_protocol') AND attnum>0 AND NOT attisdropped
		AND attname IN ('operation_instance','operation_epoch','operation_attachment','operation_seal','operation_timeline','operation_approved_epoch')),
		pg_catalog.to_regclass('kaname.operation_execution_instance') IS NOT NULL`).Scan(&fields, &view); err != nil {
		return fmt.Errorf("inspect managed migration operation origin: %w", err)
	}
	applied := versions[operationExecutionVersion]
	if fields == 0 && !view && !applied {
		return nil
	}
	if fields != 6 || !view || !applied {
		return errManagedUpOrigin
	}
	var allowed bool
	if err := db.QueryRowContext(ctx, `SELECT COALESCE((SELECT
		p.operation_seal IS NULL AND p.operation_epoch IS NOT NULL AND p.operation_attachment COLLATE "C" = $1
		AND CASE WHEN p.response_review_pending THEN p.operation_approved_epoch IS NULL
		         ELSE p.operation_approved_epoch IS NOT DISTINCT FROM p.operation_epoch END
		AND (p.operation_instance,p.operation_timeline)=(
			SELECT instance_id,primary_timeline FROM kaname.operation_execution_instance
		)
		FROM ONLY kaname.delivery_protocol p WHERE p.singleton),false)`, binding).Scan(&allowed); err != nil {
		return fmt.Errorf("verify managed migration operation origin: %w", err)
	}
	if !allowed {
		return errManagedUpOrigin
	}
	return nil
}

func verifyManagedUpMigrations(source fs.FS, versions map[int64]bool) error {
	migrations, err := goose.CollectMigrations(defaultMigrationsDir, 0, math.MaxInt64)
	if err != nil {
		return err
	}
	known := map[int64]struct{}{0: {}}
	for _, m := range migrations {
		if !strings.HasSuffix(m.Source, ".sql") {
			return fmt.Errorf("managed migration requires SQL: %s", m.Source)
		}
		body, err := fs.ReadFile(source, m.Source)
		if err != nil {
			return err
		}
		for line := range strings.SplitSeq(string(body), "\n") {
			if managedUpNoTransaction(line) {
				return fmt.Errorf("managed migration requires transactional SQL: %s", m.Source)
			}
		}
		known[m.Version] = struct{}{}
	}
	for version, applied := range versions {
		_, present := known[version]
		if applied && !present {
			return errManagedUpVersion
		}
		if !applied && present {
			// Legacy Goose treats every recorded version as applied when it
			// selects a plan, even if its latest record is is_applied=false.
			// Goose Down deletes that version's rows and allows a later reapply.
			return errManagedUpLedgerHistory
		}
	}
	return nil
}

// Goose uses a case-insensitive directive and removes every "--" on the line.
func managedUpNoTransaction(line string) bool {
	if !strings.HasPrefix(strings.TrimSpace(line), "--") || !strings.Contains(line, "+goose") {
		return false
	}
	line = strings.ReplaceAll(line, "--", "")
	line = strings.Replace(line, "+goose", "", 1)
	return strings.EqualFold(strings.TrimSpace(line), "NO TRANSACTION")
}
