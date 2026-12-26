// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"time"

	"github.com/jackc/pgx/v5"
)

const (
	deliveryProtocolMarker          = "/usr/local/share/kaname/delivery-protocol-v1"
	responseReviewMarker            = "response-review-v1"
	responseReviewApplicationPrefix = "kaname-review:"
	deliveryGenerationEnv           = "KANAME_DELIVERY_GENERATION"
	deliveryDatabaseEnv             = "KANAME_DELIVERY_DATABASE"
)

var errResponseReviewSessions = errors.New("waiting for previous Kaname PostgreSQL sessions to close before enabling response cleanup")

var deliveryUUID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

type deliveryProtocolEvidence struct {
	State                 string `json:"deliveryState"`
	Generation            string `json:"deliveryGeneration,omitempty"`
	Database              string `json:"deliveryDatabase,omitempty"`
	ResponseReviewPending *bool  `json:"responseReviewPending,omitempty"`
}

type deliveryProtocolDB interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

type deliveryProtocolSession interface {
	deliveryProtocolDB
	Begin(context.Context) (pgx.Tx, error)
}

type deliveryProtocolSchema struct {
	installed      bool
	responseReview bool
}

const locateDeliveryProtocol = `SELECT r.oid IS NOT NULL, EXISTS (
	SELECT FROM pg_catalog.pg_attribute a
	WHERE a.attrelid=r.oid AND a.attname='response_review_pending' AND a.attnum>0 AND NOT a.attisdropped
)
FROM (SELECT pg_catalog.to_regclass('kaname.delivery_protocol') AS oid) r`

func supportsProtocol(marker string) bool {
	data, err := os.ReadFile(marker)
	return err == nil && string(data) == "1\n"
}

func checkDeliveryProtocolImage(ctx context.Context, db deliveryProtocolDB, marker string) (deliveryProtocolSchema, error) {
	var schema deliveryProtocolSchema
	if err := db.QueryRow(ctx, locateDeliveryProtocol).Scan(&schema.installed, &schema.responseReview); err != nil {
		return deliveryProtocolSchema{}, authorityDatabaseError("locate the delivery protocol", err)
	}
	if schema.installed && !supportsProtocol(marker) {
		return deliveryProtocolSchema{}, errors.New("the Kaname image does not support the installed delivery protocol v1")
	}
	if schema.responseReview && !supportsProtocol(filepath.Join(filepath.Dir(marker), responseReviewMarker)) {
		return deliveryProtocolSchema{}, errors.New("the Kaname image does not support the installed response cleanup protocol")
	}
	return schema, nil
}

// PostgreSQL preserves this application name across pool connections. Only a
// build that supports the response review protocol may identify its sessions.
func responseReviewRuntimeDSN(dsn, podUID, marker string) (string, error) {
	if !deliveryUUID.MatchString(podUID) || !supportsProtocol(marker) {
		return dsn, nil
	}
	endpoint, err := url.Parse(dsn)
	if err != nil {
		return "", errors.New("invalid PostgreSQL URL while identifying the Kaname Pod")
	}
	parameters := endpoint.Query()
	parameters.Set("application_name", responseReviewApplicationPrefix+podUID)
	endpoint.RawQuery = parameters.Encode()
	return endpoint.String(), nil
}

func preflightDeliveryProtocol(ctx context.Context, ownerDSN string) error {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	owner, err := pgx.Connect(ctx, ownerDSN)
	if err != nil {
		return errors.New("migration owner could not open PostgreSQL for the delivery protocol check")
	}
	defer owner.Close(ctx)
	_, err = checkDeliveryProtocolImage(ctx, owner, deliveryProtocolMarker)
	return err
}

func migrateWithDeliveryPreflight(preflight, migrate func() error) error {
	// An incompatible image may not change a database that already uses this
	// protocol. Recheck afterwards because this migration can install it.
	if err := preflight(); err != nil {
		return err
	}
	if err := migrate(); err != nil {
		return err
	}
	return preflight()
}

const readDeliveryProtocol = `SELECT p.generation::text, p.leased, p.pending, d.datname, d.oid, p.tableoid, p.xmin::text,
	pg_catalog.pg_postmaster_start_time(), COALESCE(pg_catalog.inet_server_addr()::text,''),
	COALESCE(pg_catalog.inet_server_port(),0), pg_catalog.to_jsonb(p)->'response_review_pending'
	FROM ONLY kaname.delivery_protocol p CROSS JOIN pg_catalog.pg_database d
	WHERE p.singleton AND d.datname=pg_catalog.current_database()`

const lockDeliveryProtocol = `LOCK TABLE ONLY kaname.delivery_protocol IN ROW EXCLUSIVE MODE NOWAIT`

const activateDeliveryProtocol = `WITH approved AS MATERIALIZED (
	SELECT p.ctid FROM ONLY kaname.delivery_protocol p
	WHERE p.singleton AND p.pending AND NOT p.leased AND p.generation=$1::uuid
		AND p.tableoid=$2::oid AND p.xmin=$3::text::xid
		AND NOT (pg_catalog.to_jsonb(p) ? 'response_review_pending')
	FOR UPDATE OF p NOWAIT
)
UPDATE ONLY kaname.delivery_protocol p SET leased=true,pending=false
FROM approved
WHERE p.ctid=approved.ctid AND p.generation=$1::uuid AND p.tableoid=$2::oid AND p.xmin=$3::text::xid
RETURNING p.generation::text, p.leased, p.pending, p.xmin::text`

const activateResponseReview = `WITH approved AS MATERIALIZED (
	SELECT p.ctid FROM ONLY kaname.delivery_protocol p
	WHERE p.singleton AND p.generation=$1::uuid AND p.tableoid=$2::oid AND p.xmin=$3::text::xid
		AND p.leased=$4 AND p.pending=$5 AND p.response_review_pending=$6
		AND (p.pending OR (p.leased AND p.response_review_pending))
	FOR UPDATE OF p NOWAIT
)
UPDATE ONLY kaname.delivery_protocol p SET leased=true,pending=false,response_review_pending=false
FROM approved
WHERE p.ctid=approved.ctid AND p.generation=$1::uuid AND p.tableoid=$2::oid AND p.xmin=$3::text::xid
RETURNING p.generation::text, p.leased, p.pending, p.xmin::text`

const responseReviewSessionsDrained = `SELECT NOT EXISTS (
	SELECT FROM pg_catalog.pg_stat_activity a
	WHERE a.datname=pg_catalog.current_database() AND a.usename=$1
		AND (a.application_name IS NULL OR NOT (a.application_name=ANY($2::text[])))
)`

type deliveryApproval struct {
	generation    string
	database      string
	reviewPending bool
}

func deliveryDatabaseFingerprint(database string, databaseOID, tableOID uint32, rowVersion string, postmaster time.Time, host string, port int32) string {
	value := fmt.Sprintf("%q/%d/%d/%s/%d/%q/%d", database, databaseOID, tableOID, rowVersion, postmaster.UnixMicro(), host, port)
	return fmt.Sprintf("%x", sha256.Sum256([]byte(value)))
}

type deliveryActivationVerifier func(context.Context, deliveryApproval) ([]string, error)

type deliveryProtocolSnapshot struct {
	generation                 string
	leased, pending            bool
	database, rowVersion, host string
	databaseOID, tableOID      uint32
	postmaster                 time.Time
	port                       int32
	responseReviewPending      *bool
}

func (state deliveryProtocolSnapshot) fingerprint() string {
	version := state.rowVersion
	if state.responseReviewPending != nil {
		// PostgreSQL can add a default without changing xmin. Pre-migration
		// approvals must never enable a newly installed cleanup protocol.
		version += fmt.Sprintf("/response-review-v1=%t", *state.responseReviewPending)
	}
	return deliveryDatabaseFingerprint(state.database, state.databaseOID, state.tableOID, version, state.postmaster, state.host, state.port)
}

func (state deliveryProtocolSnapshot) reviewPending() bool {
	return state.responseReviewPending != nil && *state.responseReviewPending
}

func (state deliveryProtocolSnapshot) evidence() deliveryProtocolEvidence {
	mode := "paused"
	if state.leased {
		mode = "leased"
	} else if state.pending {
		mode = "pending"
	}
	return deliveryProtocolEvidence{
		State: mode, Generation: state.generation, Database: state.fingerprint(), ResponseReviewPending: state.responseReviewPending,
	}
}

func deliveryProtocolResult(ctx context.Context, db deliveryProtocolSession, marker, runtimeRole string, approved deliveryApproval, verify deliveryActivationVerifier) (deliveryProtocolEvidence, error) {
	schema, err := checkDeliveryProtocolImage(ctx, db, marker)
	if err != nil {
		return deliveryProtocolEvidence{}, err
	}
	if !schema.installed {
		return deliveryProtocolEvidence{State: "legacy"}, nil
	}
	var state deliveryProtocolSnapshot
	var review json.RawMessage
	if err := db.QueryRow(ctx, readDeliveryProtocol).Scan(&state.generation, &state.leased, &state.pending, &state.database,
		&state.databaseOID, &state.tableOID, &state.rowVersion, &state.postmaster, &state.host, &state.port, &review); err != nil {
		return deliveryProtocolEvidence{}, authorityDatabaseError("read the delivery protocol singleton", err)
	}
	if schema.responseReview {
		var pending bool
		switch string(review) {
		case "true":
			pending = true
		case "false":
			pending = false
		default:
			return deliveryProtocolEvidence{}, errors.New("invalid response cleanup protocol state")
		}
		state.responseReviewPending = &pending
	} else if review != nil {
		return deliveryProtocolEvidence{}, errors.New("the response cleanup protocol changed while checking the Kaname image")
	}
	if !deliveryUUID.MatchString(state.generation) || state.generation == "00000000-0000-0000-0000-000000000000" || (state.leased && state.pending) {
		return deliveryProtocolEvidence{}, errors.New("invalid delivery protocol state")
	}
	needsActivation := state.pending || (state.leased && state.reviewPending())
	if !needsActivation || approved.generation != state.generation || approved.database != state.fingerprint() || verify == nil {
		return state.evidence(), nil
	}
	approved.reviewPending = state.reviewPending()
	pods, err := verify(ctx, approved)
	if err != nil {
		return deliveryProtocolEvidence{}, err
	}
	if len(pods) == 0 {
		return deliveryProtocolResult(ctx, db, marker, runtimeRole, deliveryApproval{}, nil)
	}
	// Check the relation and row identities for a concurrent restore
	// or owner change on the same session that holds INIT.
	err = updateDeliveryProtocol(ctx, db, &state, runtimeRole, pods)
	switch {
	case err == nil:
		return state.evidence(), nil
	case errors.Is(err, pgx.ErrNoRows):
		// An owner can pause delivery after initialization read the row.
		// Report the new state without retrying the transition.
		return deliveryProtocolResult(ctx, db, marker, runtimeRole, deliveryApproval{}, nil)
	case errors.Is(err, errResponseReviewSessions):
		return deliveryProtocolEvidence{}, err
	default:
		return deliveryProtocolEvidence{}, authorityDatabaseError("activate the approved delivery generation", err)
	}
}

func updateDeliveryProtocol(ctx context.Context, db deliveryProtocolSession, state *deliveryProtocolSnapshot, runtimeRole string, pods []string) error {
	tx, err := db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	// Neither DDL nor a delivery transaction may queue this write behind
	// the Kubernetes decision. All Kubernetes reads precede this transaction.
	if _, err := tx.Exec(ctx, lockDeliveryProtocol); err != nil {
		return err
	}
	reviewPending := state.reviewPending()
	if reviewPending {
		// A terminated Pod can leave a live transaction. The migration
		// owner's ordinary stats view exposes database, login and application
		// name. A session outside the fresh Pod census is reason to retry.
		applications := make([]string, len(pods))
		for index, uid := range pods {
			applications[index] = responseReviewApplicationPrefix + uid
		}
		var drained bool
		if err := tx.QueryRow(ctx, responseReviewSessionsDrained, runtimeRole, applications).Scan(&drained); err != nil {
			return err
		}
		if !drained {
			return errResponseReviewSessions
		}
	}
	query := activateDeliveryProtocol
	args := []any{state.generation, state.tableOID, state.rowVersion}
	if state.responseReviewPending != nil {
		query = activateResponseReview
		args = append(args, state.leased, state.pending, reviewPending)
	}
	if err := tx.QueryRow(ctx, query, args...).Scan(&state.generation, &state.leased, &state.pending, &state.rowVersion); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	if state.responseReviewPending != nil {
		*state.responseReviewPending = false
	}
	return nil
}

func finishDeliveryProtocol(ctx context.Context, lock *pgx.Conn, runtimeRole string) error {
	ctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	evidence, err := deliveryProtocolResult(ctx, lock, deliveryProtocolMarker, runtimeRole, deliveryApproval{
		generation: os.Getenv(deliveryGenerationEnv), database: os.Getenv(deliveryDatabaseEnv),
	}, verifyDeliveryActivation)
	if err != nil {
		return err
	}
	data, err := json.Marshal(evidence)
	if err != nil {
		return err
	}
	return os.WriteFile(terminationLog, data, 0600)
}
