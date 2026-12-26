// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"time"

	"github.com/jackc/pgx/v5"
)

const (
	deliveryProtocolMarker = "/usr/local/share/kaname/delivery-protocol-v1"
	deliveryGenerationEnv  = "KANAME_DELIVERY_GENERATION"
	deliveryDatabaseEnv    = "KANAME_DELIVERY_DATABASE"
)

var deliveryUUID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

type deliveryProtocolEvidence struct {
	State      string `json:"deliveryState"`
	Generation string `json:"deliveryGeneration,omitempty"`
	Database   string `json:"deliveryDatabase,omitempty"`
}

type deliveryProtocolDB interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

func checkDeliveryProtocolImage(ctx context.Context, db deliveryProtocolDB, marker string) (bool, error) {
	var exists bool
	if err := db.QueryRow(ctx, `SELECT to_regclass('kaname.delivery_protocol') IS NOT NULL`).Scan(&exists); err != nil {
		return false, authorityDatabaseError("locate the delivery protocol", err)
	}
	if !exists {
		return false, nil
	}
	data, err := os.ReadFile(marker)
	if err != nil || string(data) != "1\n" {
		return false, errors.New("the Kaname image does not support the installed delivery protocol v1")
	}
	return true, nil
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
	COALESCE(pg_catalog.inet_server_port(),0)
	FROM ONLY kaname.delivery_protocol p CROSS JOIN pg_catalog.pg_database d
	WHERE p.singleton AND d.datname=pg_catalog.current_database()`

const activateDeliveryProtocol = `UPDATE ONLY kaname.delivery_protocol SET leased=true,pending=false
	WHERE singleton AND pending AND NOT leased AND generation=$1::uuid AND tableoid=$2::oid AND xmin=$3::text::xid
	RETURNING generation::text, leased, pending, xmin::text`

type deliveryApproval struct {
	generation string
	database   string
}

func deliveryDatabaseFingerprint(database string, databaseOID, tableOID uint32, rowVersion string, postmaster time.Time, host string, port int32) string {
	value := fmt.Sprintf("%q/%d/%d/%s/%d/%q/%d", database, databaseOID, tableOID, rowVersion, postmaster.UnixMicro(), host, port)
	return fmt.Sprintf("%x", sha256.Sum256([]byte(value)))
}

func deliveryProtocolResult(ctx context.Context, db deliveryProtocolDB, marker string, approved deliveryApproval) (deliveryProtocolEvidence, error) {
	installed, err := checkDeliveryProtocolImage(ctx, db, marker)
	if err != nil {
		return deliveryProtocolEvidence{}, err
	}
	if !installed {
		return deliveryProtocolEvidence{State: "legacy"}, nil
	}
	var generation string
	var leased, pending bool
	var database, rowVersion, host string
	var databaseOID, tableOID uint32
	var postmaster time.Time
	var port int32
	if err := db.QueryRow(ctx, readDeliveryProtocol).Scan(&generation, &leased, &pending, &database,
		&databaseOID, &tableOID, &rowVersion, &postmaster, &host, &port); err != nil {
		return deliveryProtocolEvidence{}, authorityDatabaseError("read the delivery protocol singleton", err)
	}
	if !deliveryUUID.MatchString(generation) || generation == "00000000-0000-0000-0000-000000000000" || (leased && pending) {
		return deliveryProtocolEvidence{}, errors.New("invalid delivery protocol state")
	}
	fingerprint := deliveryDatabaseFingerprint(database, databaseOID, tableOID, rowVersion, postmaster, host, port)
	if pending && generation == approved.generation && fingerprint == approved.database {
		// The session cannot move to another PostgreSQL process. Check the
		// relation and row identities for a concurrent restore or owner change.
		err := db.QueryRow(ctx, activateDeliveryProtocol, approved.generation, tableOID, rowVersion).Scan(&generation, &leased, &pending, &rowVersion)
		if errors.Is(err, pgx.ErrNoRows) {
			// An owner can pause delivery after initialization read the row.
			// Report the new state without retrying the transition.
			return deliveryProtocolResult(ctx, db, marker, deliveryApproval{})
		}
		if err != nil {
			return deliveryProtocolEvidence{}, authorityDatabaseError("activate the approved delivery generation", err)
		}
		fingerprint = deliveryDatabaseFingerprint(database, databaseOID, tableOID, rowVersion, postmaster, host, port)
	}
	state := "paused"
	if leased {
		state = "leased"
	} else if pending {
		state = "pending"
	}
	return deliveryProtocolEvidence{State: state, Generation: generation, Database: fingerprint}, nil
}

func finishDeliveryProtocol(ctx context.Context, lock *pgx.Conn) error {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	evidence, err := deliveryProtocolResult(ctx, lock, deliveryProtocolMarker, deliveryApproval{
		generation: os.Getenv(deliveryGenerationEnv), database: os.Getenv(deliveryDatabaseEnv),
	})
	if err != nil {
		return err
	}
	data, err := json.Marshal(evidence)
	if err != nil {
		return err
	}
	return os.WriteFile(terminationLog, data, 0600)
}
