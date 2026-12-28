// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package deliverygate coordinates transport claims during a planned
// switchover. Authority remains with the delivery protocol and its receipts.
package deliverygate

import (
	"context"

	"github.com/jackc/pgx/v5"
)

// Scope to the two queues covered by the same delivery protocol in this
// database. The holders release their locks at transaction end, before I/O.
// Either shared key admits a worker. A collision with one unrelated
// exclusive advisory lock must not stop both queues. A drain needs both
// exclusive keys, in a fixed order, in this same transaction.
const (
	claimKey    = "pg_catalog.hashtextextended('kaname.delivery_protocol/transport-claims',0)"
	fallbackKey = "pg_catalog.hashtextextended('kaname.delivery_protocol/transport-claims',1)"
)

// TryClaim is the first statement of a new claim. A false result leaves
// the event for a later poll. Acknowledgements never take this lock.
func TryClaim(ctx context.Context, tx pgx.Tx) (bool, error) {
	var ok bool
	err := tx.QueryRow(ctx, `SELECT CASE
		WHEN pg_catalog.pg_try_advisory_xact_lock_shared(`+claimKey+`) THEN true
		ELSE pg_catalog.pg_try_advisory_xact_lock_shared(`+fallbackKey+`) END`).Scan(&ok)
	return ok, err
}

// TryDrain holds back new claims until the reviewed owner transaction
// commits or rolls back. The locked check of both queues at seal remains
// mandatory, including when older workers run alongside this version.
func TryDrain(ctx context.Context, tx pgx.Tx) (bool, error) {
	var ok bool
	err := tx.QueryRow(ctx, `SELECT CASE
		WHEN pg_catalog.pg_try_advisory_xact_lock(`+claimKey+`)
		THEN pg_catalog.pg_try_advisory_xact_lock(`+fallbackKey+`) ELSE false END`).Scan(&ok)
	return ok, err
}
