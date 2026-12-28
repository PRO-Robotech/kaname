// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
)

var errTransferDeliveryInFlight = errors.New("resolve outstanding audit and invitation deliveries on the source before sealing")

// A normal maintenance pause still permits a transport acknowledgement.
// Seal only after the previous generation has no attempt left to acknowledge,
// including expired attempts that the next owner must resolve. A waiting
// retry without a lease is durable work, not an outstanding acknowledgement.
// The caller holds delivery_protocol exclusively. Claim and finish take it
// first and the new protocol state is visible before this lock is released.
func verifyTransferDeliveryIdle(ctx context.Context, tx pgx.Tx) error {
	if _, err := tx.Exec(ctx, `LOCK TABLE ONLY kaname.audit_delivery,
		ONLY kaname.invite_mail_delivery IN SHARE MODE NOWAIT`); err != nil {
		return fmt.Errorf("lock outstanding transport attempts: %w", err)
	}
	var idle bool
	if err := tx.QueryRow(ctx, `SELECT NOT EXISTS (SELECT FROM ONLY kaname.audit_delivery)
		AND NOT EXISTS (SELECT FROM ONLY kaname.invite_mail_delivery WHERE lease_token IS NOT NULL)`).Scan(&idle); err != nil {
		return fmt.Errorf("verify outstanding transport attempts: %w", err)
	}
	if !idle {
		return errTransferDeliveryInFlight
	}
	return nil
}
