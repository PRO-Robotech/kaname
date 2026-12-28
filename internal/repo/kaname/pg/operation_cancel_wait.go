// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"

	"github.com/jackc/pgx/v5"
)

// Use the same per-lock budget as the operation terminal guard. Preserve a
// tighter connection setting and keep the change local to this transaction.
func limitOperationCancelLockWait(ctx context.Context, tx pgx.Tx) error {
	_, err := tx.Exec(ctx, `SELECT set_config('lock_timeout',
	    (SELECT least(coalesce(nullif(setting::int, 0), 100), 100)::text
	     FROM pg_catalog.pg_settings WHERE name = 'lock_timeout'), true)`)
	return err
}
