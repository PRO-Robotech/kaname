// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package shared

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

// WaitSerializationRetry gives concurrent PostgreSQL writers time to commit
// before a new authority snapshot. Call it between already approved attempts,
// after the failed transaction has been released.
func WaitSerializationRetry(ctx context.Context, cause error, attempts int) error {
	var pgErr *pgconn.PgError
	if !errors.As(cause, &pgErr) || pgErr.Code != "40001" {
		return nil
	}
	timer := time.NewTimer(time.Duration(attempts) * 250 * time.Millisecond)
	defer timer.Stop()
	select {
	case <-ctx.Done():
	case <-timer.C:
	}
	return ctx.Err()
}
