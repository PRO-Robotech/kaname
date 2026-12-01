// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package shared

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"
)

func TestWaitSerializationRetry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		started := time.Now()
		require.NoError(t, WaitSerializationRetry(t.Context(), &pgconn.PgError{Code: "40P01"}, 1))
		require.Zero(t, time.Since(started))

		conflict := errors.Join(errors.New("wrapped"), &pgconn.PgError{Code: "40001"})
		require.NoError(t, WaitSerializationRetry(t.Context(), conflict, 1))
		require.Equal(t, 100*time.Millisecond, time.Since(started))

		started = time.Now()
		require.NoError(t, WaitSerializationRetry(t.Context(), conflict, 2))
		require.Equal(t, 200*time.Millisecond, time.Since(started))

		started = time.Now()
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Millisecond)
		defer cancel()
		require.ErrorIs(t, WaitSerializationRetry(ctx, conflict, 2), context.DeadlineExceeded)
		require.Equal(t, 10*time.Millisecond, time.Since(started))
	})
}
