// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"os/exec"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
)

// Exercise the entire Kind sample against the product schema, including
// its empty-queue case and two waiters blocked by the same backend.
func testBindingRootWaits(t *testing.T, parent context.Context, pool *pgxpool.Pool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(parent, 15*time.Second)
	defer cancel()
	const render = `
import runpy
class Poll:
    def query(self, sql):
        print(sql)
runpy.run_path("../../../../operator/test/kind/binding-active.py")["Installation"].sample(Poll(), 1)
`
	sql, err := exec.CommandContext(ctx, "python3", "-I", "-B", "-c", render).Output()
	require.NoError(t, err)
	type sample struct {
		Waits map[string]int64 `json:"root_advisory_waits"`
	}
	read := func() map[string]int64 {
		t.Helper()
		var row sample
		require.NoError(t, pool.QueryRow(ctx, string(sql)).Scan(&row))
		return row.Waits
	}
	empty := map[string]int64{"shared_waiters": 0, "exclusive_waiters": 0, "oldest_wait_ms": 0, "blocking_holders": 0}
	require.Equal(t, empty, read())
	holder, err := pool.Begin(ctx)
	require.NoError(t, err)
	defer holder.Rollback(ctx)
	const exclusive = "SELECT pg_advisory_xact_lock(1262569283,0)"
	const shared = "SELECT pg_advisory_xact_lock_shared(1262569283,0)"
	_, err = holder.Exec(ctx, exclusive)
	require.NoError(t, err)
	require.Equal(t, empty, read())

	done := make(chan error, 2)
	for _, lock := range []string{shared, exclusive} {
		go func() {
			_, err := pool.Exec(ctx, lock)
			done <- err
		}()
	}
	for {
		waits := read()
		if waits["shared_waiters"] == 1 && waits["exclusive_waiters"] == 1 && waits["oldest_wait_ms"] > 0 {
			require.EqualValues(t, 1, waits["blocking_holders"])
			require.Len(t, waits, len(empty))
			break
		}
		select {
		case err := <-done:
			t.Fatalf("waiter exited before release: %v", err)
		case <-ctx.Done():
			t.Fatal("missing sampled waits")
		case <-time.After(10 * time.Millisecond):
		}
	}
	require.NoError(t, holder.Rollback(ctx))
	for range 2 {
		require.NoError(t, <-done)
	}
	require.Equal(t, empty, read())
}
