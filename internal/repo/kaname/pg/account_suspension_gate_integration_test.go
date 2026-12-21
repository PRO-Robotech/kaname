// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build integration

package pg_test

import (
	"context"
	"testing"
	"time"

	coredb "github.com/PRO-Robotech/corelib/db"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/account"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/visibility"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
)

// The transition here is a fixture. It deliberately has no public service path.
func TestAccountSuspensionStorage(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	dsn := setupTestDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	pool, err := coredb.NewPool(ctx, dsn)
	require.NoError(t, err)
	defer pool.Close()
	repo := kanamepg.New(pool, nil)
	owner := mustSeedUser(t, ctx, pool, "suspension")
	a := seedAccount(t, ctx, repo, "account-to-suspend", owner)
	b := seedAccount(t, ctx, repo, "account-control", owner)
	const change = `UPDATE kaname.authority_account_access_state SET suspended=$2, revision=revision+1
 WHERE account_id=$1 AND suspended<>$2 AND revision=$3`
	changeA := func(to bool, expect int64, want int64) {
		t.Helper()
		tag, e := pool.Exec(ctx, change, string(a.ID), to, expect)
		require.NoError(t, e)
		require.Equal(t, want, tag.RowsAffected())
	}
	read := func(suspended bool) {
		t.Helper()
		r, e := repo.Reader(ctx)
		require.NoError(t, e)
		defer func() { _ = r.Rollback(ctx) }()
		_, e = r.Accounts().Get(ctx, a.ID)
		if suspended {
			require.ErrorIs(t, e, iamerr.ErrNotFound)
		} else {
			require.NoError(t, e)
		}
		_, e = r.Accounts().Get(ctx, b.ID)
		require.NoError(t, e)
		page, next, e := r.Accounts().List(ctx, account.ListFilter{PageSize: 1, Candidates: &visibility.PageScope{ObjectIDs: []string{string(a.ID), string(b.ID)}}})
		require.NoError(t, e)
		require.Len(t, page, 1)
		if suspended {
			require.Equal(t, b.ID, page[0].ID)
			require.Empty(t, next)
		} else {
			require.NotEmpty(t, next)
		}
	}
	write := func(target domain.Account, denied bool) {
		t.Helper()
		w, e := repo.Writer(ctx)
		require.NoError(t, e)
		defer func() { _ = w.Rollback(ctx) }()
		target.Name = "changed"
		_, e = w.AccountsW().Update(ctx, target, []string{"name"})
		if denied {
			require.ErrorIs(t, e, iamerr.ErrNotFound)
		} else {
			require.NoError(t, e)
		}
	}
	read(false)
	write(a, false)
	changeA(true, 0, 1)
	read(true)
	write(a, true)
	write(b, false)
	w, err := repo.Writer(ctx)
	require.NoError(t, err)
	require.ErrorIs(t, w.AccountsW().Delete(ctx, a.ID), iamerr.ErrNotFound)
	require.NoError(t, w.Rollback(ctx))
	changeA(false, 0, 0)
	read(true)
	changeA(false, 1, 1)
	read(false)
	write(a, false)
	begin := func() pgx.Tx {
		tx, e := pool.Begin(ctx)
		require.NoError(t, e)
		return tx
	}
	tx, err := repo.Writer(ctx)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback(ctx) }()
	for _, ids := range [][]domain.AccountID{nil, {""}, {a.ID, "not-in-database"}} {
		ok, e := tx.(suspensionGate).LockActiveAccounts(ctx, ids...)
		require.NoError(t, e)
		require.False(t, ok)
	}
	require.NoError(t, tx.Rollback(ctx))
	// Suspend first. A writer must wait and re-read the row after the commit.
	susp := begin()
	defer func() { _ = susp.Rollback(ctx) }()
	tag, err := susp.Exec(ctx, change, string(a.ID), true, 2)
	require.NoError(t, err)
	require.EqualValues(t, 1, tag.RowsAffected())
	read(false)
	type result struct {
		ok  bool
		err error
	}
	done := make(chan result, 1)
	go func() {
		writer, e := repo.Writer(ctx)
		if e != nil {
			done <- result{false, e}
			return
		}
		ready, e := writer.(suspensionGate).LockActiveAccounts(ctx, b.ID, a.ID, a.ID)
		_ = writer.Rollback(ctx)
		done <- result{ready, e}
	}()
	receiptWaitForBlocker(t, ctx, pool, int(susp.Conn().PgConn().PID()))
	require.NoError(t, susp.Commit(ctx))
	first := <-done
	require.NoError(t, first.err)
	require.False(t, first.ok)
	changeA(false, 3, 1)
	// Writer first. Updating the revision cannot commit until the effect completes.
	active, err := repo.Writer(ctx)
	require.NoError(t, err)
	defer func() { _ = active.Rollback(ctx) }()
	gate := active.(suspensionGate)
	ok, err := gate.LockActiveAccounts(ctx, a.ID, b.ID, a.ID)
	require.NoError(t, err)
	require.True(t, ok)
	var holder int
	require.NoError(t, pool.QueryRow(ctx, `SELECT pid FROM pg_locks WHERE database=(SELECT oid FROM pg_database WHERE datname=current_database())
 AND granted AND locktype='advisory' AND classid=1262569292 AND objid=0 AND objsubid=2 AND mode='ExclusiveLock'`).Scan(&holder))
	go func() {
		cmd, e := pool.Exec(ctx, change, string(a.ID), true, 4)
		done <- result{cmd.RowsAffected() == 1, e}
	}()
	receiptWaitForBlocker(t, ctx, pool, holder)
	a.Description = "before-suspend"
	_, err = active.AccountsW().Update(ctx, a, []string{"description"})
	require.NoError(t, err)
	require.NoError(t, active.Commit(ctx))
	last := <-done
	require.NoError(t, last.err)
	require.True(t, last.ok)
	read(true)
	changeA(false, 5, 1)
	read(false)
	var desc string
	require.NoError(t, pool.QueryRow(ctx, "SELECT description FROM accounts WHERE id=$1", string(a.ID)).Scan(&desc))
	require.Equal(t, "before-suspend", desc)
	// Missing state must never mean active.
	cmd, err := pool.Exec(ctx, "DELETE FROM kaname.authority_account_access_state WHERE account_id=$1", string(a.ID))
	require.NoError(t, err)
	require.EqualValues(t, 1, cmd.RowsAffected())
	read(true)
	write(a, true)
	write(b, false)

}

// The removal and the suspension cannot both commit a state change.
func TestAccountSuspensionAndRemoval(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	ctx, pool, repo := authorityTestDB(t)
	owner := mustSeedUser(t, ctx, pool, "suspended-delete")
	a := seedAccount(t, ctx, repo, "account-delete-race", owner)
	const suspend = `UPDATE kaname.authority_account_access_state SET suspended=true,revision=revision+1
 WHERE account_id=$1 AND NOT suspended`
	first, err := pool.Begin(ctx)
	require.NoError(t, err)
	defer func() { _ = first.Rollback(ctx) }()
	tag, err := first.Exec(ctx, suspend, string(a.ID))
	require.NoError(t, err)
	require.EqualValues(t, 1, tag.RowsAffected())
	done := make(chan error, 1)
	go func() {
		writer, e := repo.Writer(ctx)
		if e == nil {
			e = writer.AccountsW().Delete(ctx, a.ID)
			if e == nil {
				e = writer.Commit(ctx)
			} else {
				_ = writer.Rollback(ctx)
			}
		}
		done <- e
	}()
	receiptWaitForBlocker(t, ctx, pool, int(first.Conn().PgConn().PID()))
	require.NoError(t, first.Commit(ctx))
	require.ErrorIs(t, <-done, iamerr.ErrNotFound)
	// Direct statements must not be able to remove the state through the FK.
	for _, q := range []string{"UPDATE kaname.accounts SET description='late' WHERE id=$1", "DELETE FROM kaname.accounts WHERE id=$1"} {
		_, err = pool.Exec(ctx, q, string(a.ID))
		require.ErrorContains(t, err, "42501")
	}
	tag, err = pool.Exec(ctx, "UPDATE kaname.authority_account_access_state SET suspended=false,revision=2 WHERE account_id=$1 AND revision=1", string(a.ID))
	require.NoError(t, err)
	require.EqualValues(t, 1, tag.RowsAffected())
	writer, err := repo.Writer(ctx)
	require.NoError(t, err)
	defer func() { _ = writer.Rollback(ctx) }()
	require.NoError(t, writer.AccountsW().Delete(ctx, a.ID))
	var holder int
	require.NoError(t, pool.QueryRow(ctx, `SELECT pid FROM pg_locks WHERE database=(SELECT oid FROM pg_database WHERE datname=current_database())
 AND granted AND locktype='advisory' AND classid=1262569292 AND objid=0 AND objsubid=2 AND mode='ExclusiveLock'`).Scan(&holder))
	type effect struct {
		count int64
		err   error
	}
	final := make(chan effect, 1)
	go func() {
		reply, e := pool.Exec(ctx, suspend, string(a.ID))
		final <- effect{reply.RowsAffected(), e}
	}()
	receiptWaitForBlocker(t, ctx, pool, holder)
	require.NoError(t, writer.Commit(ctx))
	got := <-final
	require.NoError(t, got.err)
	require.Zero(t, got.count)
	var remains bool
	require.NoError(t, pool.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM kaname.authority_account_access_state WHERE account_id=$1)", string(a.ID)).Scan(&remains))
	require.False(t, remains)
}
