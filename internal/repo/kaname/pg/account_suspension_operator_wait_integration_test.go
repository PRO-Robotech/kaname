// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build integration

package pg_test

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/service"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
)

// Pause an actual RevokeAdmin after the audit INSERT, inside its own transaction.
// A waiter may use neither its preflight result nor a stale projected grant.
type heldAdminAudit struct {
	real    *pg.AuditOutboxEmitter
	holder  chan int32
	release chan struct{}
}

func (h *heldAdminAudit) EmitTx(ctx context.Context, tx service.Tx, event service.AuditEvent) error {
	if err := h.real.EmitTx(ctx, tx, event); err != nil {
		return err
	}
	var pid int32
	if err := tx.(pgx.Tx).QueryRow(ctx, "SELECT pg_backend_pid()").Scan(&pid); err != nil {
		return err
	}
	select {
	case h.holder <- pid:
	case <-ctx.Done():
		return ctx.Err()
	}
	select {
	case <-h.release:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func TestAccountSuspensionOperatorWaitsForRevoke(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	for _, suspended := range []bool{false, true} {
		name := "Suspend"
		if suspended {
			name = "Resume"
		}
		t.Run(name, func(t *testing.T) {
			f, operator := prepareSuspensionOperator(t, suspended)
			r := f.r
			ctx, cancel := context.WithTimeout(r.ctx, 20*time.Second)
			defer cancel()
			op, err := f.grant.Execute(f.ctx(), iamv1.ClusterGrantSubjectType_USER, operator)
			require.NoError(t, err)
			require.True(t, op.GetDone())
			require.Nil(t, op.GetError())
			ok, err := verifyOperatorSource(ctx, r, operator, r.a)
			require.NoError(t, err)
			require.True(t, ok)
			var rev int64
			if suspended {
				rev = 1
			}
			unchanged := func() {
				t.Helper()
				var same bool
				require.NoError(t, r.admin.QueryRow(ctx, `SELECT suspended=$2 AND revision=$3 FROM kaname.authority_account_access_state WHERE account_id=$1`, r.a, suspended, rev).Scan(&same))
				require.True(t, same)
			}
			unchanged()
			hold := &heldAdminAudit{pg.NewAuditOutboxEmitter(r.runtime), make(chan int32, 1), make(chan struct{})}
			release := sync.OnceFunc(func() { close(hold.release) })
			defer release()
			f.revoke.WithAuditEmitter(hold)
			done := make(chan error, 1)
			go func() {
				op, err := f.revoke.Execute(declarerCtx(ctx, f.keeper), iamv1.ClusterGrantSubjectType_USER, operator)
				if err == nil && (!op.GetDone() || op.GetError() != nil) {
					err = errors.New("RevokeAdmin did not finish")
				}
				done <- err
			}()
			var pid int32
			select {
			case pid = <-hold.holder:
			case err = <-done:
				t.Fatalf("revocation stopped before the audit barrier: %v", err)
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			type result struct {
				ok  bool
				err error
			}
			checked := make(chan result, 1)
			go func() { ok, err := verifyOperatorSource(ctx, r, operator, r.a); checked <- result{ok, err} }()
			var key int64
			observed := false
			for !observed && ctx.Err() == nil {
				select {
				case early := <-checked:
					t.Fatalf("decision before RevokeAdmin commit: allowed=%v err=%v", early.ok, early.err)
				default:
				}
				err = r.admin.QueryRow(ctx, `SELECT coalesce(max(waiting.classid::bigint),0)
 FROM pg_catalog.pg_locks waiting
 JOIN pg_catalog.pg_locks held ON held.pid=$1 AND held.granted
  AND held.locktype=waiting.locktype AND held.database=waiting.database
  AND held.classid=waiting.classid AND held.objid=waiting.objid AND held.objsubid=waiting.objsubid
 WHERE NOT waiting.granted AND waiting.locktype='advisory'
  AND waiting.objid=0::oid AND waiting.objsubid=2
  AND waiting.mode='ShareLock' AND held.mode='ExclusiveLock'
  AND $1=ANY(pg_catalog.pg_blocking_pids(waiting.pid))`, pid).Scan(&key)
				require.NoError(t, err)
				observed = key != 0
				if !observed {
					time.Sleep(5 * time.Millisecond)
				}
			}
			release()
			require.True(t, observed)
			require.EqualValues(t, 1262569283, key)
			t.Logf("shared advisory lock (%d,0) waited for the exact revoke transaction", key)
			select {
			case err = <-done:
				require.NoError(t, err)
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			var after result
			select {
			case after = <-checked:
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			require.NoError(t, after.err)
			require.False(t, after.ok)
			f.native(t, operator, false)
			ok, err = verifyOperatorSource(ctx, r, operator, r.a)
			require.NoError(t, err)
			require.False(t, ok)
			require.Equal(t, 2, f.auditCount(t, operator))
			unchanged()
		})
	}
}
