// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/operations"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type operationCancelScopeTracer struct {
	reached chan struct{}
	release chan struct{}
	waitErr chan *pgconn.PgError
}

func (b operationCancelScopeTracer) TraceQueryStart(ctx context.Context, _ *pgx.Conn, query pgx.TraceQueryStartData) context.Context {
	if strings.HasPrefix(query.SQL, "SELECT o.done OR a.account_id IS NULL") &&
		strings.Contains(query.SQL, "kaname.operation_hold_active_account(") {
		select {
		case b.reached <- struct{}{}:
		case <-b.release:
		case <-ctx.Done():
		}
		select {
		case <-b.release:
		case <-ctx.Done():
		}
	}
	return ctx
}

func (b operationCancelScopeTracer) TraceQueryEnd(_ context.Context, _ *pgx.Conn, query pgx.TraceQueryEndData) {
	var dbErr *pgconn.PgError
	if errors.As(query.Err, &dbErr) && strings.Contains(dbErr.Where, "operation_hold_active_account") {
		b.waitErr <- dbErr
	}
}

func TestOperationCancelOwnedReturnsConnectionsOnAccountLockWait(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: PostgreSQL")
	}
	for _, maxConns := range []int32{1, 2} {
		t.Run(fmt.Sprintf("MaxConns%d", maxConns), func(t *testing.T) {
			r := writerProtocolRig(t)
			setOperationRecoveryGate(t, r.ctx, r.admin, false)
			logins := operationLoginsWithScope(t, r.admin, true)
			author := logins.presented(t, logins.first)
			owner := operations.OwnerFromPrincipal(operations.PrincipalFromContext(author))
			deadline, ok := r.ctx.Deadline()
			require.True(t, ok)
			author, stopAuthor := context.WithDeadline(author, deadline)
			defer stopAuthor()

			barrier := operationCancelScopeTracer{
				reached: make(chan struct{}, maxConns),
				release: make(chan struct{}),
				waitErr: make(chan *pgconn.PgError, maxConns),
			}
			cfg := r.runtime.Config()
			cfg.MaxConns, cfg.MinConns, cfg.MinIdleConns = maxConns, 0, 0
			cfg.ConnConfig.Tracer = barrier
			pool, err := pgxpool.NewWithConfig(r.ctx, cfg)
			require.NoError(t, err)
			t.Cleanup(pool.Close)
			var version int
			require.NoError(t, pool.QueryRow(r.ctx, `SELECT current_setting('server_version_num')::int`).Scan(&version))
			require.Equal(t, 16, version/10000)
			repo := operationRecoveryRepo(t, pool)
			cancel, ok := operations.AsOwned(repo.PublicReads())
			require.True(t, ok)

			admit := func(account string) string {
				t.Helper()
				op := operationFor(t, author, &iamv1.UpdateAccountMetadata{AccountId: account})
				require.NoError(t, repo.Create(author, op))
				return op.ID
			}
			type snapshot struct{ operation, admission string }
			read := func(id string) snapshot {
				t.Helper()
				var state snapshot
				require.NoError(t, r.admin.QueryRow(r.ctx, `
					SELECT to_jsonb(o)::text, to_jsonb(a)::text
					FROM ONLY kaname.operations o JOIN ONLY kaname.operation_admissions a ON a.operation_id=o.id
					WHERE o.id=$1`, id).Scan(&state.operation, &state.admission))
				return state
			}
			contended := make(map[string]snapshot, maxConns)
			for range maxConns {
				id := admit(string(logins.a))
				contended[id] = read(id)
			}
			require.Len(t, contended, int(maxConns))
			independent := admit(string(logins.b))

			blocker, err := r.admin.Begin(r.ctx)
			require.NoError(t, err)
			defer func() { _ = blocker.Rollback(context.WithoutCancel(r.ctx)) }()
			tag, err := blocker.Exec(r.ctx, `UPDATE kaname.authority_account_access_state
				SET suspended=true, revision=revision+1 WHERE account_id=$1 AND NOT suspended`, string(logins.a))
			require.NoError(t, err)
			require.EqualValues(t, 1, tag.RowsAffected())

			waitCtx, stopWait := context.WithTimeout(author, 5*time.Second)
			defer stopWait()
			pending := make(map[string]<-chan operationExecutionOutcome[*operations.Operation], maxConns)
			for id := range contended {
				pending[id] = asyncOperationExecution(func() (*operations.Operation, error) {
					return cancel.CancelOwned(waitCtx, id, owner)
				})
			}
			// Fill the entire pool at the scope statement before letting any
			// cancellation reach PostgreSQL and start its lock timer.
			for range maxConns {
				select {
				case <-barrier.reached:
				case <-waitCtx.Done():
					t.Fatal("cancellation did not reach the account guard")
				}
			}
			require.Equal(t, maxConns, pool.Stat().AcquiredConns())
			progress := asyncOperationExecution(func() (*operations.Operation, error) {
				return cancel.CancelOwned(waitCtx, independent, owner)
			})
			close(barrier.release)

			requireCanceled := func(id string, op *operations.Operation, err error) {
				t.Helper()
				require.NoError(t, err)
				require.NotNil(t, op)
				require.Equal(t, id, op.ID)
				require.True(t, op.Done)
				require.EqualValues(t, codes.Canceled, op.Error.GetCode())
				state := readOperationExecution(t, r.ctx, r.admin, id)
				require.True(t, state.done)
				require.NotNil(t, state.errorCode)
				require.EqualValues(t, codes.Canceled, *state.errorCode)
				require.Nil(t, state.effect)
			}
			for id, result := range pending {
				failed := awaitOperationExecution(t, waitCtx, result)
				require.Equal(t, codes.Unavailable, status.Code(failed.err), "%v", failed.err)
				require.Nil(t, failed.value)
				require.Equal(t, contended[id], read(id))
			}
			for range maxConns {
				select {
				case err := <-barrier.waitErr:
					require.Equal(t, "55P03", err.Code)
				case <-waitCtx.Done():
					t.Fatal("missing PostgreSQL lock timeout in the account guard")
				}
			}
			completed := awaitOperationExecution(t, waitCtx, progress)
			requireCanceled(independent, completed.value, completed.err)
			require.Zero(t, pool.Stat().AcquiredConns())

			require.NoError(t, blocker.Rollback(r.ctx))
			for id := range contended {
				op, err := cancel.CancelOwned(author, id, owner)
				requireCanceled(id, op, err)
			}
			require.Zero(t, pool.Stat().AcquiredConns())
		})
	}
}
