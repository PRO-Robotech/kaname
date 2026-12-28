// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package internal_iam_test

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	operationpb "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/humansession"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgconn/ctxwatch"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestForceLogoutCanceledWriterOpenRequiresConfirmedRollback(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping PostgreSQL integration test")
	}
	for _, tc := range []struct {
		name                 string
		loseWriterConnection bool
	}{
		{name: "confirmed-allows-partial-outcome"},
		{name: "unconfirmed-stops-before-fallback", loseWriterConnection: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			handler, primary := newForceLogoutHandler(t)
			ctx, stop := context.WithTimeout(t.Context(), 20*time.Second)
			defer stop()
			uid := seedForceLogoutUser(t, ctx, primary)
			digest := freshBearerDigest(t)
			seedOwnLoginSession(t, ctx, primary, uid, digest)
			sessions := kanamepg.NewHumanSessionRepo(primary)
			requireLiveBefore(t, ctx, sessions, digest)

			trace := &forceLogoutOpenRollbackTrace{
				rollback:  make(chan forceLogoutOpenRollbackObservation, 1),
				completed: make(chan pgx.TraceQueryEndData, 1),
			}
			config := primary.Config()
			config.MinConns, config.MaxConns = 0, 1
			config.ConnConfig.Tracer = trace
			if tc.loseWriterConnection {
				// Exercise the socket-deadline path where the driver loses its
				// connection during cancellation of the PostgreSQL statement.
				config.ConnConfig.BuildContextWatcherHandler = func(conn *pgconn.PgConn) ctxwatch.Handler {
					return &pgconn.DeadlineContextWatcherHandler{Conn: conn.Conn()}
				}
			}
			writer, err := pgxpool.NewWithConfig(ctx, config)
			require.NoError(t, err)
			t.Cleanup(writer.Close)
			handler.WithOwnSessions(kanamepg.NewHumanSessionRepo(writer))
			var writerPID, version int
			require.NoError(t, writer.QueryRow(ctx, `SELECT pg_backend_pid(), current_setting('server_version_num')::integer`).Scan(&writerPID, &version))
			require.Equal(t, 16, version/10000)

			blocker, err := primary.Begin(ctx)
			require.NoError(t, err)
			defer func() { _ = blocker.Rollback(ctx) }()
			var blockerPID int
			require.NoError(t, blocker.QueryRow(ctx, `SELECT pg_backend_pid() FROM ONLY kaname.users WHERE id=$1 FOR UPDATE`, string(uid)).Scan(&blockerPID))
			require.NotEqual(t, writerPID, blockerPID)
			reqCtx, cancel := context.WithCancel(forceLogoutAdminCtx())
			defer cancel()
			type reply struct {
				op  *operationpb.Operation
				err error
			}
			finished := make(chan reply, 1)
			go func() {
				op, err := handler.ForceLogout(reqCtx, &iamv1.ForceLogoutRequest{UserId: string(uid)})
				finished <- reply{op, err}
			}()
			require.Eventually(t, func() bool {
				var waiting bool
				err := primary.QueryRow(ctx, `SELECT EXISTS (
					SELECT FROM pg_stat_activity WHERE pid=$1 AND query LIKE '%FOR KEY SHARE%'
					  AND wait_event_type='Lock' AND $2=ANY(pg_blocking_pids(pid)))`, writerPID, blockerPID).Scan(&waiting)
				return err == nil && waiting
			}, 1500*time.Millisecond, 5*time.Millisecond, "force-logout opening must reach the locked user row")
			cancel()
			var rollback forceLogoutOpenRollbackObservation
			select {
			case rollback = <-trace.rollback:
			case <-ctx.Done():
				t.Fatal("the writer did not attempt rollback")
			}
			// Release the person row at rollback so a wrongly authorized
			// fallback would be able to write its cutoff and audit.
			require.NoError(t, blocker.Rollback(ctx))
			var result reply
			select {
			case result = <-finished:
			case <-ctx.Done():
				t.Fatal("force-logout did not return after opening failed")
			}
			require.Nil(t, result.op)
			require.Equal(t, codes.Unavailable, status.Code(result.err))
			require.NoError(t, rollback.contextErr)
			require.Positive(t, rollback.budget)
			require.LessOrEqual(t, rollback.budget, 5*time.Second)

			if !tc.loseWriterConnection {
				require.False(t, rollback.connClosed)
				select {
				case completed := <-trace.completed:
					require.NoError(t, completed.Err)
					require.Equal(t, "ROLLBACK", completed.CommandTag.String())
				default:
					t.Fatal("PostgreSQL did not confirm rollback")
				}
				require.EqualValues(t, 2, trace.begins.Load())
				requirePartialOutcomeLanded(t, ctx, primary, sessions, uid, digest, result.err)
				requireForceLogoutAtomicReceipt(t, ctx, primary, uid, codes.Unavailable, "could not end the login session")
				return
			}
			require.True(t, rollback.connClosed, "the driver lost the connection before rollback")
			select {
			case completed := <-trace.completed:
				require.Error(t, completed.Err)
				require.Empty(t, completed.CommandTag.String())
			default:
				// pgx can fail to clear cached statements before reporting the command's completion.
			}
			require.EqualValues(t, 1, trace.begins.Load())
			require.Equal(t, shared.UnavailableMessage, status.Convert(result.err).Message())
			require.Equal(t, humansession.SessionFound, resolveReason(t, ctx, sessions, digest))
			user, minted := cutoffRecords(t, ctx, primary, uid)
			require.Zero(t, user)
			require.Zero(t, minted)
			require.Empty(t, forceLogoutRecords(t, ctx, primary, uid))
			var pending bool
			require.NoError(t, primary.QueryRow(ctx, `SELECT NOT done AND error_code IS NULL
			  AND execution_token IS NOT NULL AND execution_effect IS NULL AND response_type IS NULL
			  FROM ONLY kaname.operations WHERE principal_id=$1`, forceLogoutAdminID).Scan(&pending))
			require.True(t, pending, "an unknown rollback must leave the admitted operation available for recovery")
		})
	}
}

type forceLogoutOpenRollbackObservation struct {
	contextErr error
	budget     time.Duration
	connClosed bool
}

type forceLogoutOpenRollbackTrace struct {
	begins      atomic.Int32
	sawRollback atomic.Bool
	rollback    chan forceLogoutOpenRollbackObservation
	completed   chan pgx.TraceQueryEndData
}

type forceLogoutOpenRollbackTraceKey struct{}

func (tr *forceLogoutOpenRollbackTrace) TraceQueryStart(ctx context.Context, conn *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	if strings.HasPrefix(data.SQL, "begin") {
		tr.begins.Add(1)
	}
	if data.SQL != "rollback" || tr.sawRollback.Swap(true) {
		return ctx
	}
	observation := forceLogoutOpenRollbackObservation{contextErr: ctx.Err(), connClosed: conn.IsClosed()}
	if until, ok := ctx.Deadline(); ok {
		observation.budget = time.Until(until)
	}
	tr.rollback <- observation
	return context.WithValue(ctx, forceLogoutOpenRollbackTraceKey{}, true)
}

func (tr *forceLogoutOpenRollbackTrace) TraceQueryEnd(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryEndData) {
	if ctx.Value(forceLogoutOpenRollbackTraceKey{}) == true {
		tr.completed <- data
	}
}
