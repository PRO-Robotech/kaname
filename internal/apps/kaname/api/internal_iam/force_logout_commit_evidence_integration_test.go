// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package internal_iam_test

import (
	"context"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/humansession"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type forceLogoutLostCommitReply struct {
	net.Conn
	armed atomic.Bool
	lost  *atomic.Int32
}

func (c *forceLogoutLostCommitReply) Read(dst []byte) (int, error) {
	n, err := c.Conn.Read(dst)
	if err == nil && n != 0 && c.armed.Swap(false) {
		// PostgreSQL has replied. The driver receives a transport failure
		// before it can tell whether the server committed or rolled back.
		c.lost.Add(1)
		_ = c.Conn.Close()
		return 0, io.ErrUnexpectedEOF
	}
	return n, err
}

type forceLogoutCommitTracer struct {
	lost         *atomic.Int32
	beforeCommit func(context.Context, *pgx.Conn)
	afterCommit  func(error)
}

type forceLogoutCommitQueryKey struct{}

func (tr forceLogoutCommitTracer) TraceQueryStart(ctx context.Context, conn *pgx.Conn, query pgx.TraceQueryStartData) context.Context {
	if !strings.EqualFold(query.SQL, "commit") {
		return ctx
	}
	if tr.beforeCommit != nil {
		tr.beforeCommit(ctx, conn)
	}
	if tr.lost != nil {
		conn.PgConn().Conn().(*forceLogoutLostCommitReply).armed.Store(true)
	}
	return context.WithValue(ctx, forceLogoutCommitQueryKey{}, true)
}

func (tr forceLogoutCommitTracer) TraceQueryEnd(ctx context.Context, _ *pgx.Conn, query pgx.TraceQueryEndData) {
	if tr.afterCommit != nil && ctx.Value(forceLogoutCommitQueryKey{}) == true {
		tr.afterCommit(query.Err)
	}
}

func forceLogoutWriterWithCommitProbe(t *testing.T, ctx context.Context, pool *pgxpool.Pool, tracer forceLogoutCommitTracer) *kanamepg.HumanSessionRepo {
	t.Helper()
	config := pool.Config()
	if tracer.lost != nil {
		dial := config.ConnConfig.DialFunc
		config.ConnConfig.DialFunc = func(ctx context.Context, network, address string) (net.Conn, error) {
			conn, err := dial(ctx, network, address)
			if err != nil {
				return nil, err
			}
			return &forceLogoutLostCommitReply{Conn: conn, lost: tracer.lost}, nil
		}
	}
	config.ConnConfig.Tracer = tracer
	writerPool, err := pgxpool.NewWithConfig(ctx, config)
	require.NoError(t, err)
	t.Cleanup(writerPool.Close)
	return kanamepg.NewHumanSessionRepo(writerPool)
}

func TestForceLogoutResolvesLostCommitReplyFromPrimary(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping PostgreSQL integration test")
	}

	for _, name := range []string{"full", "partial", "first-commit-refused"} {
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			handler, primary := newForceLogoutHandler(t)
			var lost atomic.Int32
			handler.WithOwnSessions(forceLogoutWriterWithCommitProbe(t, ctx, primary, forceLogoutCommitTracer{lost: &lost}))

			uid := seedForceLogoutUser(t, ctx, primary)
			seedOwnLoginSession(t, ctx, primary, uid, outcomeSessionDigestA)
			sessions := kanamepg.NewHumanSessionRepo(primary)
			requireLiveBefore(t, ctx, sessions, outcomeSessionDigestA)

			switch name {
			case "partial":
				refuseForceLogoutTeardown(t, ctx, primary)
			case "first-commit-refused":
				_, err := primary.Exec(ctx, `
					CREATE FUNCTION kaname.probe_refuse_force_logout_commit() RETURNS trigger
					LANGUAGE plpgsql AS $$
					BEGIN
						RAISE EXCEPTION 'probe: force-logout commit refused';
					END $$;
					CREATE CONSTRAINT TRIGGER probe_refuse_force_logout_commit
					AFTER INSERT ON kaname.audit_outbox DEFERRABLE INITIALLY DEFERRED
					FOR EACH ROW WHEN (NEW.event_type='iam.session.force_logout')
					EXECUTE FUNCTION kaname.probe_refuse_force_logout_commit()`)
				require.NoError(t, err)
			}

			op, err := handler.ForceLogout(forceLogoutAdminCtx(), &iamv1.ForceLogoutRequest{UserId: string(uid)})
			require.EqualValues(t, 1, lost.Load(), "the driver must lose exactly one reply")
			recovery := newForceLogoutRecoveryReader(t, ctx, primary)
			step, recoveryErr := recovery.RecoverOperation(ctx)
			require.NoError(t, recoveryErr)
			require.Equal(t, kanamepg.OperationRecoveryNone, step.Outcome)
			switch name {
			case "full":
				require.NoError(t, err)
				require.True(t, op.GetDone())
				requireForceLogoutAtomicReceipt(t, ctx, primary, uid, codes.OK, "")
				require.Equal(t, humansession.NoSessionEnded, resolveReason(t, ctx, sessions, outcomeSessionDigestA))
				require.Equal(t, "ended", requireOneForceLogoutRecord(t, ctx, primary, uid)["session_teardown"])
			case "partial":
				require.Equal(t, codes.Unavailable, status.Code(err))
				require.Equal(t, "could not end the login session", status.Convert(err).Message())
				requireForceLogoutAtomicReceipt(t, ctx, primary, uid, codes.Unavailable, "could not end the login session")
				require.Equal(t, humansession.SessionFound, resolveReason(t, ctx, sessions, outcomeSessionDigestA))
				require.Equal(t, "failed", requireOneForceLogoutRecord(t, ctx, primary, uid)["session_teardown"])
			case "first-commit-refused":
				require.Error(t, err)
				require.Nil(t, op)
				require.Equal(t, humansession.SessionFound, resolveReason(t, ctx, sessions, outcomeSessionDigestA))
				require.Empty(t, forceLogoutRecords(t, ctx, primary, uid))
				user, minted := cutoffRecords(t, ctx, primary, uid)
				require.Zero(t, user)
				require.Zero(t, minted)
				var failed bool
				require.NoError(t, primary.QueryRow(ctx, `SELECT done AND error_code IS NOT NULL AND execution_effect IS NULL
					FROM ONLY kaname.operations WHERE principal_id=$1`, forceLogoutAdminID).Scan(&failed))
				require.True(t, failed)
			}
		})
	}
}

func newForceLogoutRecoveryReader(t *testing.T, ctx context.Context, primary *pgxpool.Pool) *kanamepg.OperationRepo {
	t.Helper()
	config := primary.Config()
	config.MinConns, config.MaxConns = 0, 1
	replica, err := pgxpool.NewWithConfig(ctx, config)
	require.NoError(t, err)
	t.Cleanup(replica.Close)
	return forceLogoutOperationRepo(t, replica)
}

func TestForceLogoutRecoveryInterruptsAnAbandonedAdmissionWithoutChanges(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping PostgreSQL integration test")
	}
	_, primary := newForceLogoutHandler(t)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	uid := seedForceLogoutUser(t, ctx, primary)
	digest := freshBearerDigest(t)
	seedOwnLoginSession(t, ctx, primary, uid, digest)
	sessions := kanamepg.NewHumanSessionRepo(primary)
	requireLiveBefore(t, ctx, sessions, digest)

	repo := forceLogoutOperationRepo(t, primary)
	op, err := operations.NewFromContext(forceLogoutAdminCtx(), domain.PrefixOperationIAM,
		"Force logout user", &iamv1.ForceLogoutMetadata{UserId: string(uid)})
	require.NoError(t, err)
	require.NoError(t, repo.Create(ctx, op))
	attempt := repo.NewOperationExecution(op.ID)
	claimed, err := attempt.ClaimForExecution(ctx, op.ID)
	require.NoError(t, err)
	require.True(t, claimed)

	recovery := newForceLogoutRecoveryReader(t, ctx, primary)
	step, err := recovery.RecoverOperation(ctx)
	require.NoError(t, err)
	require.Equal(t, kanamepg.OperationRecoveryNone, step.Outcome, "a live attempt may still apply the command")
	tag, err := primary.Exec(ctx, `UPDATE ONLY kaname.operations
		SET execution_started_at=clock_timestamp()-interval '31 seconds',
		    execution_due_at=clock_timestamp()-interval '1 second' WHERE id=$1`, op.ID)
	require.NoError(t, err)
	require.EqualValues(t, 1, tag.RowsAffected())

	step, err = recovery.RecoverOperation(ctx)
	require.NoError(t, err)
	require.Equal(t, kanamepg.OperationRecoveryInterrupted, step.Outcome)
	stored, err := recovery.Get(ctx, op.ID)
	require.NoError(t, err)
	require.True(t, stored.Done)
	require.Nil(t, stored.Response)
	require.NotNil(t, stored.Error)
	require.Equal(t, int32(codes.Internal), stored.Error.GetCode())
	require.Equal(t, "operation interrupted before completion", stored.Error.GetMessage())
	renewed, err := attempt.RenewExecution(ctx)
	require.NoError(t, err)
	require.False(t, renewed)

	// A late worker can reach the real writer, but its stale attempt cannot
	// authorize the staged changes to the session and both cutoffs.
	late, err := sessions.ForceLogoutWriter(ctx, uid, time.Second)
	require.NoError(t, err)
	defer func() { _ = late.Rollback(ctx) }()
	at := time.Now().UTC()
	n, err := late.EndOtherSessions(ctx, uid, "", at, domain.RevokeReasonAdminForceLogout)
	require.NoError(t, err)
	require.Equal(t, 1, n)
	require.NoError(t, late.UpsertCutoff(ctx, domain.UserTokenRevocation{
		UserID: uid, RevokeBefore: at, Reason: domain.RevokeReasonAdminForceLogout,
	}, domain.UserID(forceLogoutAdminID)))
	require.Error(t, attempt.RecordEffect(ctx, late))
	require.NoError(t, late.Rollback(ctx))

	require.Equal(t, humansession.SessionFound, resolveReason(t, ctx, sessions, digest))
	user, minted := cutoffRecords(t, ctx, primary, uid)
	require.Zero(t, user)
	require.Zero(t, minted)
	require.Empty(t, forceLogoutRecords(t, ctx, primary, uid))
}
