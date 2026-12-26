// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package internal_iam_test

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	operationpb "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/grpcsrv"
	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/corelib/principalwire"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/humansession"
	internaliam "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/internal_iam"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/edgecredential"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/testsupport/momentclock"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

// Keep the request at the point where the internal listener hands it to the
// handler. The operation reader and writer must each resolve the same login.
func forwardedForceLogout(t *testing.T, ctx context.Context, uid domain.UserID, sid domain.HumanSessionID, jti string) context.Context {
	t.Helper()
	ctx = metadata.NewIncomingContext(ctx, metadata.Pairs(
		principalwire.MetaPrincipalType, "user", principalwire.MetaPrincipalID, string(uid),
		principalwire.MetaTokenACR, "2", principalwire.MetaTokenSessionID, string(sid),
		principalwire.MetaTokenJti, jti,
	))
	var forwarded context.Context
	accept := grpc.UnaryHandler(func(c context.Context, _ any) (any, error) {
		forwarded = c
		return nil, nil
	})
	info := &grpc.UnaryServerInfo{FullMethod: iamv1.InternalIAMService_ForceLogout_FullMethodName}
	chain := grpcsrv.PrincipalExtractUnary(grpcsrv.NewTrustDomain(""), grpcsrv.NewTrustedForwarders())
	for i := len(chain) - 1; i >= 0; i-- {
		intercept, next := chain[i], accept
		accept = func(c context.Context, request any) (any, error) {
			return intercept(c, request, info, next)
		}
	}
	_, err := accept(ctx, &iamv1.ForceLogoutRequest{})
	require.NoError(t, err)
	require.NotNil(t, forwarded)
	return forwarded
}

type commitProbeSessions struct {
	internaliam.OwnSessions
	lost            bool
	entered, resume chan struct{}
	abortCommit     chan struct{}
	commits         int
}

func (p *commitProbeSessions) ForceLogoutWriter(ctx context.Context, uid domain.UserID, wait time.Duration) (internaliam.OwnSessionsWriter, error) {
	w, err := p.OwnSessions.ForceLogoutWriter(ctx, uid, wait)
	if err != nil {
		return nil, err
	}
	return &commitProbeWriter{w, p}, nil
}

type commitProbeWriter struct {
	internaliam.OwnSessionsWriter
	probe *commitProbeSessions
}

func (w *commitProbeWriter) Commit(ctx context.Context) error {
	p := w.probe
	if p.entered != nil {
		select {
		case p.entered <- struct{}{}:
		case <-ctx.Done():
			return ctx.Err()
		}
		select {
		case <-p.resume:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	if p.abortCommit != nil {
		// The writer loses its transaction. Cancel is already queued on
		// its last row lock and commits before the transport reports loss.
		if err := w.OwnSessionsWriter.Rollback(ctx); err != nil {
			return err
		}
		select {
		case <-p.abortCommit:
			return errors.New("probe: COMMIT failed before being accepted")
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	if err := w.OwnSessionsWriter.Commit(ctx); err != nil {
		return err
	}
	p.commits++
	if p.lost {
		return errors.New("probe: lost COMMIT acknowledgement")
	}
	return nil
}

type forceLogoutAdmissionCase struct {
	name                                      string
	partial, cancelFirst, loseACK, lateCancel bool
	abortCommit                               bool
}

func TestForceLogoutAdmittedReceiptAgreesWithTeardown(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: PostgreSQL")
	}
	for _, tc := range []forceLogoutAdmissionCase{
		{name: "completed"}, {name: "canceled", cancelFirst: true}, {name: "partial", partial: true}, {name: "canceled-partial", partial: true, cancelFirst: true},
		{name: "lost-ack", loseACK: true}, {name: "lost-partial-ack", partial: true, loseACK: true},
		{name: "cancel-at-commit", lateCancel: true}, {name: "cancel-at-partial-commit", lateCancel: true, partial: true},
		{name: "cancel-after-abort", lateCancel: true, abortCommit: true},
		{name: "cancel-after-partial-abort", partial: true, lateCancel: true, abortCommit: true},
	} {
		t.Run(tc.name, func(t *testing.T) { checkAdmittedForceLogout(t, tc) })
	}
}

func checkAdmittedForceLogout(t *testing.T, tc forceLogoutAdmissionCase) {
	partial, cancelFirst := tc.partial, tc.cancelFirst
	handler, primary, reader, admin := newForceLogoutLoginBoundary(t)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	target := seedForceLogoutUser(t, ctx, primary)
	sessions := kanamepg.NewHumanSessionRepo(primary)
	now, err := kanamepg.NewSharedClock(primary).Now(ctx)
	require.NoError(t, err)
	client := seedForceLogoutOAuthClient(t, ctx, primary)
	newLogin := func() (domain.HumanSessionID, string) {
		t.Helper()
		at := now.Add(-time.Minute)
		sid := domain.HumanSessionID(ids.NewHyphenID("hss"))
		w, err := sessions.Writer(ctx)
		require.NoError(t, err)
		defer func() { _ = w.Rollback(ctx) }()
		_, found, err := w.LockPersonForLogin(ctx, admin)
		require.NoError(t, err)
		require.False(t, found)
		require.NoError(t, w.InsertSession(ctx, domain.HumanSession{
			ID: sid, UserID: admin, AuthenticatedAt: at, LastPresentedAt: at, ExpiresAt: at.Add(12 * time.Hour),
			AssuranceLevel: "2", PresentedMethods: []string{"password", "totp"}, OperationScope: domain.OperationScope{Global: true},
		}, domain.BearerDigest(freshBearerDigest(t))))
		require.NoError(t, w.Commit(ctx))
		ceremony := kanamepg.NewOAuthCeremonyRepo(primary)
		family := issueForceLogoutOAuthFamily(t, ctx, ceremony, client, admin, sid)
		jti := ids.NewID("tok")
		require.NoError(t, ceremony.RecordAccessToken(ctx, jti, family, now, now.Add(time.Hour)))
		return sid, jti
	}
	sid, jti := newLogin()
	otherSID, otherJTI := newLogin()
	adminCtx := forwardedForceLogout(t, ctx, admin, sid, jti)
	cutoff := now.Add(-time.Second)
	_, oldDigest := seedForceLogoutLoginSession(t, ctx, sessions, target, cutoff)
	repo, err := kanamepg.NewOperationRepo(reader, shared.NewTerminalRefusalRepo(operations.NewRepo(reader, "kaname")))
	require.NoError(t, err)
	handler.WithCutoffClock(momentclock.Func(func() time.Time { return cutoff })).WithOperations(repo).WithOwnSessions(sessions)
	req := &iamv1.ForceLogoutRequest{UserId: string(target)}
	// Both logins have a live global session and an issuance for this
	// administrator. Mismatched pairs must fail in both directions.
	for _, pair := range []context.Context{
		forwardedForceLogout(t, ctx, admin, sid, otherJTI),
		forwardedForceLogout(t, ctx, admin, otherSID, jti),
	} {
		_, err = handler.ForceLogout(pair, req)
		require.Equal(t, codes.PermissionDenied, status.Code(err))
	}
	requireLiveBefore(t, ctx, sessions, oldDigest)
	var n int
	require.NoError(t, reader.QueryRow(ctx, "SELECT count(*) FROM kaname.operations").Scan(&n))
	require.Zero(t, n)

	if partial {
		installRejectedSessionEnd(t, ctx, primary)
	}
	probe := &commitProbeSessions{OwnSessions: sessions, lost: tc.loseACK}
	if tc.lateCancel {
		probe.entered, probe.resume = make(chan struct{}, 1), make(chan struct{})
	}
	if tc.abortCommit {
		probe.abortCommit = make(chan struct{})
	}
	resume, terminal := startForceLogoutAtLoginBarrier(t, adminCtx, handler, probe, req)
	var id string
	require.NoError(t, reader.QueryRow(ctx, `SELECT o.id FROM kaname.operations o
		JOIN kaname.operation_admissions a ON a.operation_id=o.id
		WHERE NOT o.done AND a.principal_id=$1 AND a.target_id=$2`, admin, target).Scan(&id))
	public := shared.PublicOperationHandler(repo.PublicReads())
	readCtx := edgecredential.From(adminCtx)
	get := &operationpb.GetOperationRequest{OperationId: id}
	stop := &operationpb.CancelOperationRequest{OperationId: id}
	pending, err := public.Get(readCtx, get)
	require.NoError(t, err)
	require.False(t, pending.GetDone())
	if cancelFirst {
		for range 2 {
			receipt, err := public.Cancel(readCtx, stop)
			require.NoError(t, err)
			require.Equal(t, id, receipt.GetId())
			require.True(t, receipt.GetDone())
			require.Equal(t, int32(codes.Canceled), receipt.GetError().GetCode())
		}
	}
	_, later := seedForceLogoutLoginSession(t, ctx, sessions, target, now)
	close(resume)
	if tc.lateCancel {
		select {
		case <-probe.entered:
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
		finished := make(chan error, 1)
		go func() { _, err := public.Cancel(readCtx, stop); finished <- err }()
		blocked := func() bool {
			var waiting bool
			// PostgreSQL may truncate the waiting statement before FOR UPDATE.
			// Match its actual blocker and both statement prefixes instead.
			err := reader.QueryRow(ctx, `SELECT EXISTS(
				SELECT FROM pg_stat_activity waiter
				JOIN pg_stat_activity writer ON writer.pid=ANY(pg_blocking_pids(waiter.pid))
				WHERE waiter.datname=current_database() AND writer.datname=current_database()
				  AND waiter.wait_event_type='Lock' AND writer.state='idle in transaction'
				  AND waiter.query LIKE 'SELECT true FROM ONLY kaname.operations o%operation_admissions%'
				  AND writer.query LIKE 'UPDATE ONLY kaname.operations%done=true%')`).Scan(&waiting)
			return err == nil && waiting
		}
		waiting := assert.Eventually(t, blocked, time.Second, 5*time.Millisecond)
		close(probe.resume)
		require.True(t, waiting)
		select {
		case err := <-finished:
			if tc.abortCommit {
				close(probe.abortCommit)
				require.NoError(t, err)
			} else {
				require.Equal(t, codes.FailedPrecondition, status.Code(err))
			}
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	var reply forceLogoutLoginReply
	select {
	case reply = <-terminal:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	final, err := public.Get(readCtx, get)
	require.NoError(t, err)
	require.True(t, final.GetDone())
	require.Equal(t, id, final.GetId())
	stored := pollForceLogoutOperationToDone(t, ctx, operations.NewRepo(reader, "kaname"), id)
	require.Equal(t, stored.Error.GetCode(), final.GetError().GetCode())
	requireLiveBefore(t, ctx, sessions, later)
	var cutoffs int
	require.NoError(t, reader.QueryRow(ctx, `SELECT (SELECT count(*) FROM kaname.user_token_revocations WHERE user_id=$1 AND revoke_before=$2)
 + (SELECT count(*) FROM kaname.minted_token_revocations WHERE subject=$1 AND revoke_before=$2)`, target, cutoff).Scan(&cutoffs))
	if cancelFirst || tc.abortCommit {
		require.Zero(t, probe.commits)
		require.Equal(t, codes.FailedPrecondition, status.Code(reply.err))
		require.Nil(t, reply.op)
		require.Equal(t, int32(codes.Canceled), stored.Error.GetCode())
		require.Nil(t, stored.Response)
		require.Zero(t, cutoffs)
		require.Empty(t, forceLogoutRecords(t, ctx, reader, target))
		requireLiveBefore(t, ctx, sessions, oldDigest)
		return
	}
	require.Equal(t, 1, probe.commits)
	require.Equal(t, 2, cutoffs)
	_, err = public.Cancel(readCtx, stop)
	require.Equal(t, codes.FailedPrecondition, status.Code(err))
	event := requireOneForceLogoutRecord(t, ctx, reader, target)
	require.Equal(t, string(admin), event["actor"])
	if partial {
		require.Equal(t, codes.Unavailable, status.Code(reply.err))
		require.Equal(t, "could not end the login session", status.Convert(reply.err).Message())
		require.Nil(t, reply.op)
		require.Equal(t, int32(codes.Unavailable), stored.Error.GetCode())
		require.Equal(t, "could not end the login session", stored.Error.GetMessage())
		require.Nil(t, stored.Response)
		require.Equal(t, "failed", event["session_teardown"])
		require.Equal(t, humansession.SessionFound, resolveReason(t, ctx, sessions, oldDigest))
		return
	}
	require.NoError(t, reply.err)
	require.Equal(t, id, reply.op.GetId())
	require.True(t, reply.op.GetDone())
	require.NotNil(t, reply.op.GetResponse())
	require.Nil(t, stored.Error)
	require.Equal(t, reply.op.GetResponse().GetTypeUrl(), stored.Response.GetTypeUrl())
	require.Equal(t, reply.op.GetResponse().GetValue(), stored.Response.GetValue())
	require.Equal(t, humansession.NoSessionEnded, resolveReason(t, ctx, sessions, oldDigest))
	require.Equal(t, json.Number("1"), event["sessions_ended"])
}
