// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package internal_iam_test

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"testing"
	"time"

	operationpb "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/humansession"
	internaliam "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/internal_iam"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/authzcascade"
	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/edgecredential"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/personmarks"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	"github.com/PRO-Robotech/kaname/internal/service"
	"github.com/PRO-Robotech/kaname/internal/testsupport/momentclock"
	"github.com/PRO-Robotech/kaname/internal/tokenrevocation"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

func grantForceLogoutLoginAdmin(t *testing.T, ctx context.Context, pool *pgxpool.Pool, uid domain.UserID) {
	t.Helper()
	tx, err := pool.Begin(ctx)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback(ctx) }()
	_, created, err := kanamepg.NewClusterAdminGrantWriter(pool).Grant(ctx, tx, domain.GrantSubjectTypeUser, domain.SubjectID(uid), string(uid))
	require.NoError(t, err)
	require.True(t, created)
	require.NoError(t, kanamepg.NewFGAOutboxEmitter().EmitWriteTx(ctx, tx, []service.RelationTuple{{
		User: "user:" + string(uid), Relation: "system_admin", Object: "cluster:" + domain.ClusterSingletonID,
	}}))
	require.NoError(t, tx.Commit(ctx))
}

func forceLogoutLoginContext(ctx context.Context, user domain.UserID) context.Context {
	return operations.WithPrincipal(ctx, operations.Principal{Type: "user", ID: string(user)})
}

func insertForceLogoutLoginSession(t *testing.T, ctx context.Context, w humansession.Writer, uid domain.UserID, digest string, at time.Time) domain.HumanSessionID {
	t.Helper()
	id := domain.HumanSessionID(ids.NewHyphenID("hss"))
	require.NoError(t, w.InsertSession(ctx, domain.HumanSession{
		ID: id, UserID: uid,
		AuthenticatedAt: at, LastPresentedAt: at, ExpiresAt: at.Add(12 * time.Hour),
		AssuranceLevel: "1", PresentedMethods: []string{"password"},
	}, domain.BearerDigest(digest)))
	return id
}

func seedForceLogoutLoginSession(t *testing.T, ctx context.Context, store *kanamepg.HumanSessionRepo, uid domain.UserID, at time.Time) (domain.HumanSessionID, string) {
	t.Helper()
	w, err := store.Writer(ctx)
	require.NoError(t, err)
	defer func() { _ = w.Rollback(ctx) }()
	_, found, err := w.LockPersonForLogin(ctx, uid)
	require.NoError(t, err)
	require.False(t, found, "fixture login must start before any committed cutoff for its person")
	digest := freshBearerDigest(t)
	id := insertForceLogoutLoginSession(t, ctx, w, uid, digest, at)
	require.NoError(t, w.Commit(ctx))
	return id, digest
}

func seedForceLogoutOAuthClient(t *testing.T, ctx context.Context, pool *pgxpool.Pool) domain.InteractiveClient {
	t.Helper()
	id := ids.NewHyphenID(ids.PrefixInteractiveClientHyphen)
	client, err := kanamepg.NewInteractiveClientRepo(pool).Insert(ctx, domain.InteractiveClient{
		ID:                      domain.InteractiveClientID(id),
		Name:                    "force-logout-login-test",
		ClientID:                "provider-" + id,
		RedirectURIs:            []string{"https://app.example.test/cb"},
		Audiences:               []string{"https://app.example.test"},
		GrantTypes:              []string{"authorization_code", "refresh_token"},
		TokenEndpointAuthMethod: "none",
		Status:                  domain.InteractiveClientActive,
	}, domain.LoginVerifier{})
	require.NoError(t, err)
	return client
}

func issueForceLogoutOAuthFamily(t *testing.T, ctx context.Context, repo *kanamepg.OAuthCeremonyRepo,
	client domain.InteractiveClient, user domain.UserID, session domain.HumanSessionID,
) string {
	t.Helper()
	family := ids.NewHyphenID(ids.PrefixTokenFamilyHyphen)
	require.NoError(t, repo.IssueAuthorizationCode(ctx, kanamepg.NewAuthorizationCode{
		Context: domain.CeremonyContext{
			FamilyID: family, ClientID: client.ClientID, UserID: string(user), SessionID: string(session),
			Scope: []string{domain.CeremonyScopeOpenID},
		},
		CodeDigest:          freshBearerDigest(t),
		RedirectURI:         client.RedirectURIs[0],
		CodeChallenge:       "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
		CodeChallengeMethod: domain.PKCEMethodS256,
		ACR:                 "1",
		TTL:                 time.Minute,
	}))
	return family
}

func requireForceLogoutOAuthFamily(t *testing.T, ctx context.Context, pool *pgxpool.Pool,
	family string, reason domain.FamilyRevocationReason,
) {
	t.Helper()
	var live bool
	var gotReason string
	require.NoError(t, pool.QueryRow(ctx, `
		SELECT live, COALESCE(revoked_reason, '')
		FROM kaname.token_families WHERE id = $1`, family).Scan(&live, &gotReason))
	require.Equal(t, reason == "", live, "OAuth family %s live state", family)
	require.Equal(t, string(reason), gotReason, "OAuth family %s revocation reason", family)
}

// Hold the handler after it samples its cutoff so a later login can acquire the
// person's row before the handler enters its session-set transaction.
type forceLogoutLoginBarrier struct {
	internaliam.OwnSessions
	entered chan struct{}
	resume  chan struct{}
}

func (b forceLogoutLoginBarrier) ForceLogoutWriter(ctx context.Context, user domain.UserID, wait time.Duration) (internaliam.OwnSessionsWriter, error) {
	select {
	case b.entered <- struct{}{}:
	default:
	}
	select {
	case <-b.resume:
		return b.OwnSessions.ForceLogoutWriter(ctx, user, wait)
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

type forceLogoutLoginReply struct {
	op  *operationpb.Operation
	err error
}

func startForceLogoutAtLoginBarrier(t *testing.T, adminCtx context.Context, handler *internaliam.Handler,
	store internaliam.OwnSessions, request *iamv1.ForceLogoutRequest,
) (resume chan struct{}, terminal <-chan forceLogoutLoginReply) {
	t.Helper()
	barrier := forceLogoutLoginBarrier{OwnSessions: store, entered: make(chan struct{}, 1), resume: make(chan struct{})}
	handler.WithOwnSessions(barrier)
	done := make(chan forceLogoutLoginReply, 1)
	go func() {
		op, err := handler.ForceLogout(adminCtx, request)
		done <- forceLogoutLoginReply{op, err}
	}()
	select {
	case <-barrier.entered:
	case result := <-done:
		t.Fatalf("ForceLogout returned before opening its writer: %v", result.err)
	case <-adminCtx.Done():
		t.Fatal(adminCtx.Err())
	}
	return barrier.resume, done
}

func awaitForceLogoutLogin(t *testing.T, ctx context.Context, terminal <-chan forceLogoutLoginReply) *operationpb.Operation {
	t.Helper()
	select {
	case result := <-terminal:
		require.NoError(t, result.err)
		return result.op
	case <-ctx.Done():
		t.Fatal(ctx.Err())
		return nil
	}
}

func newForceLogoutLoginBoundary(t *testing.T) (*internaliam.Handler, *pgxpool.Pool, *pgxpool.Pool, domain.UserID) {
	t.Helper()
	handler, primary := newForceLogoutHandler(t)
	ctx := t.Context()
	reader, err := pgxpool.NewWithConfig(ctx, primary.Config())
	require.NoError(t, err)
	t.Cleanup(reader.Close)
	admin := seedForceLogoutUser(t, ctx, primary)
	grantForceLogoutLoginAdmin(t, ctx, primary, admin)
	plans, err := authzmodel.New(authzmodel.DSL)
	require.NoError(t, err)
	handler.WithAdminChecker(authzcascade.WrapAdmitted(relverdict.NewPreparedAsker(reader, plans), personmarks.New(reader)))
	return handler, primary, reader, admin
}

func TestForceLogoutRespectsLoginMomentAcrossTheSessionLock(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping PostgreSQL integration test")
	}
	for _, scenario := range []struct {
		name       string
		endOffsets []time.Duration
	}{
		{name: "zero"},
		{name: "older-and-equal", endOffsets: []time.Duration{-time.Microsecond, 0}},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			handler, primary, reader, admin := newForceLogoutLoginBoundary(t)
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			target := seedForceLogoutUser(t, ctx, primary)
			foreign := seedForceLogoutUser(t, ctx, primary)
			clock := kanamepg.NewSharedClock(primary)
			now, err := clock.Now(ctx)
			require.NoError(t, err)
			// Pin one cutoff on a whole second so the minted-token reader can also
			// exercise exact equality at its wire precision.
			cutoff := now.Truncate(time.Second).Add(-time.Second)
			handler.WithCutoffClock(momentclock.Func(func() time.Time { return cutoff }))
			writer := kanamepg.NewHumanSessionRepo(primary)
			sessionReader := kanamepg.NewHumanSessionRepo(reader)
			_, foreignDigest := seedForceLogoutLoginSession(t, ctx, writer, foreign, cutoff)
			requireLiveBefore(t, ctx, sessionReader, foreignDigest)
			var eligibleDigests []string
			for _, offset := range scenario.endOffsets {
				_, digest := seedForceLogoutLoginSession(t, ctx, writer, target, cutoff.Add(offset))
				requireLiveBefore(t, ctx, sessionReader, digest)
				eligibleDigests = append(eligibleDigests, digest)
			}

			for _, denied := range []struct {
				caller    domain.UserID
				bodyActor string
				code      codes.Code
			}{
				{caller: foreign, code: codes.PermissionDenied},
				{caller: admin, bodyActor: string(foreign), code: codes.InvalidArgument},
			} {
				op, err := handler.ForceLogout(forceLogoutLoginContext(ctx, denied.caller), &iamv1.ForceLogoutRequest{
					UserId: string(target), ActorId: denied.bodyActor,
				})
				require.Equal(t, denied.code, status.Code(err))
				require.Nil(t, op)
			}
			user, minted := cutoffRecords(t, ctx, reader, target)
			require.Zero(t, user)
			require.Zero(t, minted)
			require.Empty(t, forceLogoutRecords(t, ctx, reader, target))
			var operationsBefore int
			require.NoError(t, reader.QueryRow(ctx, `SELECT count(*) FROM kaname.operations`).Scan(&operationsBefore))
			require.Zero(t, operationsBefore)
			for _, digest := range eligibleDigests {
				requireLiveBefore(t, ctx, sessionReader, digest)
			}

			resume, terminal := startForceLogoutAtLoginBarrier(t, forceLogoutLoginContext(ctx, admin), handler, writer,
				&iamv1.ForceLogoutRequest{UserId: string(target)})

			// Production login samples the shared clock before opening its writer.
			authAt, err := clock.Now(ctx)
			require.NoError(t, err)
			require.True(t, authAt.After(cutoff))
			login, err := writer.Writer(ctx)
			require.NoError(t, err)
			defer func() { _ = login.Rollback(ctx) }()
			_, found, err := login.LockPersonForLogin(ctx, target)
			require.NoError(t, err)
			require.False(t, found)
			close(resume)
			isWaitingForPerson := func() (bool, error) {
				var waiting bool
				err := reader.QueryRow(ctx, `SELECT EXISTS(
					SELECT 1 FROM pg_stat_activity
					WHERE datname=current_database() AND wait_event_type='Lock'
					  AND query LIKE '%FOR NO KEY UPDATE%' AND cardinality(pg_blocking_pids(pid)) > 0)`).Scan(&waiting)
				return waiting, err
			}
			require.Eventually(t, func() bool {
				waiting, err := isWaitingForPerson()
				return err == nil && waiting
			}, 1500*time.Millisecond, 5*time.Millisecond, "ForceLogout must wait for the in-flight login on the person's row")

			// The independent person must commit a fresh login while the target
			// login still holds its row and ForceLogout is still waiting for it.
			foreignCtx, cancelForeign := context.WithTimeout(ctx, time.Second)
			defer cancelForeign()
			foreignAt, err := kanamepg.NewSharedClock(reader).Now(foreignCtx)
			require.NoError(t, err)
			_, freshForeignDigest := seedForceLogoutLoginSession(t, foreignCtx, sessionReader, foreign, foreignAt)
			requireLiveBefore(t, ctx, sessionReader, freshForeignDigest)
			waiting, err := isWaitingForPerson()
			require.NoError(t, err)
			require.True(t, waiting, "the target row must still block ForceLogout after the independent login commits")

			newDigest := freshBearerDigest(t)
			insertForceLogoutLoginSession(t, ctx, login, target, newDigest, authAt)
			require.NoError(t, login.Commit(ctx))
			op := awaitForceLogoutLogin(t, ctx, terminal)
			stored := pollForceLogoutOperationToDone(t, ctx, operations.NewRepo(reader, "kaname"), op.GetId())
			require.Equal(t, string(admin), stored.Principal.ID)
			require.Nil(t, stored.Error)

			require.Equal(t, humansession.SessionFound, resolveReason(t, ctx, sessionReader, newDigest), "the login later than the cutoff must survive")
			require.Equal(t, humansession.SessionFound, resolveReason(t, ctx, sessionReader, foreignDigest))
			require.Equal(t, humansession.SessionFound, resolveReason(t, ctx, sessionReader, freshForeignDigest))
			for _, digest := range eligibleDigests {
				require.Equal(t, humansession.NoSessionEnded, resolveReason(t, ctx, sessionReader, digest))
			}
			event := requireOneForceLogoutRecord(t, ctx, reader, target)
			require.Equal(t, string(admin), event["actor"])
			require.Equal(t, "ended", event["session_teardown"])
			require.Equal(t, json.Number(strconv.Itoa(len(eligibleDigests))), event["sessions_ended"])

			var userAt, mintedAt time.Time
			var userActor, mintedActor string
			require.NoError(t, reader.QueryRow(ctx, `
				SELECT u.revoke_before,u.revoked_by_user_id,m.revoke_before,m.revoked_by
				FROM kaname.user_token_revocations u
				JOIN kaname.minted_token_revocations m ON m.subject=u.user_id
				WHERE u.user_id=$1`, target).Scan(&userAt, &userActor, &mintedAt, &mintedActor))
			require.True(t, cutoff.Equal(userAt))
			require.True(t, cutoff.Equal(mintedAt))
			require.Equal(t, string(admin), userActor)
			require.Equal(t, string(admin), mintedActor)
			tokens := kanamepg.NewMintedTokenRevocationRepo(reader)
			for _, pair := range []struct {
				user domain.UserID
				at   time.Time
				want bool
			}{
				{target, cutoff.Add(-time.Second), true},
				{target, cutoff, true},
				{target, authAt, false},
				{foreign, cutoff, false},
			} {
				got, err := tokenrevocation.Revoked(ctx, tokens, personalTokenClaims(pair.user, pair.at))
				require.NoError(t, err)
				require.Equal(t, pair.want, got)
			}
		})
	}
}

type forceLogoutAuditTrace struct {
	writes []error
}

type forceLogoutAuditQueryKey struct{}

func (*forceLogoutAuditTrace) TraceQueryStart(ctx context.Context, _ *pgx.Conn, query pgx.TraceQueryStartData) context.Context {
	if strings.HasPrefix(strings.TrimSpace(query.SQL), "INSERT INTO kaname.audit_outbox") {
		return context.WithValue(ctx, forceLogoutAuditQueryKey{}, true)
	}
	return ctx
}

func (tr *forceLogoutAuditTrace) TraceQueryEnd(ctx context.Context, _ *pgx.Conn, query pgx.TraceQueryEndData) {
	if ctx.Value(forceLogoutAuditQueryKey{}) == true {
		tr.writes = append(tr.writes, query.Err)
	}
}

func TestForceLogoutLoginBoundarySurvivesAuditRollbackAndRetry(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping PostgreSQL integration test")
	}
	handler, primary, reader, admin := newForceLogoutLoginBoundary(t)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	var version int
	require.NoError(t, primary.QueryRow(ctx, `SELECT current_setting('server_version_num')::integer`).Scan(&version))
	require.Equal(t, 16, version/10000)
	target := seedForceLogoutUser(t, ctx, primary)
	clock := kanamepg.NewSharedClock(primary)
	now, err := clock.Now(ctx)
	require.NoError(t, err)
	cutoff := now.Add(-time.Second)
	handler.WithCutoffClock(momentclock.Func(func() time.Time { return cutoff }))
	store := kanamepg.NewHumanSessionRepo(primary)
	beforeID, before := seedForceLogoutLoginSession(t, ctx, store, target, cutoff)
	betweenAt := cutoff.Add(time.Microsecond)
	betweenID, between := seedForceLogoutLoginSession(t, ctx, store, target, betweenAt)
	sessions := kanamepg.NewHumanSessionRepo(reader)
	requireLiveBefore(t, ctx, sessions, before)
	requireLiveBefore(t, ctx, sessions, between)
	client := seedForceLogoutOAuthClient(t, ctx, primary)
	ceremony := kanamepg.NewOAuthCeremonyRepo(primary)
	beforeFamily := issueForceLogoutOAuthFamily(t, ctx, ceremony, client, target, beforeID)
	betweenFamily := issueForceLogoutOAuthFamily(t, ctx, ceremony, client, target, betweenID)
	requireForceLogoutOAuthFamily(t, ctx, reader, beforeFamily, "")
	requireForceLogoutOAuthFamily(t, ctx, reader, betweenFamily, "")

	adminAt := now.Add(-time.Minute)
	adminSID := domain.HumanSessionID(ids.NewHyphenID("hss"))
	login, err := store.Writer(ctx)
	require.NoError(t, err)
	defer func() { _ = login.Rollback(ctx) }()
	_, found, err := login.LockPersonForLogin(ctx, admin)
	require.NoError(t, err)
	require.False(t, found)
	require.NoError(t, login.InsertSession(ctx, domain.HumanSession{
		ID: adminSID, UserID: admin, AuthenticatedAt: adminAt, LastPresentedAt: adminAt, ExpiresAt: adminAt.Add(12 * time.Hour),
		AssuranceLevel: "2", PresentedMethods: []string{"password", "totp"}, OperationScope: domain.OperationScope{Global: true},
	}, domain.BearerDigest(freshBearerDigest(t))))
	require.NoError(t, login.Commit(ctx))
	adminFamily := issueForceLogoutOAuthFamily(t, ctx, ceremony, client, admin, adminSID)
	jti := ids.NewID("tok")
	require.NoError(t, ceremony.RecordAccessToken(ctx, jti, adminFamily, now, now.Add(time.Hour)))
	adminCtx := forwardedForceLogout(t, ctx, admin, adminSID, jti)
	readCtx := edgecredential.From(adminCtx)
	storedOps := operations.NewRepo(reader, "kaname")
	repo, err := kanamepg.NewOperationRepo(reader, shared.NewTerminalRefusalRepo(storedOps))
	require.NoError(t, err)
	handler.WithOperations(repo)
	public := shared.PublicOperationHandler(repo.PublicReads())
	getReceipt := func(id string) *operationpb.Operation {
		t.Helper()
		receipt, err := public.Get(readCtx, &operationpb.GetOperationRequest{OperationId: id})
		require.NoError(t, err)
		require.Equal(t, id, receipt.GetId())
		return receipt
	}
	pendingID := func() string {
		t.Helper()
		var id string
		require.NoError(t, reader.QueryRow(ctx, `SELECT o.id FROM kaname.operations o
			JOIN kaname.operation_admissions a ON a.operation_id=o.id
			WHERE NOT o.done AND a.principal_id=$1 AND a.target_id=$2`, admin, target).Scan(&id))
		require.NotEmpty(t, id)
		require.False(t, getReceipt(id).GetDone())
		return id
	}

	// A database refusal on the final write rolls back both cutoffs and all
	// session and OAuth family changes made by the primary transaction.
	const auditConstraint = "test_fail_force_logout_audit"
	_, err = primary.Exec(ctx, `ALTER TABLE kaname.audit_outbox ADD CONSTRAINT `+auditConstraint+`
		CHECK (event_type <> 'iam.session.force_logout')`)
	require.NoError(t, err)
	trace := &forceLogoutAuditTrace{}
	config := primary.Config()
	config.ConnConfig.Tracer = trace
	failingWriter, err := pgxpool.NewWithConfig(ctx, config)
	require.NoError(t, err)
	t.Cleanup(failingWriter.Close)
	request := &iamv1.ForceLogoutRequest{UserId: string(target)}
	releaseFailure, failure := startForceLogoutAtLoginBarrier(t, adminCtx, handler, kanamepg.NewHumanSessionRepo(failingWriter), request)
	failedID := pendingID()
	close(releaseFailure)
	var rejected forceLogoutLoginReply
	select {
	case rejected = <-failure:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	require.Nil(t, rejected.op)
	require.Equal(t, codes.Internal, status.Code(rejected.err))
	require.Equal(t, "internal error", status.Convert(rejected.err).Message())
	require.Len(t, trace.writes, 1)
	var auditErr *pgconn.PgError
	require.ErrorAs(t, trace.writes[0], &auditErr)
	require.Equal(t, "23514", auditErr.Code)
	require.Equal(t, "audit_outbox", auditErr.TableName)
	require.Equal(t, auditConstraint, auditErr.ConstraintName)

	failedReceipt := getReceipt(failedID)
	require.True(t, failedReceipt.GetDone())
	require.Equal(t, int32(codes.Internal), failedReceipt.GetError().GetCode())
	require.Nil(t, failedReceipt.GetResponse())
	failedStored := pollForceLogoutOperationToDone(t, ctx, storedOps, failedID)
	require.True(t, proto.Equal(status.Convert(rejected.err).Proto(), failedStored.Error))
	require.Nil(t, failedStored.Response)
	user, minted := cutoffRecords(t, ctx, reader, target)
	require.Zero(t, user)
	require.Zero(t, minted)
	require.Empty(t, forceLogoutRecords(t, ctx, reader, target))
	requireLiveBefore(t, ctx, sessions, before)
	requireLiveBefore(t, ctx, sessions, between)
	requireForceLogoutOAuthFamily(t, ctx, reader, beforeFamily, "")
	requireForceLogoutOAuthFamily(t, ctx, reader, betweenFamily, "")

	_, err = primary.Exec(ctx, `ALTER TABLE kaname.audit_outbox DROP CONSTRAINT `+auditConstraint)
	require.NoError(t, err)
	handler.WithCutoffClock(clock)
	retryStartedAt, err := clock.Now(ctx)
	require.NoError(t, err)
	require.True(t, retryStartedAt.After(betweenAt))
	resume, terminal := startForceLogoutAtLoginBarrier(t, adminCtx, handler, store, request)
	retryID := pendingID()
	require.NotEqual(t, failedID, retryID)

	// The retry has sampled a new cutoff, but has yet to touch the person.
	// Commit a later login and its family before allowing the retry to write.
	afterAt, err := clock.Now(ctx)
	require.NoError(t, err)
	afterID, after := seedForceLogoutLoginSession(t, ctx, store, target, afterAt)
	afterFamily := issueForceLogoutOAuthFamily(t, ctx, ceremony, client, target, afterID)
	requireLiveBefore(t, ctx, sessions, after)
	requireForceLogoutOAuthFamily(t, ctx, reader, afterFamily, "")
	close(resume)

	op := awaitForceLogoutLogin(t, ctx, terminal)
	require.Equal(t, retryID, op.GetId())
	require.True(t, op.GetDone())
	require.Nil(t, op.GetError())
	retryReceipt := getReceipt(retryID)
	require.True(t, retryReceipt.GetDone())
	require.Nil(t, retryReceipt.GetError())
	require.NotNil(t, retryReceipt.GetResponse())
	retryStored := pollForceLogoutOperationToDone(t, ctx, storedOps, retryID)
	require.Nil(t, retryStored.Error)
	require.True(t, proto.Equal(op.GetResponse(), retryStored.Response))
	result := &iamv1.ForceLogoutResult{}
	require.NotNil(t, retryStored.Response)
	require.NoError(t, retryStored.Response.UnmarshalTo(result))
	require.Equal(t, int32(1), result.GetRevokedCount())
	require.True(t, proto.Equal(failedReceipt, getReceipt(failedID)), "retry must preserve the failed receipt")
	require.Equal(t, humansession.NoSessionEnded, resolveReason(t, ctx, sessions, before))
	require.Equal(t, humansession.NoSessionEnded, resolveReason(t, ctx, sessions, between))
	require.Equal(t, humansession.SessionFound, resolveReason(t, ctx, sessions, after))
	requireForceLogoutOAuthFamily(t, ctx, reader, beforeFamily, domain.FamilyRevokedBySessionEnd)
	requireForceLogoutOAuthFamily(t, ctx, reader, betweenFamily, domain.FamilyRevokedBySessionEnd)
	requireForceLogoutOAuthFamily(t, ctx, reader, afterFamily, "")
	event := requireOneForceLogoutRecord(t, ctx, reader, target)
	require.Equal(t, string(admin), event["actor"])
	require.Equal(t, "ended", event["session_teardown"])
	require.Equal(t, json.Number("2"), event["sessions_ended"])
	user, minted = cutoffRecords(t, ctx, reader, target)
	require.Equal(t, 1, user)
	require.Equal(t, 1, minted)
	var userAt, mintedAt time.Time
	var sameTransaction bool
	require.NoError(t, reader.QueryRow(ctx, `
		SELECT u.revoke_before, m.revoke_before,
		       u.xmin = m.xmin AND u.xmin = a.xmin
		       AND u.xmin = before_family.xmin AND u.xmin = between_family.xmin
		       AND u.xmin = before_session.xmin AND u.xmin = between_session.xmin
		       AND u.xmin = o.xmin
		FROM kaname.user_token_revocations u
		JOIN kaname.minted_token_revocations m ON m.subject = u.user_id
		JOIN kaname.token_families before_family ON before_family.id = $2
		JOIN kaname.token_families between_family ON between_family.id = $3
		JOIN kaname.human_sessions before_session ON before_session.id = before_family.session_id
		JOIN kaname.human_sessions between_session ON between_session.id = between_family.session_id
		JOIN kaname.audit_outbox a ON a.event_type = $4 AND a.event_payload->>'subject_id' = u.user_id
		JOIN kaname.operations o ON o.id = $5
		WHERE u.user_id = $1`, target, beforeFamily, betweenFamily, kanamepg.SessionAuditEventForceLogout, retryID).
		Scan(&userAt, &mintedAt, &sameTransaction))
	require.False(t, userAt.Before(retryStartedAt), "the second cutoff must be sampled during the retry")
	require.True(t, userAt.Before(afterAt), "the second cutoff must precede the later login")
	require.True(t, userAt.Equal(mintedAt), "both committed cutoffs must carry the retry moment")
	require.True(t, sameTransaction, "the ended sessions, family revocations, cutoffs, audit and successful receipt must commit in the same transaction")
}
