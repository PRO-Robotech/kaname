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
	"github.com/PRO-Robotech/corelib/grpcsrv"
	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/corelib/principalwire"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/humansession"
	internaliam "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/internal_iam"
	internalops "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/internal_operations"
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
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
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

func forceLogoutGlobalLogin(t *testing.T, ctx context.Context, pool *pgxpool.Pool, uid domain.UserID) context.Context {
	t.Helper()
	now, err := kanamepg.NewSharedClock(pool).Now(ctx)
	require.NoError(t, err)
	sid := seedForceLogoutGlobalSession(t, ctx, kanamepg.NewHumanSessionRepo(pool), uid, now.Add(-time.Minute))

	ctx = metadata.NewIncomingContext(ctx, metadata.Pairs(
		principalwire.MetaPrincipalType, "user", principalwire.MetaPrincipalID, string(uid),
		edgecredential.MetaSessionID, string(sid), principalwire.MetaTokenACR, "2",
	))
	var trusted context.Context
	handler := grpc.UnaryHandler(func(ctx context.Context, _ any) (any, error) {
		trusted = ctx
		return nil, nil
	})
	chain := grpcsrv.PrincipalExtractUnary(grpcsrv.NewTrustDomain(""), grpcsrv.NewTrustedForwarders())
	for i := len(chain) - 1; i >= 0; i-- {
		interceptor, next := chain[i], handler
		handler = func(ctx context.Context, request any) (any, error) {
			return interceptor(ctx, request, &grpc.UnaryServerInfo{FullMethod: iamv1.InternalIAMService_ForceLogout_FullMethodName}, next)
		}
	}
	_, err = handler(ctx, nil)
	require.NoError(t, err)
	require.NotNil(t, trusted)
	return edgecredential.From(trusted)
}

func seedForceLogoutGlobalSession(t *testing.T, ctx context.Context, store *kanamepg.HumanSessionRepo, uid domain.UserID, at time.Time) domain.HumanSessionID {
	t.Helper()
	w, err := store.Writer(ctx)
	require.NoError(t, err)
	defer func() { _ = w.Rollback(ctx) }()
	_, found, err := w.LockPersonForLogin(ctx, uid)
	require.NoError(t, err)
	require.False(t, found)
	sid := domain.HumanSessionID(ids.NewHyphenID("hss"))
	require.NoError(t, w.InsertSession(ctx, domain.HumanSession{
		ID: sid, UserID: uid, AuthenticatedAt: at, LastPresentedAt: at, ExpiresAt: at.Add(12 * time.Hour),
		AssuranceLevel: "2", PresentedMethods: []string{"password", "totp"}, OperationScope: domain.OperationScope{Global: true},
	}, domain.BearerDigest(freshBearerDigest(t))))
	require.NoError(t, w.Commit(ctx))
	return sid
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
	id := insertOwnLoginSession(t, ctx, w, uid, digest, at, domain.OperationScope{})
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
		FROM ONLY kaname.token_families WHERE id = $1`, family).Scan(&live, &gotReason))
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
			handler, primary := newForceLogoutHandler(t)
			ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
			defer cancel()
			reader, err := pgxpool.NewWithConfig(ctx, primary.Config())
			require.NoError(t, err)
			t.Cleanup(reader.Close)
			admin := seedForceLogoutUser(t, ctx, primary)
			target := seedForceLogoutUser(t, ctx, primary)
			foreign := seedForceLogoutUser(t, ctx, primary)
			grantForceLogoutLoginAdmin(t, ctx, primary, admin)
			adminLogin := forceLogoutGlobalLogin(t, ctx, primary, admin)

			plans, err := authzmodel.New(authzmodel.DSL)
			require.NoError(t, err)
			checker := authzcascade.WrapAdmitted(relverdict.NewPreparedAsker(reader, plans), personmarks.New(reader))
			handler.WithAdminChecker(checker)

			clock := kanamepg.NewSharedClock(primary)
			now, err := clock.Now(ctx)
			require.NoError(t, err)
			// A whole-second cutoff also exercises equality at minted-token precision.
			cutoff := now.Truncate(time.Second).Add(-time.Second)
			handler.WithCutoffClock(momentclock.At(cutoff))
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
				user, minted := cutoffRecords(t, ctx, reader, target)
				require.Zero(t, user)
				require.Zero(t, minted)
				require.Empty(t, forceLogoutRecords(t, ctx, reader, target))
				var admissions int
				require.NoError(t, reader.QueryRow(ctx, `SELECT count(*) FROM ONLY kaname.operations`).Scan(&admissions))
				require.Zero(t, admissions)
			}
			for _, digest := range eligibleDigests {
				requireLiveBefore(t, ctx, sessionReader, digest)
			}

			resume, terminal := startForceLogoutAtLoginBarrier(t, adminLogin, handler, writer,
				&iamv1.ForceLogoutRequest{UserId: string(target)})

			// The login samples the database clock before opening its writer.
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
			insertOwnLoginSession(t, ctx, login, target, newDigest, authAt, domain.OperationScope{})
			require.NoError(t, login.Commit(ctx))

			op := awaitForceLogoutLogin(t, ctx, terminal)
			require.True(t, op.GetDone())
			stored := pollForceLogoutOperationToDone(t, ctx, operations.NewRepo(reader, "kaname"), op.GetId())
			require.Equal(t, string(admin), stored.Principal.ID)
			require.Nil(t, stored.Error)

			history := internalops.NewHandler(internalops.NewListIamOperationsUseCase(forceLogoutOperationRepo(t, reader)).WithAdminChecker(checker))
			page, err := history.ListIamOperations(adminLogin, &iamv1.ListIamOperationsRequest{})
			require.NoError(t, err)
			require.Len(t, page.GetOperations(), 1)
			require.Equal(t, stored.ID, page.GetOperations()[0].GetId())
			require.True(t, page.GetOperations()[0].GetDone())
			_, err = history.ListIamOperations(forceLogoutLoginContext(ctx, foreign), &iamv1.ListIamOperationsRequest{})
			require.Equal(t, codes.PermissionDenied, status.Code(err))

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
			requireForceLogoutAtomicReceipt(t, ctx, reader, target, codes.OK, "")
			var userAt, mintedAt time.Time
			var userActor, mintedActor string
			require.NoError(t, reader.QueryRow(ctx, `
				SELECT u.revoke_before,u.revoked_by_user_id,m.revoke_before,m.revoked_by
				FROM ONLY kaname.user_token_revocations u
				JOIN ONLY kaname.minted_token_revocations m ON m.subject=u.user_id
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

func TestConcurrentForceLogoutsKeepTheLaterCutoffAndItsAuthor(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping PostgreSQL integration test")
	}
	earlier, primary := newForceLogoutHandler(t)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	reader, err := pgxpool.NewWithConfig(ctx, primary.Config())
	require.NoError(t, err)
	t.Cleanup(reader.Close)

	target := seedForceLogoutUser(t, ctx, primary)
	firstAdmin := seedForceLogoutUser(t, ctx, primary)
	secondAdmin := seedForceLogoutUser(t, ctx, primary)
	grantForceLogoutLoginAdmin(t, ctx, primary, firstAdmin)
	grantForceLogoutLoginAdmin(t, ctx, primary, secondAdmin)
	plans, err := authzmodel.New(authzmodel.DSL)
	require.NoError(t, err)
	checker := authzcascade.WrapAdmitted(relverdict.NewPreparedAsker(reader, plans), personmarks.New(reader))
	var laterAt time.Time
	require.NoError(t, primary.QueryRow(ctx, `SELECT date_trunc('second', clock_timestamp()) - interval '2 seconds'`).Scan(&laterAt))
	earlyAt := laterAt.Add(-time.Second)
	oldDigest, laterDigest, newestDigest := freshBearerDigest(t), freshBearerDigest(t), freshBearerDigest(t)
	seedOwnLoginSessionAt(t, ctx, primary, target, oldDigest, earlyAt)
	seedOwnLoginSessionAt(t, ctx, primary, target, laterDigest, laterAt)
	seedOwnLoginSessionAt(t, ctx, primary, target, newestDigest, laterAt.Add(time.Second))

	sessions := kanamepg.NewHumanSessionRepo(primary)
	firstLogin := forceLogoutGlobalLogin(t, ctx, primary, firstAdmin)
	secondLogin := forceLogoutGlobalLogin(t, ctx, primary, secondAdmin)
	earlier.WithAdminChecker(checker).WithCutoffClock(momentclock.At(earlyAt))
	later := internaliam.NewHandler(internaliam.NewLookupSubjectUseCase(nil), nil).
		WithOwnSessions(sessions).WithOperations(forceLogoutOperationRepo(t, primary)).
		WithAdminChecker(checker).WithCutoffClock(momentclock.At(laterAt))

	resume, first := startForceLogoutAtLoginBarrier(t, firstLogin, earlier, sessions,
		&iamv1.ForceLogoutRequest{UserId: string(target), Reason: "earlier command"})
	laterOp, err := later.ForceLogout(secondLogin,
		&iamv1.ForceLogoutRequest{UserId: string(target), Reason: "later command"})
	require.NoError(t, err)
	require.True(t, laterOp.GetDone())
	requireForceLogoutAtomicReceipt(t, ctx, reader, target, codes.OK, "")
	close(resume)

	earlyOp := awaitForceLogoutLogin(t, ctx, first)
	require.True(t, earlyOp.GetDone())
	require.NotEqual(t, laterOp.GetId(), earlyOp.GetId())

	var userAt, mintedAt time.Time
	var userActor, mintedActor, userReason, mintedReason string
	require.NoError(t, reader.QueryRow(ctx, `
		SELECT u.revoke_before,u.revoked_by_user_id,u.reason,m.revoke_before,m.revoked_by,m.reason
		FROM ONLY kaname.user_token_revocations u
		JOIN ONLY kaname.minted_token_revocations m ON m.subject=u.user_id
		WHERE u.user_id=$1`, target).Scan(&userAt, &userActor, &userReason, &mintedAt, &mintedActor, &mintedReason))
	require.True(t, laterAt.Equal(userAt))
	require.True(t, laterAt.Equal(mintedAt))
	require.Equal(t, string(secondAdmin), userActor)
	require.Equal(t, string(secondAdmin), mintedActor)
	require.Equal(t, "later command", userReason)
	require.Equal(t, "later command", mintedReason)

	records := forceLogoutRecords(t, ctx, reader, target)
	require.Len(t, records, 2)
	for _, event := range records {
		require.Equal(t, "ended", event["session_teardown"])
		switch event["actor"] {
		case string(firstAdmin):
			require.Equal(t, "earlier command", event["reason"])
			require.Equal(t, json.Number("0"), event["sessions_ended"])
		case string(secondAdmin):
			require.Equal(t, "later command", event["reason"])
			require.Equal(t, json.Number("2"), event["sessions_ended"])
		default:
			t.Fatal("unexpected force logout author")
		}
	}
	sessionReader := kanamepg.NewHumanSessionRepo(reader)
	require.Equal(t, humansession.NoSessionEnded, resolveReason(t, ctx, sessionReader, oldDigest))
	require.Equal(t, humansession.NoSessionEnded, resolveReason(t, ctx, sessionReader, laterDigest))
	require.Equal(t, humansession.SessionFound, resolveReason(t, ctx, sessionReader, newestDigest))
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

type forceLogoutObservedClock struct {
	db *kanamepg.SharedClock
	at time.Time
}

func (c *forceLogoutObservedClock) Now(ctx context.Context) (time.Time, error) {
	at, err := c.db.Now(ctx)
	c.at = at
	return at, err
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

	adminSID := seedForceLogoutGlobalSession(t, ctx, store, admin, now.Add(-time.Minute))
	adminFamily := issueForceLogoutOAuthFamily(t, ctx, ceremony, client, admin, adminSID)
	jti := ids.NewID("tok")
	require.NoError(t, ceremony.RecordAccessToken(ctx, jti, adminFamily, now, now.Add(time.Hour)))
	adminCtx := forwardedForceLogout(t, ctx, admin, adminSID, jti)
	readCtx := edgecredential.From(adminCtx)
	storedOps := operations.NewRepo(reader, "kaname")
	public := shared.PublicOperationHandler(forceLogoutOperationRepo(t, reader).PublicReads())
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
		require.NoError(t, reader.QueryRow(ctx, `SELECT o.id FROM ONLY kaname.operations o
			JOIN ONLY kaname.operation_admissions a ON a.operation_id=o.id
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
	retryClock := &forceLogoutObservedClock{db: clock}
	handler.WithCutoffClock(retryClock)
	retryStartedAt, err := clock.Now(ctx)
	require.NoError(t, err)
	require.True(t, retryStartedAt.After(betweenAt))
	resume, terminal := startForceLogoutAtLoginBarrier(t, adminCtx, handler, store, request)
	retryID := pendingID()
	require.NotEqual(t, failedID, retryID)

	// The writer barrier has observed the retry's new cutoff. Commit a login
	// at that exact instant and another after it before releasing the writer.
	require.False(t, retryClock.at.Before(retryStartedAt))
	equalID, equal := seedForceLogoutLoginSession(t, ctx, store, target, retryClock.at)
	equalFamily := issueForceLogoutOAuthFamily(t, ctx, ceremony, client, target, equalID)
	requireLiveBefore(t, ctx, sessions, equal)
	requireForceLogoutOAuthFamily(t, ctx, reader, equalFamily, "")
	afterAt, err := clock.Now(ctx)
	require.NoError(t, err)
	require.True(t, afterAt.After(retryClock.at))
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
	// The owner-only Get port returns a minimal receipt. The typed result
	// belongs to the direct RPC and the stored operation checked above.
	require.Equal(t, "type.googleapis.com/google.protobuf.Empty", retryReceipt.GetResponse().GetTypeUrl())
	require.Empty(t, retryReceipt.GetResponse().GetValue())
	require.Nil(t, retryReceipt.GetMetadata())
	require.Empty(t, retryReceipt.GetDescription())
	result := &iamv1.ForceLogoutResult{}
	require.NotNil(t, retryStored.Response)
	require.NoError(t, retryStored.Response.UnmarshalTo(result))
	require.Equal(t, int32(1), result.GetRevokedCount())
	require.True(t, proto.Equal(failedReceipt, getReceipt(failedID)), "retry must preserve the failed receipt")
	require.Equal(t, humansession.NoSessionEnded, resolveReason(t, ctx, sessions, before))
	require.Equal(t, humansession.NoSessionEnded, resolveReason(t, ctx, sessions, between))
	require.Equal(t, humansession.NoSessionEnded, resolveReason(t, ctx, sessions, equal))
	require.Equal(t, humansession.SessionFound, resolveReason(t, ctx, sessions, after))
	requireForceLogoutOAuthFamily(t, ctx, reader, beforeFamily, domain.FamilyRevokedBySessionEnd)
	requireForceLogoutOAuthFamily(t, ctx, reader, betweenFamily, domain.FamilyRevokedBySessionEnd)
	requireForceLogoutOAuthFamily(t, ctx, reader, equalFamily, domain.FamilyRevokedBySessionEnd)
	requireForceLogoutOAuthFamily(t, ctx, reader, afterFamily, "")
	event := requireOneForceLogoutRecord(t, ctx, reader, target)
	require.Equal(t, string(admin), event["actor"])
	require.Equal(t, "ended", event["session_teardown"])
	require.Equal(t, json.Number("3"), event["sessions_ended"])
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
		       AND u.xmin = equal_family.xmin AND u.xmin = equal_session.xmin
		       AND u.xmin = o.xmin
		FROM ONLY kaname.user_token_revocations u
		JOIN ONLY kaname.minted_token_revocations m ON m.subject = u.user_id
		JOIN ONLY kaname.token_families before_family ON before_family.id = $2
		JOIN ONLY kaname.token_families between_family ON between_family.id = $3
		JOIN ONLY kaname.human_sessions before_session ON before_session.id = before_family.session_id
		JOIN ONLY kaname.human_sessions between_session ON between_session.id = between_family.session_id
		JOIN ONLY kaname.token_families equal_family ON equal_family.id = $6
		JOIN ONLY kaname.human_sessions equal_session ON equal_session.id = equal_family.session_id
		JOIN ONLY kaname.audit_outbox a ON a.event_type = $4 AND a.event_payload->>'subject_id' = u.user_id
		JOIN ONLY kaname.operations o ON o.id = $5
		WHERE u.user_id = $1`, target, beforeFamily, betweenFamily, kanamepg.SessionAuditEventForceLogout, retryID, equalFamily).
		Scan(&userAt, &mintedAt, &sameTransaction))
	require.False(t, userAt.Before(retryStartedAt), "the second cutoff must be sampled during the retry")
	require.True(t, userAt.Equal(retryClock.at), "the stored cutoff must match the instant observed at the retry writer barrier")
	require.True(t, userAt.Before(afterAt), "the second cutoff must precede the later login")
	require.True(t, userAt.Equal(mintedAt), "both committed cutoffs must carry the retry moment")
	require.True(t, sameTransaction, "the ended sessions, family revocations, cutoffs, audit and successful receipt must commit in the same transaction")
	var applied string
	require.NoError(t, reader.QueryRow(ctx, `SELECT execution_effect FROM ONLY kaname.operations WHERE id=$1`, retryID).Scan(&applied))
	require.Equal(t, "applied", applied)
}
