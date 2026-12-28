// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"encoding/json"
	"net/url"
	"reflect"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"

	operationpb "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/corelib/oauthceremony"
	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/corelib/tokenpolicy"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/humansession"
	internaliam "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/internal_iam"
	ceremonyapi "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/oauth_ceremony"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/signingkeys"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/authzcascade"
	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/ceremonyport"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/keywrap"
	"github.com/PRO-Robotech/kaname/internal/passwordverify"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/personmarks"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	"github.com/PRO-Robotech/kaname/internal/service"
	"github.com/PRO-Robotech/kaname/internal/tokenrevocation"
	"github.com/PRO-Robotech/kaname/internal/tokensigner"
	"github.com/PRO-Robotech/kaname/internal/totpverify"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

type delayedLogoutClock func(context.Context) (time.Time, error)

func (clock delayedLogoutClock) Now(ctx context.Context) (time.Time, error) { return clock(ctx) }

// ForceLogout has selected its cutoff and persisted the pending operation
// when it calls this port. Let login and exchange commit before it locks the
// person. The underlying writer executes every change and the final commit.
type delayedLogoutWriterBarrier struct {
	internaliam.OwnSessions
	entered chan struct{}
	resume  chan struct{}
}

func (b delayedLogoutWriterBarrier) ForceLogoutWriter(ctx context.Context, user domain.UserID, wait time.Duration) (internaliam.OwnSessionsWriter, error) {
	close(b.entered)
	select {
	case <-b.resume:
		return b.OwnSessions.ForceLogoutWriter(ctx, user, wait)
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

type delayedLogoutCeremony struct {
	authorize *ceremonyapi.AuthorizeUseCase
	exchange  *ceremonyapi.ExchangeUseCase
	resolve   *humansession.ResolveUseCase
	keys      *signingkeys.Keystore
}

func newDelayedLogoutCeremony(t *testing.T, pool *pgxpool.Pool) delayedLogoutCeremony {
	t.Helper()
	const portTimeout = 3 * time.Second
	const operationTimeout = 6 * time.Second

	ks := signingMaintenanceKeystore(t, kanamepg.NewSigningKeyRepo(pool))
	signer, err := tokensigner.NewFromKeySnapshot(tokensigner.SnapshotConfig{
		Issuer: contourIssuer, IssueTimeout: portTimeout, MaxTokenTTL: tokenpolicy.MaxTokenTTL,
	}, ks)
	require.NoError(t, err)
	vaults := ceremonyVaults(t, pool)
	repo := kanamepg.NewOAuthCeremonyRepo(pool)
	grants, err := ceremonyport.NewGrants(repo)
	require.NoError(t, err)
	issuer, err := ceremonyport.NewAccessTokens(signer, ks, repo, kanamepg.NewCeremonyIssuanceRule(pool))
	require.NoError(t, err)
	engine, err := oauthceremony.New(oauthceremony.Config{
		AuthorizationEndpoint:     "https://iam.kacho.local/iam/v1/authorize",
		TokenEndpoint:             "https://iam.kacho.local/iam/v1/token",
		AccessTokenLifespan:       10 * time.Minute,
		RefreshTokenLifespan:      tokenpolicy.MaxRefreshTokenFamilyTTL,
		AuthorizationCodeLifespan: tokenpolicy.MaxAuthorizationCodeTTL,
		ScopeMatching:             oauthceremony.ScopeMatchingExact,
		RefreshTokenIssuance:      oauthceremony.RefreshTokenIssuanceAlways,
		MinParameterEntropy:       8,
		PortTimeout:               portTimeout,
		OperationTimeout:          operationTimeout,
		NewGrantID:                ceremonyport.NewGrantID,
	}, oauthceremony.Ports{
		Clients: vaults, AuthorizationCodes: vaults, AccessTokens: vaults, RefreshTokens: vaults,
		Grants: grants, AccessTokenIssuer: issuer, ClientSecrets: publicCodeSecretVerifier{}, Transaction: vaults,
	})
	require.NoError(t, err)
	scope, err := ceremonyport.NewOperationScope(engine, operationTimeout)
	require.NoError(t, err)
	exchange, err := ceremonyapi.NewExchangeUseCase(ceremonyapi.ExchangeDeps{
		Engine: scope, Units: vaults, SettleTimeout: portTimeout,
	})
	require.NoError(t, err)
	resolve, err := humansession.NewResolveUseCase(kanamepg.NewHumanSessionRepo(pool), nil, time.Now)
	require.NoError(t, err)
	authority, err := ceremonyapi.NewSessionAuthority(resolve)
	require.NoError(t, err)
	authorize, err := ceremonyapi.NewAuthorizeUseCase(ceremonyapi.AuthorizeDeps{
		Engine: engine, Clients: vaults, Authority: authority, Clock: time.Now,
		CallTimeout: portTimeout, FamilyTTL: tokenpolicy.MaxRefreshTokenFamilyTTL,
	})
	require.NoError(t, err)
	return delayedLogoutCeremony{authorize: authorize, exchange: exchange, resolve: resolve, keys: ks}
}

func delayedLogoutLogin(t *testing.T, ctx context.Context, pool *pgxpool.Pool, user domain.UserID) (humansession.LoginDeps, humansession.LoginInput) {
	t.Helper()
	const password = "fixture-password-for-delayed-logout"
	var email string
	require.NoError(t, pool.QueryRow(ctx, `SELECT email FROM kaname.users WHERE id=$1`, user).Scan(&email))
	methods := kanamepg.NewLoginMethodRepo(pool)
	require.NoError(t, methods.MarkEmailVerified(ctx, user, domain.Email(email), time.Now()))
	hasher := floorHasher(t)
	material, err := hasher.Hash(password)
	require.NoError(t, err)
	store := kanamepg.NewHumanSessionRepo(pool)
	writer, err := store.Writer(ctx)
	require.NoError(t, err)
	defer func() { _ = writer.Rollback(ctx) }()
	replaced, err := writer.ReplaceLoginVerifier(ctx, domain.LoginMethod{UserID: user,
		Kind: domain.LoginMethodPassword, State: domain.LoginMethodStateActive, Verifier: material})
	require.NoError(t, err)
	require.True(t, replaced)
	require.NoError(t, writer.Commit(ctx))
	verifier, err := passwordverify.New(1, censusVerifyObserver{})
	require.NoError(t, err)
	decoy, err := hasher.Hash("unused-fixture-password-for-delayed-logout")
	require.NoError(t, err)
	require.NoError(t, verifier.SetDecoy(decoy))
	envelope, err := passwordverify.NewEnvelope(verifier, passwordverify.NopEnvelopeObserver{}, passwordverify.WallClockCostMeter)
	require.NoError(t, err)
	wrapper, err := keywrap.New(make([]byte, keywrap.KeySize))
	require.NoError(t, err)
	totp, err := totpverify.New(wrapper)
	require.NoError(t, err)
	return humansession.LoginDeps{
		Store: store, Users: kanamepg.NewUserDirectory(kanamepg.New(pool, nil)), Methods: methods,
		Verifier: verifier, Hasher: hasher, Envelope: envelope, TOTP: totp, Sets: verifier,
		Limits: humansession.Limits{AddressAttempts: 50, AddressWindow: time.Hour, SourceAttempts: 500, SourceWindow: time.Hour},
		TTL:    time.Hour, CutoffClock: kanamepg.NewSharedClock(pool),
	}, humansession.LoginInput{Email: email, Password: password, Source: "192.0.2.8"}
}

func delayedLogoutAdmin(t *testing.T, ctx context.Context, pool *pgxpool.Pool) domain.UserID {
	t.Helper()
	admin := mustSeedUser(t, ctx, pool, "delayed-logout-admin")
	tx, err := pool.Begin(ctx)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback(ctx) }()
	_, err = tx.Exec(ctx, `UPDATE kaname.users SET email_verified_at=clock_timestamp() WHERE id=$1`, admin)
	require.NoError(t, err)
	_, created, err := kanamepg.NewClusterAdminGrantWriter(pool).Grant(ctx, tx, domain.GrantSubjectTypeUser, domain.SubjectID(admin), string(admin))
	require.NoError(t, err)
	require.True(t, created)
	require.NoError(t, kanamepg.NewFGAOutboxEmitter().EmitWriteTx(ctx, tx, []service.RelationTuple{{
		User: "user:" + string(admin), Relation: "system_admin", Object: "cluster:" + domain.ClusterSingletonID,
	}}))
	require.NoError(t, tx.Commit(ctx))
	return admin
}

func delayedLogoutCode(t *testing.T, ctx context.Context, lane delayedLogoutCeremony, target ceremonyapi.Target, session domain.SessionBearer) oauthceremony.TokenRequest {
	t.Helper()
	res := lane.authorize.Execute(ctx, target, ceremonyapi.AuthorizeInput{
		Scopes: []string{"openid"}, ResponseKinds: []string{"code"},
		State: "delayed-logout-state", CodeChallenge: ceremonyChallenge, CodeChallengeMethod: "S256", Session: session,
	})
	require.Equal(t, ceremonyapi.VerdictIssued, res.Verdict, "authorization must return a code: %s", res.Why)
	redirect, err := url.Parse(res.RedirectURI)
	require.True(t, err == nil, "parse the authorization redirect")
	code := redirect.Query().Get("code")
	require.True(t, code != "", "authorization returns a code")
	return oauthceremony.TokenRequest{
		Grant: oauthceremony.GrantAuthorizationCode, ClientID: target.ClientID, Code: code,
		RedirectURI: target.RedirectURI, CodeVerifier: "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
	}
}

func requireDelayedLogoutPresentation(t *testing.T, ctx context.Context, pool *pgxpool.Pool,
	lane delayedLogoutCeremony, raw string, user domain.UserID, wantRevoked bool,
) time.Time {
	t.Helper()
	active, err := kanamepg.NewSigningKeyRepo(pool).Active(ctx)
	require.NoError(t, err)
	now, err := kanamepg.NewSharedClock(pool).Now(ctx)
	require.NoError(t, err)
	parsed, err := parseSigningProbeJWT(t, signingProbeJWKS(t, lane.keys),
		tokensigner.Token{Token: raw, KID: active.KID}, codeIssueAudience, now)
	require.True(t, err == nil, "verify access token signature and claims on the receiving replica")
	require.True(t, parsed.Valid)
	claims := parsed.Claims.(jwt.MapClaims)
	subject, err := claims.GetSubject()
	require.NoError(t, err)
	require.Equal(t, string(user), subject)
	revoked, err := tokenrevocation.Revoked(ctx, kanamepg.NewMintedTokenRevocationRepo(pool), claims)
	require.NoError(t, err)
	require.Equal(t, wantRevoked, revoked, "access token revocation verdict")
	issued, err := claims.GetIssuedAt()
	require.NoError(t, err)
	require.NotNil(t, issued)
	return issued.Time
}

func TestOAuthPairSurvivesDelayedForceLogoutAcrossReplicas(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping PostgreSQL integration test")
	}
	ctx, primary := narrowPool(t, 1)
	dsn := primary.Config().ConnConfig.ConnString()
	adminPool := replicaPool(t, ctx, dsn)
	neighbor := replicaPool(t, ctx, dsn)
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()

	issuer, receiver := newDelayedLogoutCeremony(t, primary), newDelayedLogoutCeremony(t, neighbor)
	require.NoError(t, issuer.keys.EnsureSigningKey(ctx))
	user := mustSeedUser(t, ctx, primary, "delayed-logout-target")
	admin := delayedLogoutAdmin(t, ctx, primary)
	const redirect = "https://app.example.test/cb"
	client, err := kanamepg.NewInteractiveClientRepo(primary).Insert(ctx, domain.InteractiveClient{
		ID:   domain.InteractiveClientID(ids.NewHyphenID(ids.PrefixInteractiveClientHyphen)),
		Name: "delayed-logout-test", ClientID: "delayed-logout-public-client",
		RedirectURIs: []string{redirect}, Audiences: []string{codeIssueAudience},
		GrantTypes: []string{"authorization_code", "refresh_token"}, TokenEndpointAuthMethod: "none",
		Status: domain.InteractiveClientActive,
	}, domain.LoginVerifier{})
	require.NoError(t, err)
	target, verdict, err := issuer.authorize.Trust(ctx, client.ClientID, redirect)
	require.NoError(t, err)
	require.Equal(t, ceremonyapi.TrustGranted, verdict)

	loginDeps, loginInput := delayedLogoutLogin(t, ctx, primary, user)
	login, err := humansession.NewLoginUseCase(loginDeps)
	require.NoError(t, err)
	old, err := login.Execute(ctx, loginInput)
	require.NoError(t, err)
	oldPair, err := issuer.exchange.Execute(ctx, delayedLogoutCode(t, ctx, issuer, target, old.Bearer))
	require.NoError(t, err)
	require.True(t, oldPair.AccessToken != "" && oldPair.RefreshToken != "", "old login has a complete OAuth pair")
	requireDelayedLogoutPresentation(t, ctx, neighbor, receiver, oldPair.AccessToken, user, false)

	// Use the same operation admission and in-transaction terminal as the server.
	// The independent observer below still reads the persisted row directly.
	adminOperations, err := kanamepg.NewOperationRepo(adminPool,
		shared.NewTerminalRefusalRepo(operations.NewRepo(adminPool, "kaname")))
	require.NoError(t, err)
	plans, err := authzmodel.New(authzmodel.DSL)
	require.NoError(t, err)
	barrier := delayedLogoutWriterBarrier{
		OwnSessions: kanamepg.NewHumanSessionRepo(adminPool), entered: make(chan struct{}), resume: make(chan struct{}),
	}
	readyToSample := make(chan struct{})
	cutoffClock := kanamepg.NewSharedClock(adminPool)
	var cutoff time.Time // published by closing barrier.entered
	handler := internaliam.NewHandler(internaliam.NewLookupSubjectUseCase(nil), nil).
		WithAdminChecker(authzcascade.WrapAdmitted(relverdict.NewPreparedAsker(adminPool, plans), personmarks.New(adminPool))).
		WithOperations(adminOperations).
		WithOwnSessions(barrier).
		WithCutoffClock(delayedLogoutClock(func(ctx context.Context) (time.Time, error) {
			select {
			case <-readyToSample:
			case <-ctx.Done():
				return time.Time{}, ctx.Err()
			}
			ticker := time.NewTicker(5 * time.Millisecond)
			defer ticker.Stop()
			for {
				at, err := cutoffClock.Now(ctx)
				if err != nil {
					return time.Time{}, err
				}
				if at.Sub(at.Truncate(time.Second)) < 50*time.Millisecond {
					cutoff = at
					return at, nil
				}
				select {
				case <-ticker.C:
				case <-ctx.Done():
					return time.Time{}, ctx.Err()
				}
			}
		}))

	// Verify the password before the cutoff is sampled. Both clock samples
	// still come from PostgreSQL and the ordering does not depend on sleeps.
	loginClock := kanamepg.NewSharedClock(primary)
	loginDeps.CutoffClock = delayedLogoutClock(func(ctx context.Context) (time.Time, error) {
		close(readyToSample)
		select {
		case <-barrier.entered:
			return loginClock.Now(ctx)
		case <-ctx.Done():
			return time.Time{}, ctx.Err()
		}
	})
	login, err = humansession.NewLoginUseCase(loginDeps)
	require.NoError(t, err)

	type logoutReply struct {
		op  *operationpb.Operation
		err error
	}
	reply := make(chan logoutReply, 1)
	logoutDone := make(chan struct{})
	logoutCtx := operations.WithPrincipal(ctx, operations.Principal{Type: "user", ID: string(admin)})
	go func() {
		defer close(logoutDone)
		op, err := handler.ForceLogout(logoutCtx, &iamv1.ForceLogoutRequest{UserId: string(user)})
		reply <- logoutReply{op, err}
	}()
	defer func() {
		cancel()
		<-logoutDone
	}()

	fresh, err := login.Execute(ctx, loginInput)
	require.NoError(t, err)
	require.True(t, fresh.View.Session.AuthenticatedAt.After(cutoff), "the new login follows the sampled cutoff")
	require.Equal(t, cutoff.Unix(), fresh.View.Session.AuthenticatedAt.Unix(), "login and cutoff share a JWT second")
	req := delayedLogoutCode(t, ctx, issuer, target, fresh.Bearer)
	exchangeAt, err := loginClock.Now(ctx)
	require.NoError(t, err)
	require.Equal(t, cutoff.Unix(), exchangeAt.Unix(), "the exchange starts in the cutoff second")
	newPair, err := issuer.exchange.Execute(ctx, req)
	require.NoError(t, err)
	require.True(t, newPair.AccessToken != "" && newPair.RefreshToken != "", "new login receives a complete pair while ForceLogout is paused")
	var pendingID string
	var count int
	require.NoError(t, neighbor.QueryRow(ctx, `SELECT COALESCE(min(id), ''),count(*) FROM kaname.operations WHERE NOT done`).Scan(&pendingID, &count))
	require.Equal(t, 1, count, "one operation is pending while the new pair commits")
	_, found, err := kanamepg.NewMintedTokenRevocationRepo(neighbor).RevokedBefore(ctx, string(user))
	require.NoError(t, err)
	require.False(t, found, "the pending operation has yet to publish its cutoff")
	requireDelayedLogoutPresentation(t, ctx, neighbor, receiver, newPair.AccessToken, user, false)

	close(barrier.resume)
	select {
	case out := <-reply:
		require.NoError(t, out.err)
		require.True(t, out.op.GetDone())
		require.Nil(t, out.op.GetError())
		require.Equal(t, pendingID, out.op.GetId())
		var result iamv1.ForceLogoutResult
		require.NoError(t, out.op.GetResponse().UnmarshalTo(&result))
		require.EqualValues(t, 1, result.GetRevokedCount())
	case <-ctx.Done():
		t.Fatal("ForceLogout did not finish")
	}
	stored, err := operations.NewRepo(primary, "kaname").Get(ctx, pendingID)
	require.NoError(t, err)
	require.True(t, stored.Done)
	require.Nil(t, stored.Error)
	require.Equal(t, string(admin), stored.Principal.ID)
	var result iamv1.ForceLogoutResult
	require.NoError(t, stored.Response.UnmarshalTo(&result))
	require.EqualValues(t, 1, result.GetRevokedCount())

	// Resolve, present and rotate on the other replica, using fresh repository
	// and ceremony instances which share only the durable database state.
	view, found, err := receiver.resolve.Execute(ctx, fresh.Bearer)
	require.NoError(t, err)
	require.True(t, found)
	require.Equal(t, fresh.View.Session.ID, view.Session.ID)
	_, found, err = receiver.resolve.Execute(ctx, old.Bearer)
	require.NoError(t, err)
	require.False(t, found)
	iat := requireDelayedLogoutPresentation(t, ctx, neighbor, receiver, newPair.AccessToken, user, false)
	require.True(t, iat.After(cutoff), "JWT NumericDate must fall strictly after the published cutoff")
	requireDelayedLogoutPresentation(t, ctx, neighbor, receiver, oldPair.AccessToken, user, true)

	refresh := oauthceremony.TokenRequest{Grant: oauthceremony.GrantRefreshToken, ClientID: client.ClientID, RefreshToken: oldPair.RefreshToken}
	denied, err := receiver.exchange.Execute(ctx, refresh)
	require.ErrorIs(t, err, oauthceremony.ErrInvalidGrant)
	require.True(t, denied.AccessToken == "" && denied.RefreshToken == "", "old pair cannot rotate")
	refresh.RefreshToken = newPair.RefreshToken
	rotated, err := receiver.exchange.Execute(ctx, refresh)
	require.NoError(t, err)
	require.True(t, rotated.AccessToken != "" && rotated.RefreshToken != "", "neighbor issues a complete successor pair")
	require.True(t, rotated.AccessToken != newPair.AccessToken && rotated.RefreshToken != newPair.RefreshToken, "rotation returns new material")
	requireDelayedLogoutPresentation(t, ctx, neighbor, receiver, rotated.AccessToken, user, false)
	requireDelayedLogoutEffects(t, ctx, neighbor, user, admin, old.View.Session.ID, fresh.View.Session.ID, cutoff, pendingID)
}

func requireDelayedLogoutEffects(t *testing.T, ctx context.Context, pool *pgxpool.Pool, user, admin domain.UserID,
	old, fresh domain.HumanSessionID, cutoff time.Time, operationID string,
) {
	t.Helper()
	var userCutoff, mintedCutoff time.Time
	var userActor, mintedActor, ended, revoked string
	var atomic bool
	require.NoError(t, pool.QueryRow(ctx, `
		SELECT u.revoke_before,m.revoke_before,u.revoked_by_user_id,m.revoked_by,
		       s.ended_reason,f.revoked_reason,
		       u.xmin=m.xmin AND u.xmin=s.xmin AND u.xmin=f.xmin AND u.xmin=a.xmin AND u.xmin=o.xmin
		  FROM kaname.user_token_revocations u
		  JOIN kaname.minted_token_revocations m ON m.subject=u.user_id
		  JOIN kaname.human_sessions s ON s.id=$2
		  JOIN kaname.token_families f ON f.session_id=s.id
		  JOIN kaname.audit_outbox a ON a.event_type=$3 AND a.event_payload->>'subject_id'=u.user_id
		  JOIN kaname.operations o ON o.id=$4
		 WHERE u.user_id=$1 AND s.ended_at IS NOT NULL AND NOT f.live`, user, old, kanamepg.SessionAuditEventForceLogout, operationID).
		Scan(&userCutoff, &mintedCutoff, &userActor, &mintedActor, &ended, &revoked, &atomic))
	require.True(t, cutoff.Equal(userCutoff) && cutoff.Equal(mintedCutoff), "both cutoffs use the original sampled moment")
	require.Equal(t, string(admin), userActor)
	require.Equal(t, string(admin), mintedActor)
	require.Equal(t, domain.RevokeReasonAdminForceLogout, ended)
	require.EqualValues(t, domain.FamilyRevokedBySessionEnd, revoked)
	require.True(t, atomic, "session, family, cutoffs, logout audit and receipt commit together")

	var extraEvents int
	var issuedSessions []string
	var logoutEvents [][]byte
	rows, err := pool.Query(ctx, `
		SELECT event_type,event_payload FROM kaname.audit_outbox
		 WHERE event_payload->>'user_id'=$1 OR event_payload->>'subject_id'=$1`, user)
	require.NoError(t, err)
	defer rows.Close()
	for rows.Next() {
		var eventType string
		var payload []byte
		require.NoError(t, rows.Scan(&eventType, &payload))
		switch eventType {
		case humansession.AuditSessionIssued:
			var event struct {
				SessionID string `json:"session_id"`
			}
			require.NoError(t, json.Unmarshal(payload, &event))
			issuedSessions = append(issuedSessions, event.SessionID)
		case kanamepg.SessionAuditEventForceLogout:
			logoutEvents = append(logoutEvents, payload)
		default:
			extraEvents++
		}
	}
	require.NoError(t, rows.Err())
	require.ElementsMatch(t, []string{string(old), string(fresh)}, issuedSessions)
	require.Zero(t, extraEvents)
	require.Len(t, logoutEvents, 1)
	var audit map[string]any
	require.NoError(t, json.Unmarshal(logoutEvents[0], &audit))
	wantAudit := map[string]any{
		"actor": string(admin), "subject_type": "user", "subject_id": string(user), "reason": domain.RevokeReasonAdminForceLogout,
		"session_teardown": "ended", "sessions_ended": float64(1),
	}
	require.True(t, reflect.DeepEqual(wantAudit, audit), "logout audit names just the actor, target, reason and outcome")

	var operationsCount, sessions, families int
	require.NoError(t, pool.QueryRow(ctx, `
		SELECT (SELECT count(*) FROM kaname.operations),
		       (SELECT count(*) FROM kaname.human_sessions WHERE user_id=$1),
		       (SELECT count(*) FROM kaname.token_families WHERE user_id=$1)`, user).Scan(&operationsCount, &sessions, &families))
	require.Equal(t, 1, operationsCount)
	require.Equal(t, 2, sessions)
	require.Equal(t, 2, families)

	for _, state := range []struct {
		session                      domain.HumanSessionID
		live                         bool
		access, refresh, liveRefresh int
	}{
		{old, false, 1, 1, 0},
		{fresh, true, 2, 2, 1},
	} {
		var families, codes, redeemed, access, refresh, liveRefresh int
		var live bool
		require.NoError(t, pool.QueryRow(ctx, `
			SELECT count(*),bool_and(f.live),
			       (SELECT count(*) FROM kaname.authorization_codes c WHERE c.session_id=$1),
			       (SELECT count(*) FROM kaname.authorization_codes c WHERE c.session_id=$1 AND c.deactivated_reason='redeemed'),
			       (SELECT count(*) FROM kaname.access_tokens a JOIN kaname.token_families af ON af.id=a.family_id WHERE af.session_id=$1),
			       (SELECT count(*) FROM kaname.refresh_tokens r WHERE r.session_id=$1),
			       (SELECT count(*) FROM kaname.refresh_tokens r WHERE r.session_id=$1 AND r.active)
			  FROM kaname.token_families f WHERE f.session_id=$1`, state.session).
			Scan(&families, &live, &codes, &redeemed, &access, &refresh, &liveRefresh))
		require.Equal(t, 1, families)
		require.Equal(t, state.live, live)
		require.Equal(t, 1, codes)
		require.Equal(t, 1, redeemed)
		require.Equal(t, state.access, access)
		require.Equal(t, state.refresh, refresh)
		require.Equal(t, state.liveRefresh, liveRefresh)
	}
}
