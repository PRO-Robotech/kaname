// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	operationpb "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/grpcsrv"
	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/corelib/operations"
	authorizeapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/authorize"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/humansession"
	membershipapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/membership"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/config"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/authzcascade"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/observability/metrics"
	"github.com/PRO-Robotech/kaname/internal/presentedcred"
	abrepo "github.com/PRO-Robotech/kaname/internal/repo/kaname/access_binding"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/personmarks"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	"github.com/PRO-Robotech/kaname/internal/service"
	"github.com/PRO-Robotech/kaname/internal/testsupport/bindingset"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/golang-jwt/jwt/v5"
	gateway "github.com/grpc-ecosystem/grpc-gateway/v2/runtime"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/emptypb"
)

func TestMembershipAccessStartupPublicGRPCAndGateway(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	for _, mode := range []struct {
		name string
		full bool
	}{{name: "gen1"}, {name: "published-full", full: true}} {
		t.Run(mode.name, func(t *testing.T) { testMembershipAccessStartup(t, mode.full) })
	}
}

func testMembershipAccessStartup(t *testing.T, full bool) {
	t.Helper()
	ctx, owner, _, logger := bootRolesOnLiveBase(t)
	ownerA, accountA := fullStartupSeedPersonIn(t, ctx, owner, "membership startup account A", "member-startup-a")
	ownerB, accountB := fullStartupSeedPersonIn(t, ctx, owner, "membership startup account B", "member-startup-b")
	actor, _ := fullStartupSeedPerson(t, ctx, owner, "membership startup operator")
	target, _ := fullStartupSeedPerson(t, ctx, owner, "membership startup member")
	var membershipA, membershipB, operatorMembership string
	require.NoError(t, pgx.BeginFunc(ctx, owner, func(tx pgx.Tx) error {
		const add = `INSERT INTO kaname.memberships(id,user_id,account_id,state,invited_by)
 VALUES(kaname.membership_mirror_id($1,$2),$1,$2,'ACTIVE',$3) RETURNING id`
		if err := tx.QueryRow(ctx, add, target, accountA, ownerA).Scan(&membershipA); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, add, target, accountB, ownerB).Scan(&membershipB); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, add, actor, accountA, ownerA).Scan(&operatorMembership); err != nil {
			return err
		}
		_, created, err := kanamepg.NewClusterAdminGrantWriter(owner).Grant(ctx, tx, domain.GrantSubjectTypeUser, domain.SubjectID(actor), actor)
		if err != nil {
			return err
		}
		require.True(t, created, "the operator receives the platform role through its normal grant writer")
		return kanamepg.NewFGAOutboxEmitter().EmitWriteTx(ctx, tx, []service.RelationTuple{
			{User: "user:" + actor, Relation: "system_admin", Object: "cluster:" + domain.ClusterSingletonID},
			{User: "cluster:" + domain.ClusterSingletonID, Relation: "cluster", Object: "account:" + accountA},
			{User: "cluster:" + domain.ClusterSingletonID, Relation: "cluster", Object: "account:" + accountB},
		})
	}))
	membershipStartupViewer(t, ctx, owner, accountB, target)
	const redirect = "https://membership-startup.example.test/callback"
	clientID := ids.NewHyphenID(ids.PrefixInteractiveClientHyphen)
	_, err := owner.Exec(ctx, `INSERT INTO kaname.interactive_clients(id,name,redirect_uris,client_id,token_endpoint_auth_method)
 VALUES($1,'membership-startup-client',ARRAY[$2::text],$1,'none')`, clientID, redirect)
	require.NoError(t, err)
	reader, mint := chainMintWithRevocations(t, kanamepg.NewMintedTokenRevocationRepo(owner))
	actorToken := membershipStartupBearer(t, ctx, owner, mint, actor, accountA, clientID, redirect)
	targetToken := membershipStartupBearer(t, ctx, owner, mint, target, accountB, clientID, redirect)

	model, bundle := fullStartupTestBundle(t, ctx, owner)
	privileged := kanamepg.New(owner, nil)
	enrollment := kanamepg.WriterEnrollment{Bundle: bundle, Full: full}
	if full {
		t.Setenv(catalogSnapshotRefreshKnob, "30000")
		publication, err := privileged.BootstrapCatalogPublication(ctx, bundle, nil)
		require.NoError(t, err)
		enrollment.Bundle, enrollment.Revision, enrollment.Digest = publication.Bundle, publication.Revision, publication.Digest
	} else {
		require.NoError(t, privileged.PrepareAuthorityBundle(ctx, bundle))
		require.NoError(t, privileged.ActivateAuthorityBundle(ctx, bundle))
	}
	runtime := fullStartupRuntimePool(t, ctx, owner)
	seatName, password := fullStartupRestrictedLogin(t, ctx, owner)
	enrollment.RuntimeRole, enrollment.ExecutorRole = runtime.Config().ConnConfig.User, seatName
	_, err = owner.Exec(ctx, `SELECT kaname.authority_role_actor_login_configure_v1($1::regrole,$2::regrole)`, enrollment.RuntimeRole, seatName)
	require.NoError(t, err)
	cfg := fullStartupCompositionConfig(t)
	cfg.Repository.Postgres.ReplicaBudget = 1
	cfg.AuthorityProtocol = config.AuthorityProtocolConfig{Participation: "participant", FullSemantics: full}
	const passwordEnv = "KANAME_TEST_MEMBERSHIP_ACCESS_ROLE_PASSWORD"
	t.Setenv(passwordEnv, password)
	cfg.Repository.Postgres.RoleWriter = config.RoleWriterConfig{User: seatName, PasswordFromEnv: passwordEnv, MaxConns: 2}
	startup, profile, err := prepareFullStartup(ctx, cfg, runtime, logger)
	require.NoError(t, err)
	seat, roles, err := prepareRolePolicyPool(startup, cfg, runtime, profile)
	require.NoError(t, err)
	t.Cleanup(seat.Close)
	primary := kanamepg.New(runtime, nil)
	var pin grpc.UnaryServerInterceptor
	if full {
		require.NotNil(t, profile)
		require.NotNil(t, profile.publication)
		primary, model = profile.primary, profile.model
		pin, err = authorizeapp.PublicationUnary(profile.publication.store)
		require.NoError(t, err)
	}
	ops, err := kanamepg.NewOperationRepo(runtime, shared.NewTerminalRefusalRepo(operations.NewRepo(runtime, "kaname")))
	require.NoError(t, err)
	decisions := kanamepg.NewPrimaryAccountDecisions(runtime, model.plans)
	gates := authzcascade.WrapAdmitted(relverdict.NewPreparedAsker(runtime, model.plans), personmarks.New(runtime))
	svcs := &services{membershipHandler: membershipapp.NewHandler(membershipapp.NewGetMembershipUseCase(decisions), nil, nil, nil), ownGates: gates}
	svcs.wireMembershipAccess(primary, ops, profile, roles, seat, enrollment.Bundle)
	conn := membershipStartupConnection(t, startup, runtime, svcs, ops, decisions, pin, logger, reader)
	client := iamv1.NewMembershipServiceClient(conn)
	actorCall := membershipProfileBearer(ctx, actorToken)
	targetCall := membershipProfileBearer(ctx, targetToken)
	mux := gateway.NewServeMux()
	require.NoError(t, iamv1.RegisterMembershipServiceHandlerClient(ctx, mux, client))

	request := &iamv1.SuspendMembershipRequest{AccountId: accountA, MembershipId: membershipA,
		Reason: iamv1.SuspendMembershipRequest_REASON_ABUSE, IdempotencyKey: "membership-startup-pause"}
	resume := &iamv1.ResumeMembershipRequest{AccountId: accountA, MembershipId: membershipA,
		Reason: iamv1.ResumeMembershipRequest_REASON_ABUSE_RESOLVED, IdempotencyKey: "membership-startup-resume", ExpectedRevision: 1}
	neighbor := &iamv1.GetMembershipRequest{AccountId: accountB, MembershipId: membershipB}
	baseline, err := client.Get(targetCall, neighbor)
	require.NoError(t, err)
	require.Equal(t, membershipB, baseline.GetId())
	assertNeighbor := func() {
		t.Helper()
		got, err := client.Get(targetCall, neighbor)
		require.NoError(t, err)
		require.True(t, proto.Equal(baseline, got), "the same person's membership in B is unchanged")
	}
	checkState := func(revision int64, suspended bool, changes int) {
		t.Helper()
		visible, err := client.Get(actorCall, &iamv1.GetMembershipRequest{AccountId: accountA, MembershipId: membershipA})
		require.NoError(t, err)
		require.Equal(t, iamv1.Membership_ACTIVE, visible.GetState())
		require.NotNil(t, visible.GetAccess())
		require.Equal(t, revision, visible.GetAccess().GetRevision())
		require.Equal(t, suspended, visible.GetAccess().GetSuspended())
		var actualRevision int64
		var actualSuspended bool
		var events int
		require.NoError(t, owner.QueryRow(ctx, `SELECT coalesce(a.revision,0),coalesce(a.suspended,false),
 (SELECT count(*) FROM ONLY kaname_history.membership_changes WHERE account_id=$1 AND user_id=$2)
 FROM ONLY kaname.memberships m LEFT JOIN ONLY kaname_history.membership_access a USING(account_id,user_id)
 WHERE m.account_id=$1 AND m.user_id=$2 AND m.id=$3 AND m.state='ACTIVE'`,
			accountA, target, membershipA).Scan(&actualRevision, &actualSuspended, &events))
		require.Equal(t, revision, actualRevision)
		require.Equal(t, suspended, actualSuspended)
		require.Equal(t, changes, events)
	}
	post := func(membershipID, verb, body string, code int) *operationpb.Operation {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, "/iam/v1/accounts/"+accountA+"/memberships/"+membershipID+":"+verb, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+actorToken)
		reply := httptest.NewRecorder()
		mux.ServeHTTP(reply, req)
		require.Equal(t, code, reply.Code, "%s", reply.Body.String())
		if code != http.StatusOK {
			return nil
		}
		out := new(operationpb.Operation)
		require.NoError(t, protojson.Unmarshal(reply.Body.Bytes(), out))
		return out
	}
	const pauseJSON = `{"reason":"REASON_ABUSE","idempotencyKey":"membership-startup-pause"}`
	const resumeJSON = `{"reason":"REASON_ABUSE_RESOLVED","idempotencyKey":"membership-startup-resume","expectedRevision":"1"}`
	refused, err := client.Suspend(actorCall, request)
	require.Equal(t, codes.Unavailable, status.Code(err), "%v", err)
	require.Nil(t, refused)
	post(membershipA, "suspend", pauseJSON, http.StatusServiceUnavailable)
	checkState(0, false, 0)
	require.NoError(t, privileged.EnrollMembershipAccess(ctx, kanamepg.New(seat, nil), enrollment))

	foreign := &iamv1.SuspendMembershipRequest{AccountId: accountA, MembershipId: membershipB, Reason: request.Reason, IdempotencyKey: "membership-startup-foreign"}
	missing := &iamv1.SuspendMembershipRequest{AccountId: accountA, MembershipId: ids.NewHyphenID(ids.PrefixMembershipHyphen), Reason: request.Reason, IdempotencyKey: foreign.IdempotencyKey}
	_, foreignErr := client.Suspend(actorCall, foreign)
	_, missingErr := client.Suspend(actorCall, missing)
	require.Equal(t, codes.PermissionDenied, status.Code(foreignErr), "%v", foreignErr)
	requireMembershipProfileStatusEqual(t, status.Convert(foreignErr).Proto(), status.Convert(missingErr).Proto())
	foreign.AccountId = accountB
	_, err = client.Suspend(actorCall, foreign)
	require.Equal(t, codes.PermissionDenied, status.Code(err), "the account A login may not change B")
	checkState(0, false, 0)

	checkReceipt := func(out *operationpb.Operation, want proto.Message) {
		t.Helper()
		require.NotEmpty(t, out.GetId())
		require.True(t, out.GetDone())
		require.Nil(t, out.GetError())
		require.Nil(t, out.GetMetadata())
		require.NoError(t, out.GetResponse().UnmarshalTo(&emptypb.Empty{}))
		durable, err := operations.NewRepo(owner, "kaname").Get(ctx, out.GetId())
		require.NoError(t, err)
		stored, err := durable.Metadata.UnmarshalNew()
		require.NoError(t, err)
		require.True(t, proto.Equal(want, stored), "durable metadata contains only the account anchor")
	}
	paused, err := client.Suspend(actorCall, request)
	require.NoError(t, err)
	checkReceipt(paused, &iamv1.SuspendMembershipMetadata{AccountId: accountA})
	require.Equal(t, paused.GetId(), post(membershipA, "suspend", pauseJSON, http.StatusOK).GetId())
	checkState(1, true, 1)
	assertNeighbor()

	resumed := post(membershipA, "resume", resumeJSON, http.StatusOK)
	checkReceipt(resumed, &iamv1.ResumeMembershipMetadata{AccountId: accountA})
	require.NotEqual(t, paused.GetId(), resumed.GetId())
	replay, err := client.Resume(actorCall, resume)
	require.NoError(t, err)
	require.Equal(t, resumed.GetId(), replay.GetId())
	checkState(2, false, 2)
	assertNeighbor()

	var self *operationpb.Operation
	if full {
		const selfJSON = `{"reason":"REASON_ABUSE","idempotencyKey":"membership-startup-self-pause"}`
		self = post(operatorMembership, "suspend", selfJSON, http.StatusOK)
	} else {
		self, err = client.Suspend(actorCall, &iamv1.SuspendMembershipRequest{AccountId: accountA, MembershipId: operatorMembership,
			Reason: request.Reason, IdempotencyKey: "membership-startup-self-pause"})
		require.NoError(t, err)
	}
	checkReceipt(self, &iamv1.SuspendMembershipMetadata{AccountId: accountA})
	var committed bool
	require.NoError(t, owner.QueryRow(ctx, `SELECT EXISTS(SELECT FROM ONLY kaname_history.membership_changes
 WHERE (operation_id,operator_id,user_id,account_id,membership_id)=($1,$2,$2,$3,$4) AND suspended AND revision=1)`,
		self.GetId(), actor, accountA, operatorMembership).Scan(&committed))
	require.True(t, committed, "the returned receipt belongs to the confirmed self-suspension")
	operationClient := operationpb.NewOperationServiceClient(conn)
	_, err = operationClient.Get(actorCall, &operationpb.GetOperationRequest{OperationId: self.GetId()})
	require.Equal(t, codes.NotFound, status.Code(err), "ordinary polling still rejects the retired account login")
	assertNeighbor()
}

// The independent viewer in B has a real source and an emitted tuple.
// Resume must be able to prove which rights would return in A.
func membershipStartupViewer(t *testing.T, ctx context.Context, owner *pgxpool.Pool, account, target string) {
	t.Helper()
	w, err := kanamepg.New(owner, nil).Writer(ctx)
	require.NoError(t, err)
	defer func() { _ = w.Rollback(context.WithoutCancel(ctx)) }()
	b, err := bindingset.Insert(ctx, w.AccessBindingsW(), domain.AccessBinding{
		ID:          domain.AccessBindingID(ids.NewID(domain.PrefixAccessBinding)),
		SubjectType: domain.SubjectTypeUser, SubjectID: domain.SubjectID(target),
		GrantedRelation: "viewer", System: true, ResourceType: "account", ResourceID: account,
		Scope: domain.ScopeAccount, Status: domain.AccessBindingStatusActive, Target: domain.AccessTarget{AllInScope: true},
	})
	require.NoError(t, err)
	tuples := []abrepo.RelationTuple{
		{User: "user:" + target, Relation: "viewer", Object: "account:" + account},
		{User: "account:" + account, Relation: "account", Object: "iam_access_binding:" + string(b.ID)},
	}
	require.NoError(t, w.AccessBindingsW().InsertEmittedTuples(ctx, b.ID, tuples))
	for _, tuple := range tuples {
		require.NoError(t, w.EmitFGARelationWrite(ctx, []service.RelationTuple{{User: tuple.User, Relation: tuple.Relation, Object: tuple.Object}}))
	}
	require.NoError(t, w.Commit(ctx))
}

func membershipStartupConnection(t *testing.T, ctx context.Context, runtime *pgxpool.Pool, svcs *services,
	ops *kanamepg.OperationRepo, decisions *kanamepg.PrimaryAccountDecisions, pin grpc.UnaryServerInterceptor,
	logger *slog.Logger, reader *presentedcred.Reader,
) *grpc.ClientConn {
	t.Helper()
	permissions, err := seed.LoadPermissionRegistry(ctx, logger)
	require.NoError(t, err)
	policy := authzguard.NewPublicCallerPolicy(true, authzguard.PublicPeerCallableRPCs(), permissions, presentedcred.Presented).WithModuleRoster(testModuleRoster())
	door, err := authzguard.NewOwnDoor(authzguard.OwnDoorOptions{SelfCheck: svcs.ownGates, ObjectDecisions: decisions, PositiveTTL: time.Hour})
	require.NoError(t, err)
	latency, err := grpcsrv.NewServerLatency(metrics.NewRegistry().Registerer())
	require.NoError(t, err)
	chain, _, err := publicListenerChain(fwdCfg(acrTestGatewaySAN), logger, latency, permissions, reader, policy,
		authzguard.NewAddressGate(personmarks.New(runtime)), door, pin, ops.PublicReads())
	require.NoError(t, err)
	server := grpc.NewServer(grpc.ChainUnaryInterceptor(chain...))
	registerPublicServices(server, svcs, ops.PublicReads())
	listener := bufconn.Listen(1024 * 1024)
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(server.Stop)
	conn, err := grpc.NewClient("passthrough:///membership-access-startup", grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return listener.DialContext(ctx) }))
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

func membershipStartupBearer(t *testing.T, ctx context.Context, owner *pgxpool.Pool, mint func(jwt.MapClaims) string,
	person, account, clientID, redirect string,
) string {
	t.Helper()
	_, err := owner.Exec(ctx, `INSERT INTO kaname.user_login_methods(user_id,kind,verifier,state) VALUES($1,'totp','material','active')`, person)
	require.NoError(t, err)
	return membershipStartupLoginWithFactor(t, ctx, owner, mint, person, account, clientID, redirect)
}

func membershipStartupLoginWithFactor(t *testing.T, ctx context.Context, owner *pgxpool.Pool, mint func(jwt.MapClaims) string,
	person, account, clientID, redirect string,
) string {
	t.Helper()
	w, err := kanamepg.NewHumanSessionRepo(owner).Writer(ctx)
	require.NoError(t, err)
	defer func() { _ = w.Rollback(ctx) }()
	now := time.Now().UTC()
	session := domain.HumanSession{
		ID: domain.HumanSessionID(ids.NewHyphenID(domain.HumanSessionIDPrefix)), UserID: domain.UserID(person),
		AuthenticatedAt: now.Add(-time.Minute), LastPresentedAt: now.Add(-time.Minute), ExpiresAt: now.Add(time.Hour),
		AssuranceLevel: "1", PresentedMethods: []string{"password"}, OperationScope: domain.OperationScope{AccountID: domain.AccountID(account)},
	}
	bearer, err := domain.NewSessionBearer()
	require.NoError(t, err)
	require.NoError(t, w.InsertSession(ctx, session, bearer.Digest()))
	require.NoError(t, w.RememberFirstAuthentication(ctx, session.UserID, session.AuthenticatedAt))
	require.NoError(t, w.Commit(ctx))
	step, err := kanamepg.NewHumanSessionRepo(owner).Writer(ctx)
	require.NoError(t, err)
	defer func() { _ = step.Rollback(ctx) }()
	fresh, err := domain.NewSessionBearer()
	require.NoError(t, err)
	_, err = step.PresentInSession(ctx, session.ID, []string{"totp"}, "2", fresh.Digest(),
		humansession.PresentationTime{At: now, TOTP: humansession.ConfirmTOTPStepUp})
	require.NoError(t, err)
	require.NoError(t, step.Commit(ctx))

	family, jti := ids.NewHyphenID("tfm"), ids.NewID("tok")
	digest := sha256.Sum256([]byte(family))
	ceremony := kanamepg.NewOAuthCeremonyRepo(owner)
	require.NoError(t, ceremony.IssueAuthorizationCode(ctx, kanamepg.NewAuthorizationCode{
		Context:    domain.CeremonyContext{FamilyID: family, ClientID: clientID, UserID: person, SessionID: string(session.ID), Scope: []string{"openid"}},
		CodeDigest: hex.EncodeToString(digest[:]), RedirectURI: redirect,
		CodeChallenge: base64.RawURLEncoding.EncodeToString(digest[:]), CodeChallengeMethod: domain.PKCEMethodS256,
		ACR: "2", TTL: time.Minute,
	}))
	consumed, err := ceremony.ConsumeAuthorizationCode(ctx, hex.EncodeToString(digest[:]))
	require.NoError(t, err)
	require.EqualValues(t, 1, consumed)
	require.NoError(t, ceremony.RecordAccessToken(ctx, jti, family, now, now.Add(10*time.Minute)))
	return mint(jwt.MapClaims{"sub": person, "jti": jti, "acr": "2", domain.ClaimPrincipalID: person})
}
