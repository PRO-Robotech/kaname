// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/grpcsrv"
	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/corelib/operations"
	authorizeapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/authorize"
	moduleapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/module"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/config"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/authzsnapshot"
	"github.com/PRO-Robotech/kaname/internal/catalog"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	"github.com/PRO-Robotech/kaname/internal/moduleidentity"
	"github.com/PRO-Robotech/kaname/internal/observability/metrics"
	"github.com/PRO-Robotech/kaname/internal/presentedcred"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/personmarks"
	"github.com/PRO-Robotech/kaname/internal/testsupport/activewayin"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/golang-jwt/jwt/v5"
	gateway "github.com/grpc-ecosystem/grpc-gateway/v2/runtime"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
	statuspb "google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

type membershipProfileReplica struct {
	*publicationReplica
	users   iamv1.UserServiceClient
	rest    *httptest.Server
	runtime *pgxpool.Pool
	startup *fullStartupProfile
	svcs    *services
}

// Reuse the production startup, service assembly, caller policy, and public
// interceptors. The signed test tokens traverse the usual credential reader.
// The generated HTTP bindings forward to the same gRPC server as the client.
func startMembershipProfileReplica(t *testing.T, ctx context.Context, cfg config.Config, runtime *pgxpool.Pool, logger *slog.Logger, reader *presentedcred.Reader) *membershipProfileReplica {
	t.Helper()
	startupCtx, profile, err := prepareFullStartup(ctx, cfg, runtime, logger)
	require.NoError(t, err)
	rows := kanamepg.NewCatalogRepo(runtime)
	halves, err := rows.ReadCatalogHalves(startupCtx)
	require.NoError(t, err)
	facts, err := catalog.NewFacts(halves)
	require.NoError(t, err)
	permissions, err := seed.LoadPermissionRegistry(startupCtx, logger)
	require.NoError(t, err)
	reg := metrics.NewRegistry()
	ops := operations.NewRepo(runtime, "kaname")
	opReads, err := kanamepg.NewOperationRepo(runtime, shared.NewTerminalRefusalRepo(ops))
	require.NoError(t, err)
	roster := testModuleRoster()
	svcs := buildServices(runtime, nil, opReads, profile.primary, profile.primary, catalog.Fixed{F: facts},
		buildListSubjectsAliases(permissions.All()), rows, reg, cfg, roster, nil, logger, profile.model.plans)
	var pin grpc.UnaryServerInterceptor
	if publication := profile.publication; publication != nil {
		uc, err := moduleapp.NewPublicationUseCase(publication.store, publication.writers, svcs.ownGates, opReads, 2*1024*1024, logger)
		require.NoError(t, err)
		svcs.catalogPublicationHandler = moduleapp.NewPublicationHandler(uc)
		pin, err = authorizeapp.PublicationUnary(publication.store)
		require.NoError(t, err)
	}
	policy := authzguard.NewPublicCallerPolicy(true, authzguard.PublicPeerCallableRPCs(), permissions, presentedcred.Presented).WithModuleRoster(roster)
	door, err := authzguard.NewOwnDoor(authzguard.OwnDoorOptions{
		SelfCheck: svcs.ownGates, ObjectDecisions: svcs.accountDecisions, PositiveTTL: time.Hour,
	})
	require.NoError(t, err)
	latency, err := grpcsrv.NewServerLatency(reg.Registerer())
	require.NoError(t, err)
	chain, _, err := publicListenerChain(cfg, logger, latency, permissions, reader, policy,
		authzguard.NewAddressGate(personmarks.New(runtime)), door, pin, opReads.PublicReads())
	require.NoError(t, err)
	server := grpc.NewServer(grpc.ChainUnaryInterceptor(chain...))
	registerPublicServices(server, svcs, opReads.PublicReads())
	listener := bufconn.Listen(1024 * 1024)
	served := make(chan error, 1)
	go func() { served <- server.Serve(listener) }()
	t.Cleanup(func() {
		server.Stop()
		require.NoError(t, listener.Close())
		select {
		case err := <-served:
			require.NoError(t, err)
		case <-time.After(5 * time.Second):
			t.Error("membership profile gRPC server did not stop")
		}
	})
	conn, err := grpc.NewClient("passthrough:///membership-profile", grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return listener.DialContext(ctx) }))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, conn.Close()) })
	user := iamv1.NewUserServiceClient(conn)
	mux := gateway.NewServeMux()
	require.NoError(t, iamv1.RegisterUserServiceHandlerClient(ctx, mux, user))
	rest := httptest.NewServer(mux)
	t.Cleanup(rest.Close)
	return &membershipProfileReplica{
		publicationReplica: &publicationReplica{profile: profile.publication, server: server, conn: conn,
			publication: iamv1.NewCatalogPublicationServiceClient(conn), catalog: iamv1.NewPermissionCatalogServiceClient(conn)},
		users: user, rest: rest, runtime: runtime, startup: profile, svcs: svcs,
	}
}

func refreshMembershipProfileReplica(t *testing.T, ctx context.Context, replica *membershipProfileReplica, logger *slog.Logger) context.CancelFunc {
	t.Helper()
	worker, stop := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- runPublishedAuthorization(worker, replica.profile.store, replica.profile.poll, logger) }()
	t.Cleanup(func() {
		stop()
		select {
		case err := <-done:
			require.NoError(t, err)
		case <-time.After(5 * time.Second):
			t.Error("membership profile replica worker did not stop")
		}
	})
	return stop
}

func membershipProfileBearer(ctx context.Context, token string) context.Context {
	if token == "" {
		return ctx
	}
	return metadata.AppendToOutgoingContext(ctx, presentedcred.MetadataKey, "Bearer "+token)
}

func publishMembershipProfileCatalog(t *testing.T, ctx context.Context, replica *membershipProfileReplica, owner *pgxpool.Pool, document string) *iamv1.ApplyCatalogPublicationResponse {
	t.Helper()
	plan, err := replica.publication.PlanPublication(ctx, &iamv1.PlanCatalogPublicationRequest{Module: "erp", Document: []byte(document)})
	require.NoError(t, err)
	receipt, err := replica.publication.ApplyPublication(ctx, &iamv1.ApplyCatalogPublicationRequest{
		Module: "erp", Document: []byte(document), StateToken: plan.GetStateToken(),
	})
	require.NoError(t, err)
	require.True(t, receipt.GetDone())
	require.Nil(t, receipt.GetError())
	// The public response carries only the operation receipt. Read the stored
	// result as the database owner to compare the accepted coordinates.
	stored, err := operations.NewRepo(owner, "kaname").Get(ctx, receipt.GetId())
	require.NoError(t, err)
	response := new(iamv1.ApplyCatalogPublicationResponse)
	require.NoError(t, stored.Response.UnmarshalTo(response))
	require.Equal(t, plan.GetModelRevision(), response.GetModelRevision())
	require.Equal(t, plan.GetModelDigest(), response.GetModelDigest())
	return response
}

func membershipProfileHTTP(t *testing.T, ctx context.Context, replica *membershipProfileReplica, token, id string, code int, reply proto.Message) {
	t.Helper()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, replica.rest.URL+"/iam/v1/memberships/"+id+"/user", nil)
	require.NoError(t, err)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	response, err := replica.rest.Client().Do(req)
	require.NoError(t, err)
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	require.NoError(t, err)
	require.Equal(t, code, response.StatusCode, "%s", body)
	require.NoError(t, protojson.Unmarshal(body, reply), "%s", body)
}

func requireWireMembershipProfile(t *testing.T, ctx context.Context, replica *membershipProfileReplica, token, id string, want *iamv1.User) {
	t.Helper()
	got, err := replica.users.GetByMembership(membershipProfileBearer(ctx, token), &iamv1.GetUserByMembershipRequest{MembershipId: id})
	require.NoError(t, err)
	require.True(t, proto.Equal(want, got), "gRPC returned %v, want %v", got, want)
	rest := new(iamv1.User)
	membershipProfileHTTP(t, ctx, replica, token, id, http.StatusOK, rest)
	require.True(t, proto.Equal(want, rest), "HTTP returned %v, want %v", rest, want)
}

func requireWireMembershipRefusal(t *testing.T, ctx context.Context, replica *membershipProfileReplica, token, id string, wantCode codes.Code, wantHTTP int) *statuspb.Status {
	t.Helper()
	got, err := replica.users.GetByMembership(membershipProfileBearer(ctx, token), &iamv1.GetUserByMembershipRequest{MembershipId: id})
	require.Nil(t, got)
	require.Equal(t, wantCode, status.Code(err), "%v", err)
	grpcStatus := status.Convert(err).Proto()
	rest := new(statuspb.Status)
	membershipProfileHTTP(t, ctx, replica, token, id, wantHTTP, rest)
	requireMembershipProfileStatusEqual(t, grpcStatus, rest)
	return grpcStatus
}

func requireMembershipProfileStatusEqual(t *testing.T, left, right *statuspb.Status) {
	t.Helper()
	// Unpack Any messages to compare details containing unordered metadata.
	a, err := protojson.Marshal(left)
	require.NoError(t, err)
	b, err := protojson.Marshal(right)
	require.NoError(t, err)
	require.JSONEq(t, string(a), string(b))
}

func TestMembershipProfileWireAndPublication(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	t.Setenv(catalogSnapshotRefreshKnob, "15000")
	cfg := fullStartupCompositionConfig(t)
	cfg.AuthN.Mode = config.ModeProductionStrict
	cfg.AuthN.TrustDomainName = "kacho.cloud"
	cfg.AuthorityProtocol = config.AuthorityProtocolConfig{Participation: "participant", FullSemantics: true}
	base, owner, _, logger := bootRolesOnLiveBase(t)
	ctx, cancel := context.WithTimeout(base, 90*time.Second)
	defer cancel()
	operator, ownerA := seedPublicationReplicaUsers(t, ctx, owner)
	ownerB, accountB := fullStartupSeedPerson(t, ctx, owner, "membership inviter B")
	var accountA string
	require.NoError(t, owner.QueryRow(ctx, `SELECT id FROM kaname.accounts WHERE owner_user_id=$1`, ownerA).Scan(&accountA))
	user := ids.NewID(domain.PrefixUser)
	var a, b string
	want := &iamv1.User{Id: user, Email: user + "@example.test", DisplayName: "Shared person", InviteStatus: iamv1.User_ACTIVE}
	require.NoError(t, pgx.BeginFunc(ctx, owner, func(tx pgx.Tx) error {
		var created time.Time
		err := tx.QueryRow(ctx, `INSERT INTO kaname.users (id,account_id,external_id,email,display_name,invited_by,invite_status,email_verified_at,labels)
 VALUES ($1,$2,'shared-profile-external-id',$3,$4,$5,'ACTIVE',now(),'{"team":"shared-profile-label"}') RETURNING created_at`,
			user, accountA, want.Email, want.DisplayName, ownerB).Scan(&created)
		if err != nil {
			return err
		}
		want.CreatedAt = timestamppb.New(created.Truncate(time.Second))
		activewayin.Seed(t, ctx, tx)
		_, err = tx.Exec(ctx, `INSERT INTO kaname.relation_fact (object_type,object_id,relation,subject)
 VALUES ('account',$1,'owner',$2) ON CONFLICT DO NOTHING`, accountA, "user:"+ownerA)
		if err != nil {
			return err
		}
		err = tx.QueryRow(ctx, `UPDATE kaname.memberships SET invited_by=$3 WHERE user_id=$1 AND account_id=$2 RETURNING id`, user, accountA, ownerA).Scan(&a)
		if err != nil {
			return err
		}
		return tx.QueryRow(ctx, `INSERT INTO kaname.memberships (id,user_id,account_id,state,invited_by)
 VALUES (kaname.membership_mirror_id($1,$2),$1,$2,'ACTIVE',$3) RETURNING id`, user, accountB, ownerB).Scan(&b)
	}))
	require.NotEqual(t, a, b)
	ownerRepo := kanamepg.New(owner, nil)
	_, bundle := fullStartupTestBundle(t, ctx, owner)
	require.NoError(t, ownerRepo.StageFullAuthorityBundle(ctx, bundle))
	require.NoError(t, ownerRepo.ActivateFullAuthorityBundle(ctx, bundle))
	reader, mint := chainMintWithRevocations(t, kanamepg.NewMintedTokenRevocationRepo(owner))
	// All three callers exercise global reads across publications. Use the
	// same standing OAuth login form for the account owner, member and operator.
	tokenFor := func(uid, level string) string {
		return mint(jwt.MapClaims{
			"acr": level, "sub": uid, "jti": ids.NewID("tok"), domain.ClaimPrincipalID: uid,
			domain.ClaimUserOAuthClientID: ids.NewID(domain.PrefixUserOAuthClient),
		})
	}
	allowed, own := tokenFor(ownerA, "1"), tokenFor(user, "1")
	operatorToken := tokenFor(operator, "2")
	static := startMembershipProfileReplica(t, ctx, cfg, fullStartupRuntimePool(t, ctx, owner), logger, reader)
	require.Nil(t, static.profile)
	checkPair := func(replica *membershipProfileReplica) {
		t.Helper()
		requireWireMembershipProfile(t, ctx, replica, allowed, a, want)
		requireWireMembershipRefusal(t, ctx, replica, allowed, b, codes.NotFound, http.StatusNotFound)
	}
	checkPair(static)

	baseline, err := ownerRepo.BootstrapCatalogPublication(ctx, bundle, nil)
	require.NoError(t, err)
	t.Logf("publication baseline revision=%d digest=%s catalog=%s", baseline.Revision, baseline.Digest, baseline.CatalogID)
	requireWireMembershipRefusal(t, ctx, static, allowed, a, codes.Unavailable, http.StatusServiceUnavailable)
	first := startMembershipProfileReplica(t, ctx, cfg, fullStartupRuntimePool(t, ctx, owner), logger, reader)
	second := startMembershipProfileReplica(t, ctx, cfg, fullStartupRuntimePool(t, ctx, owner), logger, reader)
	require.NotSame(t, first.profile.store, second.profile.store)
	require.NotSame(t, first.runtime, second.runtime)
	for _, replica := range []*membershipProfileReplica{first, second} {
		require.Equal(t, baseline.Revision, replica.profile.snapshot.Revision)
		require.Equal(t, baseline.Digest, replica.profile.snapshot.Digest)
		require.Equal(t, baseline.CatalogID, replica.profile.snapshot.CatalogID)
		checkPair(replica)
	}
	// The internal listener authenticates its own mTLS caller. The subject
	// named in a Check is still the account A reader.
	checkRoster, err := moduleidentity.Parse([]string{"kacho/kacho-api-gateway=edge", "kacho/kacho-vpc=data-plane"})
	require.NoError(t, err)
	first.svcs.internalIAMHandler.WithModuleRoster(checkRoster)
	var dataReachedHandler atomic.Bool
	checkPeer := func(account string, expected moduleidentity.Profile) iamv1.InternalIAMServiceClient {
		t.Helper()
		return startupModuleRegistrationClient(t, cfg, first.svcs, first.runtime, first.startup, checkRoster, account,
			func(ctx context.Context, req any, info *grpc.UnaryServerInfo, next grpc.UnaryHandler) (any, error) {
				identity, verified := checkRoster.FromContext(ctx)
				if !verified || identity.Profile != expected {
					return nil, status.Error(codes.Internal, "mTLS test peer did not reach the handler under its declared profile")
				}
				if expected == moduleidentity.ProfileDataPlane {
					dataReachedHandler.Store(true)
				}
				return next(ctx, req)
			})
	}
	edge := checkPeer("kacho-api-gateway", moduleidentity.ProfileEdge)
	data := checkPeer("kacho-vpc", moduleidentity.ProfileDataPlane)
	question := func(id string) *iamv1.CheckRequest {
		return &iamv1.CheckRequest{SubjectId: "user:" + ownerA, Relation: "profile_reader", Object: "membership:" + id,
			Consistency: iamv1.CheckRequest_HIGHER_CONSISTENCY}
	}
	inside, err := edge.Check(ctx, question(a))
	require.NoError(t, err)
	require.True(t, inside.GetAllowed())
	outside, err := edge.Check(ctx, question(b))
	require.NoError(t, err)
	require.False(t, outside.GetAllowed())
	require.Empty(t, outside.GetReason())
	restricted, err := data.Check(ctx, question(a))
	require.Equal(t, codes.PermissionDenied, status.Code(err), "%v", err)
	require.Nil(t, restricted)
	require.True(t, dataReachedHandler.Load(), "the declared data-plane peer must reach the handler's object scope check")
	requireWireMembershipProfile(t, ctx, first, own, b, want)
	requireWireMembershipProfile(t, ctx, first, operatorToken, b, want)
	requireWireMembershipRefusal(t, ctx, first, "", a, codes.Unauthenticated, http.StatusUnauthorized)
	requireWireMembershipRefusal(t, ctx, first, allowed, user, codes.InvalidArgument, http.StatusBadRequest)
	requireWireMembershipRefusal(t, ctx, first, allowed, "mbr-0000000000000000I", codes.InvalidArgument, http.StatusBadRequest)
	global, err := first.users.Get(membershipProfileBearer(ctx, allowed), &iamv1.GetUserRequest{UserId: user})
	require.NoError(t, err, "global read must actually grant the control subject")
	require.Equal(t, ownerB, global.GetInvitedBy())
	require.Equal(t, "shared-profile-external-id", global.GetExternalId())
	require.Equal(t, "shared-profile-label", global.GetLabels()["team"])
	adminCtx := membershipProfileBearer(ctx, operatorToken)
	next := publishMembershipProfileCatalog(t, adminCtx, first, owner, replicaPublicationDocument)
	require.Equal(t, baseline.Revision+1, next.GetModelRevision())
	require.NotEqual(t, baseline.Digest, next.GetModelDigest())
	requireWireMembershipRefusal(t, ctx, first, allowed, a, codes.Unavailable, http.StatusServiceUnavailable)
	activateReplicaPublication(t, ctx, ownerRepo, next.GetModelRevision())
	// Start the workers after testing a stale pin on the second, still running
	// replica. Database head confirmation must close this request immediately.
	oldCtx, err := second.profile.store.Pin(ctx)
	require.NoError(t, err)
	old, ok := authzsnapshot.FromContext(oldCtx)
	require.True(t, ok)
	require.Equal(t, baseline.Revision, old.Revision)
	requireWireMembershipRefusal(t, ctx, second, allowed, a, codes.Unavailable, http.StatusServiceUnavailable)
	refreshMembershipProfileReplica(t, ctx, first, logger)
	stopSecond := refreshMembershipProfileReplica(t, ctx, second, logger)
	replicas := []*publicationReplica{first.publicationReplica, second.publicationReplica}
	awaitPublicationReplicas(t, membershipProfileBearer(ctx, allowed), replicas, next.GetModelRevision(), next.GetModelDigest(), []string{"get", "sign"})
	checkPair(first)
	checkPair(second)

	document := strings.Replace(replicaPublicationDocument, "revision: 1", "revision: 2", 1) + "      - {name: approve, class: update}\n"
	latest := publishMembershipProfileCatalog(t, adminCtx, second, owner, document)
	require.Equal(t, next.GetModelRevision()+1, latest.GetModelRevision())
	activateReplicaPublication(t, ctx, ownerRepo, latest.GetModelRevision())
	awaitPublicationReplicas(t, membershipProfileBearer(ctx, allowed), replicas, latest.GetModelRevision(), latest.GetModelDigest(), []string{"get", "sign", "approve"})
	accepted, err := ownerRepo.LoadPublicationAuthorityBundle(ctx)
	require.NoError(t, err)
	require.NotEqual(t, baseline.CatalogID, accepted.CatalogID)
	t.Logf("published head revision=%d digest=%s catalog=%s", accepted.Revision, accepted.Digest, accepted.CatalogID)
	for _, replica := range []*membershipProfileReplica{first, second} {
		pinned, err := replica.profile.store.Pin(ctx)
		require.NoError(t, err)
		snapshot, ok := authzsnapshot.FromContext(pinned)
		require.True(t, ok)
		require.Equal(t, accepted.CatalogID, snapshot.CatalogID)
		plan, err := snapshot.Plans.Plan("membership", "profile_reader")
		require.NoError(t, err)
		require.NotEmpty(t, plan.Atoms)
		checkPair(replica)
	}
	stopSecond()
	second.rest.Close()
	second.server.Stop()
	restarted := startMembershipProfileReplica(t, ctx, cfg, second.runtime, logger, reader)
	require.NotSame(t, second.profile.store, restarted.profile.store)
	require.Equal(t, accepted.Revision, restarted.profile.snapshot.Revision)
	require.Equal(t, accepted.Digest, restarted.profile.snapshot.Digest)
	require.Equal(t, accepted.CatalogID, restarted.profile.snapshot.CatalogID)
	checkPair(restarted)

	// Remove only the restarting replica's storage access, leaving the same
	// subject's global grant in force. The healthy replica is the control.
	login := pgx.Identifier{restarted.runtime.Config().ConnConfig.User}.Sanitize()
	_, err = owner.Exec(ctx, `REVOKE SELECT ON kaname.memberships FROM `+login)
	require.NoError(t, err)
	global, err = first.users.Get(membershipProfileBearer(ctx, allowed), &iamv1.GetUserRequest{UserId: user})
	require.NoError(t, err, "global read must remain available during the membership fault")
	require.Equal(t, user, global.GetId())
	requireWireMembershipRefusal(t, ctx, restarted, allowed, a, codes.Unavailable, http.StatusServiceUnavailable)
	requireWireMembershipRefusal(t, ctx, restarted, allowed, user, codes.InvalidArgument, http.StatusBadRequest)
	checkPair(first)

	foreign := requireWireMembershipRefusal(t, ctx, first, allowed, b, codes.NotFound, http.StatusNotFound)
	liveDenial, err := edge.Check(ctx, question(b))
	require.NoError(t, err)
	require.False(t, liveDenial.GetAllowed())
	require.Empty(t, liveDenial.GetReason())
	// Remove B through the installed identity writer. Use the same ID and
	// caller to compare the denied and physically absent row over both wires.
	w, err := first.profile.writers.IdentityLifecycleWriter(ctx, kaname.IdentityRemoveFromAccount, domain.UserID(user))
	require.NoError(t, err)
	defer func() { _ = w.Rollback(ctx) }()
	removed, err := w.UsersW().RemoveMembership(ctx, domain.UserID(user), domain.AccountID(accountB))
	require.NoError(t, err)
	require.True(t, removed)
	require.NoError(t, w.Commit(ctx))
	absent := requireWireMembershipRefusal(t, ctx, first, allowed, b, codes.NotFound, http.StatusNotFound)
	requireMembershipProfileStatusEqual(t, foreign, absent)
	absentDenial, err := edge.Check(ctx, question(b))
	require.NoError(t, err)
	require.True(t, proto.Equal(liveDenial, absentDenial), "live Check denial %v, absent Check denial %v", liveDenial, absentDenial)
	requireWireMembershipRefusal(t, ctx, first, own, b, codes.NotFound, http.StatusNotFound)
}

func TestMembershipProfileStartupRefusesPriorAcceptedCanonicalModel(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	ctx, owner, _, logger := bootRolesOnLiveBase(t)
	_, bundle := fullStartupTestBundle(t, ctx, owner)
	text := bundle.ModelSource()
	start := strings.Index(text, "# Member profile read (kaname#292).")
	require.NotEqual(t, -1, start)
	end := strings.Index(text[start:], "type iam_user\n")
	require.Positive(t, end)
	previous := text[:start] + text[start+end:]
	prevPlans, err := authzmodel.New(previous)
	require.NoError(t, err)
	_, err = prevPlans.Plan("membership", "profile_reader")
	require.Error(t, err)
	id := bundle.Identity()
	oldModelID := fmt.Sprintf("%x", sha256.Sum256([]byte(previous)))
	// Represent an installation accepted by the previous binary using the same
	// owner transaction and constraints as bootstrap. The current bootstrap
	// constructor already disallows a model differing from the embedded one.
	require.NoError(t, pgx.BeginFunc(ctx, owner, func(tx pgx.Tx) error {
		statements := []struct {
			sql  string
			args []any
		}{
			{sql: `SELECT kaname.authority_protocol_drain()`},
			{sql: `INSERT INTO kaname.publication_model_revision(revision,model_text,digest,catalog_id) VALUES(1,$1,$2,$3)`, args: []any{[]byte(previous), "sha256:" + oldModelID, id.CatalogID}},
			{sql: `SET CONSTRAINTS publication_revision_closes_authority IMMEDIATE`},
			{sql: `SELECT kaname.authority_protocol_stage_full_v3($1,$2,$3,$4,$5)`, args: []any{previous, bundle.CanonicalCatalog(), oldModelID, id.CatalogID, id.ProjectorVersion}},
			{sql: `SELECT kaname.authority_protocol_activate_full_v3($1,$2,$3)`, args: []any{oldModelID, id.CatalogID, id.ProjectorVersion}},
			{sql: `INSERT INTO kaname.authority_publication_activation(singleton,revision) VALUES(true,1)`},
		}
		for _, stmt := range statements {
			if _, err := tx.Exec(ctx, stmt.sql, stmt.args...); err != nil {
				return err
			}
		}
		return nil
	}))
	runtime := fullStartupRuntimePool(t, ctx, owner)
	old, err := kanamepg.NewCatalogRepo(runtime).LoadActivePublication(ctx)
	require.NoError(t, err, "the historical publication must be fully active before the new startup refuses it")
	require.Equal(t, "sha256:"+oldModelID, old.Digest)
	cfg := config.Config{AuthorityProtocol: config.AuthorityProtocolConfig{Participation: "participant", FullSemantics: true}}
	_, startup, startupErr := prepareFullStartup(ctx, cfg, runtime, logger)
	require.ErrorIs(t, startupErr, granteffect.ErrInvalidBundle)
	require.Nil(t, startup)
	after, err := kanamepg.NewCatalogRepo(runtime).LoadActivePublication(ctx)
	require.NoError(t, err)
	require.Equal(t, old.Revision, after.Revision)
	require.Equal(t, old.Digest, after.Digest)
	require.Equal(t, old.CatalogID, after.CatalogID)
	t.Logf("startup refused prior revision=%d digest=%s catalog=%s: %v", old.Revision, old.Digest, old.CatalogID, startupErr)
}
