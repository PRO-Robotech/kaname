// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"encoding/json"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/grpcsrv"
	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/corelib/principalwire"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/account"
	authorizeapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/authorize"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/humansession"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/config"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/authzcascade"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/authzsnapshot"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/edgecredential"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/observability/metrics"
	"github.com/PRO-Robotech/kaname/internal/presentedcred"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/personmarks"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	"github.com/PRO-Robotech/kaname/internal/service"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	gateway "github.com/grpc-ecosystem/grpc-gateway/v2/runtime"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

func TestAccountSuspensionStartup(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	for _, mode := range []string{"staged", "full", "published"} {
		t.Run(mode, func(t *testing.T) {
			base, db, _, logger := bootRolesOnLiveBase(t)
			ctx := base
			owner, id := fullStartupSeedPerson(t, ctx, db, "suspension")
			actor, neighbor := fullStartupSeedPerson(t, ctx, db, "suspension operator")
			fixture, e := db.Begin(ctx)
			require.NoError(t, e)
			defer func() { _ = fixture.Rollback(ctx) }()
			_, created, e := kanamepg.NewClusterAdminGrantWriter(db).Grant(ctx, fixture, domain.GrantSubjectTypeUser, domain.SubjectID(actor), actor)
			require.NoError(t, e)
			require.True(t, created)
			require.NoError(t, kanamepg.NewFGAOutboxEmitter().EmitWriteTx(ctx, fixture, []service.RelationTuple{
				{User: "user:" + actor, Relation: "system_admin", Object: "cluster:" + domain.ClusterSingletonID},
				{User: "cluster:" + domain.ClusterSingletonID, Relation: "cluster", Object: "account:" + id},
				{User: "cluster:" + domain.ClusterSingletonID, Relation: "cluster", Object: "account:" + neighbor},
			}))
			_, e = fixture.Exec(ctx, `INSERT INTO kaname.user_login_methods(user_id,kind,verifier,state) VALUES($1,'totp','material','active')`, actor)
			require.NoError(t, e)
			require.NoError(t, fixture.Commit(ctx))
			model, bundle := fullStartupTestBundle(t, ctx, db)
			privileged := kanamepg.New(db, nil)
			if mode == "published" {
				t.Setenv(catalogSnapshotRefreshKnob, "30000")
				_, e = privileged.BootstrapCatalogPublication(ctx, bundle, nil)
				require.NoError(t, e)
			}
			runtime := fullStartupRuntimePool(t, ctx, db)
			repo := kanamepg.New(runtime, nil)
			var profile *fullStartupProfile
			var pin grpc.UnaryServerInterceptor
			switch mode {
			case "published":
				cfg := config.Config{AuthorityProtocol: config.AuthorityProtocolConfig{Participation: "participant", FullSemantics: true}}
				ctx, profile, e = prepareFullStartup(ctx, cfg, runtime, slog.Default())
				require.NoError(t, e)
				require.NotNil(t, profile.publication)
				repo, model = profile.primary, profile.model
				pin, e = authorizeapp.PublicationUnary(profile.publication.store)
				require.NoError(t, e)
			case "full":
				require.NoError(t, privileged.StageFullAuthorityBundle(ctx, bundle))
				require.NoError(t, privileged.ActivateFullAuthorityBundle(ctx, bundle))
				contract, e := kanamepg.NewFullWriterContract(ctx, repo, bundle)
				require.NoError(t, e)
				repo, e = repo.WithFullWriterContract(contract)
				require.NoError(t, e)
				ctx = contract.Context(ctx)
				profile = &fullStartupProfile{bundle: bundle, primary: repo, contract: contract}
			case "staged":
				require.NoError(t, privileged.PrepareAuthorityBundle(ctx, bundle))
				require.NoError(t, privileged.ActivateAuthorityBundle(ctx, bundle))
			}
			ops, err := kanamepg.NewOperationRepo(runtime, shared.NewTerminalRefusalRepo(operations.NewRepo(runtime, "kaname")))
			require.NoError(t, err)
			decisions := kanamepg.NewPrimaryAccountDecisions(runtime, model.plans)
			gates := authzcascade.WrapAdmitted(relverdict.NewPreparedAsker(runtime, model.plans), personmarks.New(runtime))
			getAccount := account.NewGetAccountUseCase(decisions.PublicViews(repo)).WithRelationStore(gates)
			svcs := &services{accountHandler: account.NewHandler(nil, nil, nil, getAccount, nil), ownGates: gates}
			require.Error(t, svcs.wireAccountSuspension(ctx, repo, ops, nil, nil))
			require.NoError(t, svcs.wireAccountSuspension(ctx, repo, ops, profile, bundle))
			req := &iamv1.GetAccountSuspensionStatusRequest{AccountId: id}
			_, err = svcs.accountHandler.GetSuspensionStatus(ctx, req)
			require.Equal(t, codes.PermissionDenied, status.Code(err))
			// Go through the trusted forwarder extraction. A caller-supplied user
			// field or a standing credential cannot substitute for this session.
			now := time.Now().UTC().Add(-time.Minute)
			session := domain.HumanSession{ID: "hss-00000000000000084", UserID: domain.UserID(owner),
				AuthenticatedAt: now, LastPresentedAt: now, ExpiresAt: now.Add(time.Hour), AssuranceLevel: "1",
				PresentedMethods: []string{"password"}, OperationScope: domain.OperationScope{Global: true}}
			bearer, e := domain.NewSessionBearer()
			require.NoError(t, e)
			writer, e := kanamepg.NewHumanSessionRepo(db).Writer(ctx)
			require.NoError(t, e)
			defer func() { _ = writer.Rollback(ctx) }()
			require.NoError(t, writer.InsertSession(ctx, session, bearer.Digest()))
			require.NoError(t, writer.RememberFirstAuthentication(ctx, session.UserID, now))
			require.NoError(t, writer.Commit(ctx))
			client := accountSuspensionClient(t, ctx, runtime, svcs, ops, decisions, pin)
			call := func(person string, sid domain.HumanSessionID, acr string) context.Context {
				return metadata.NewOutgoingContext(ctx, metadata.Pairs(principalwire.MetaPrincipalType, "user", principalwire.MetaPrincipalID, person, edgecredential.MetaSessionID, string(sid), principalwire.MetaTokenACR, acr))
			}
			ownerCtx := call(owner, session.ID, "1")
			state, e := client.GetSuspensionStatus(ownerCtx, req)
			require.NoError(t, e)
			require.Equal(t, id, state.GetAccountId())
			require.False(t, state.GetSuspended())
			require.Zero(t, state.GetRevision())
			require.Nil(t, state.GetChangedAt())

			// A trusted forwarder's assurance value alone cannot replace a
			// successful TOTP verification recorded in this very session.
			command := &iamv1.SuspendAccountRequest{AccountId: id, Reason: iamv1.SuspendAccountRequest_REASON_ABUSE, IdempotencyKey: "suspend-startup"}
			operator := session
			operator.ID, operator.UserID = "hss-00000000000000085", domain.UserID(actor)
			raw, e := domain.NewSessionBearer()
			require.NoError(t, e)
			operatorWriter, e := kanamepg.NewHumanSessionRepo(db).Writer(ctx)
			require.NoError(t, e)
			defer func() { _ = operatorWriter.Rollback(ctx) }()
			require.NoError(t, operatorWriter.InsertSession(ctx, operator, raw.Digest()))
			require.NoError(t, operatorWriter.RememberFirstAuthentication(ctx, operator.UserID, now))
			require.NoError(t, operatorWriter.Commit(ctx))
			high := call(actor, operator.ID, "2")
			var challenge metadata.MD
			_, e = client.Suspend(call(actor, operator.ID, "1"), command, grpc.Trailer(&challenge))
			require.Equal(t, codes.Unauthenticated, status.Code(e), "%v", e)
			require.NotEmpty(t, challenge.Get(iamerr.StepUpChallengeTrailer))
			_, e = client.Suspend(high, command)
			require.Equal(t, codes.PermissionDenied, status.Code(e), "%v", e)
			step, e := kanamepg.NewHumanSessionRepo(db).Writer(ctx)
			require.NoError(t, e)
			defer func() { _ = step.Rollback(ctx) }()
			fresh, e := domain.NewSessionBearer()
			require.NoError(t, e)
			_, e = step.PresentInSession(ctx, operator.ID, []string{"totp"}, "2", fresh.Digest(), humansession.PresentationTime{At: time.Now().UTC(), TOTP: humansession.ConfirmTOTPStepUp})
			require.NoError(t, e)
			require.NoError(t, step.Commit(ctx))
			get := func(target string, visible bool) {
				t.Helper()
				out, e := client.Get(high, &iamv1.GetAccountRequest{AccountId: target})
				if !visible {
					require.Equal(t, codes.NotFound, status.Code(e), "%v", e)
					require.Nil(t, out)
					return
				}
				require.NoError(t, e)
				require.Equal(t, target, out.GetId())
			}
			get(id, true)
			get(neighbor, true)
			stop, e := client.Suspend(high, command)
			require.NoError(t, e)
			require.NotEmpty(t, stop.GetId())
			require.True(t, stop.GetDone())
			require.Nil(t, stop.GetError())
			require.Nil(t, stop.GetMetadata())
			get(id, false)
			get(neighbor, true)
			for _, reader := range []context.Context{ownerCtx, high} {
				view, e := client.GetSuspensionStatus(reader, req)
				require.NoError(t, e)
				require.True(t, view.GetSuspended())
				require.EqualValues(t, 1, view.GetRevision())
			}
			retry, e := client.Suspend(high, command)
			require.NoError(t, e)
			require.Equal(t, stop.GetId(), retry.GetId())
			rest := suspensionREST(t, high, client, id)
			again := rest(":suspend", `{"reason":"REASON_ABUSE","idempotencyKey":"suspend-startup"}`, http.StatusOK)
			require.Equal(t, stop.GetId(), again["id"])
			require.Nil(t, again["metadata"])
			require.Equal(t, float64(codes.NotFound), rest("", "", http.StatusNotFound)["code"])
			current := rest("/suspensionStatus", "", http.StatusOK)
			require.Equal(t, id, current["accountId"])
			require.Equal(t, true, current["suspended"])
			require.Equal(t, "1", current["revision"])
			require.NotContains(t, current, "ownerUserId")
			if mode == "published" {
				// A second replica publishes while the original listener still
				// holds the previous model. The first must confirm a new pin
				// before serving B again. Refresh must never reopen A.
				before, e := profile.publication.store.Pin(ctx)
				require.NoError(t, e)
				publisher := startPublicationReplica(t, base, db, logger, actor, owner)
				result := publishReplicaDocument(t, publicationReplicaContext(base, actor), publisher, replicaPublicationDocument)
				require.Equal(t, profile.publication.snapshot.Revision+1, result.GetModelRevision())
				activateReplicaPublication(t, base, privileged, result.GetModelRevision())
				_, e = client.Get(high, &iamv1.GetAccountRequest{AccountId: neighbor})
				require.Equal(t, codes.Unavailable, status.Code(e), "%v", e)
				require.NoError(t, profile.publication.store.Refresh(base))
				_, _, e = profile.publication.writers.accountAccessPolicy(before)
				require.ErrorIs(t, e, authzsnapshot.ErrUnconfirmed)
				get(id, false)
				get(neighbor, true)
				require.Equal(t, "1", rest("/suspensionStatus", "", http.StatusOK)["revision"])
			}
			restore, e := client.Resume(high, &iamv1.ResumeAccountRequest{AccountId: id, Reason: iamv1.ResumeAccountRequest_REASON_ABUSE_RESOLVED, ExpectedRevision: 1, IdempotencyKey: "resume-startup"})
			require.NoError(t, e)
			require.True(t, restore.GetDone())
			require.Nil(t, restore.GetError())
			require.NotEqual(t, stop.GetId(), restore.GetId())
			resumed := rest(":resume", `{"reason":"REASON_ABUSE_RESOLVED","idempotencyKey":"resume-startup","expectedRevision":"1"}`, http.StatusOK)
			require.Equal(t, restore.GetId(), resumed["id"])
			require.Equal(t, "2", rest("/suspensionStatus", "", http.StatusOK)["revision"])
			require.Equal(t, id, rest("", "", http.StatusOK)["id"])
			get(id, true)
			get(neighbor, true)
		})
	}
}

// Exercise the generated REST bindings with the same trusted test peer.
// Both transports must return the same receipts for the same commands.
func suspensionREST(t *testing.T, operator context.Context, client iamv1.AccountServiceClient, id string) func(string, string, int) map[string]any {
	t.Helper()
	caller, ok := metadata.FromOutgoingContext(operator)
	require.True(t, ok)
	mux := gateway.NewServeMux(gateway.WithMetadata(func(context.Context, *http.Request) metadata.MD { return caller.Copy() }))
	require.NoError(t, iamv1.RegisterAccountServiceHandlerClient(operator, mux, client))
	return func(suffix, body string, want int) map[string]any {
		t.Helper()
		method := http.MethodGet
		if body != "" {
			method = http.MethodPost
		}
		req := httptest.NewRequest(method, "/iam/v1/accounts/"+id+suffix, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		reply := httptest.NewRecorder()
		mux.ServeHTTP(reply, req)
		require.Equal(t, want, reply.Code, "%s %s", method, suffix)
		var data map[string]any
		require.NoError(t, json.Unmarshal(reply.Body.Bytes(), &data))
		return data
	}
}

// Use the public listener's real unary chain and a mutually authenticated
// forwarding peer. The embedded catalog, object checks and receipt readers are
// the same ones used by a running server.
func accountSuspensionClient(t *testing.T, ctx context.Context, runtime *pgxpool.Pool, svcs *services, ops *kanamepg.OperationRepo, decisions *kanamepg.PrimaryAccountDecisions, pin grpc.UnaryServerInterceptor) iamv1.AccountServiceClient {
	t.Helper()
	permissions, err := seed.LoadPermissionRegistry(ctx, slog.Default())
	require.NoError(t, err)
	policy := authzguard.NewPublicCallerPolicy(true, authzguard.PublicPeerCallableRPCs(), permissions, presentedcred.Presented).WithModuleRoster(testModuleRoster())
	door, err := authzguard.NewOwnDoor(authzguard.OwnDoorOptions{SelfCheck: svcs.ownGates, ObjectDecisions: decisions, PositiveTTL: time.Hour})
	require.NoError(t, err)
	latency, err := grpcsrv.NewServerLatency(metrics.NewRegistry().Registerer())
	require.NoError(t, err)
	chain, _, err := publicListenerChain(fwdCfg(acrTestGatewaySAN), slog.Default(), latency, permissions, nil, policy, authzguard.NewAddressGate(personmarks.New(runtime)), door, pin, ops.PublicReads())
	require.NoError(t, err)
	serverTLS, clientTLS := secondLockTLS(t, acrTestGatewaySAN)
	server := grpc.NewServer(grpc.Creds(credentials.NewTLS(serverTLS)), grpc.ChainUnaryInterceptor(chain...))
	iamv1.RegisterAccountServiceServer(server, svcs.accountHandler)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(server.Stop)
	conn, err := grpc.NewClient(listener.Addr().String(), grpc.WithTransportCredentials(credentials.NewTLS(clientTLS)))
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	return iamv1.NewAccountServiceClient(conn)
}

func TestAccountSuspensionPublishedPolicyRequiresPin(t *testing.T) {
	_, writers, err := (&publishedWriterGenerations{}).accountAccessPolicy(context.Background())
	require.ErrorIs(t, err, authzsnapshot.ErrUnconfirmed)
	require.Nil(t, writers)
}
