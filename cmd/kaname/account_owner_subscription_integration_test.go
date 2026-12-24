// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"net"
	"net/url"
	"strconv"
	"testing"
	"time"

	subscriptionv1 "github.com/PRO-Robotech/corelib/api/corelib/subscription"
	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/corelib/pagetoken"
	"github.com/PRO-Robotech/corelib/principalwire"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/humansession"
	"github.com/PRO-Robotech/kaname/internal/assurance"
	"github.com/PRO-Robotech/kaname/internal/authzcascade"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/personmarks"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

func TestAccountOwnerProjectSubscriptionKeepsLoginScope(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	_, owner, _, logger := bootRolesOnLiveBase(t)
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	person, accountA := fullStartupSeedPerson(t, ctx, owner, "subscription owner")
	neighbor, accountB := fullStartupSeedPerson(t, ctx, owner, "subscription neighbor")
	projectA, projectB := ids.NewID(domain.PrefixProject), ids.NewID(domain.PrefixProject)
	fixture, err := owner.Begin(ctx)
	require.NoError(t, err)
	defer func() { _ = fixture.Rollback(ctx) }()
	_, err = fixture.Exec(ctx, `INSERT INTO kaname.projects(id,account_id,name)
 VALUES($1,$2,'subscription-a'),($3,$4,'subscription-b')`, projectA, accountA, projectB, accountB)
	require.NoError(t, err)
	_, err = fixture.Exec(ctx, `INSERT INTO kaname.memberships(id,user_id,account_id,state,invited_by)
 VALUES(kaname.membership_mirror_id($1,$2),$1,$2,'ACTIVE',$3)`, person, accountB, neighbor)
	require.NoError(t, err)
	// Ownership of A is established by its account row. The explicit project
	// grant is for B and can be exercised through the B session of this person.
	_, err = fixture.Exec(ctx, `INSERT INTO kaname.relation_fact(object_type,object_id,relation,subject)
 VALUES('project',$1,'v_get',$2)`, projectB, "user:"+person)
	require.NoError(t, err)
	require.NoError(t, fixture.Commit(ctx))
	var explicitA bool
	require.NoError(t, owner.QueryRow(ctx, `SELECT EXISTS (SELECT FROM kaname.relation_fact
 WHERE object_type='project' AND object_id=$1 AND subject=$2)`, projectA, "user:"+person).Scan(&explicitA))
	require.False(t, explicitA)

	store := kanamepg.NewHumanSessionRepo(owner)
	issue := func(account string) (context.Context, domain.SessionBearer) {
		t.Helper()
		writer, err := store.Writer(ctx)
		require.NoError(t, err)
		defer func() { _ = writer.Rollback(ctx) }()
		session, bearer, err := humansession.IssueSession(ctx, writer, humansession.IssueInput{
			User:               domain.User{ID: domain.UserID(person), AccountID: domain.AccountID(accountA)},
			OperationAccountID: domain.AccountID(account),
			Presented:          []assurance.Presentation{assurance.PasswordPresented()},
			At:                 time.Now().UTC(),
			TTL:                time.Hour,
		})
		require.NoError(t, err)
		require.NoError(t, writer.Commit(ctx))
		return metadata.AppendToOutgoingContext(ctx, principalwire.MetaPrincipalType, "user",
			principalwire.MetaPrincipalID, person, principalwire.MetaTokenSessionID, string(session.ID)), bearer
	}
	loginA, bearerA := issue(accountA)
	loginB, _ := issue(accountB)

	model, _ := fullStartupTestBundle(t, ctx, owner)
	runtime := fullStartupRuntimePool(t, ctx, owner)
	marks := personmarks.New(runtime)
	gates := authzcascade.WrapAdmitted(relverdict.NewPreparedAsker(runtime, model.plans), marks)
	decisions := kanamepg.NewPrimaryAccountDecisions(runtime, model.plans)
	cfg := fwdCfg(acrTestGatewaySAN)
	pg := runtime.Config().ConnConfig
	addr := url.URL{Scheme: "postgres", User: url.UserPassword(pg.User, pg.Password), Path: "/" + pg.Database,
		RawQuery: url.Values{"host": {pg.Host}, "port": {strconv.Itoa(int(pg.Port))}}.Encode()}
	cfg.Repository.Postgres.URL = addr.String()
	cfg.APIServer.Subscription.MaxStreams = 6
	cfg.APIServer.Subscription.IdlePoll = 50 * time.Millisecond
	cfg.APIServer.Subscription.StreamBudget = time.Minute
	service, err := buildSubscriptionServer(cfg, runtime, gates, decisions, nil, logger)
	require.NoError(t, err)
	require.NotNil(t, service)
	serverTLS, clientTLS := secondLockTLS(t, acrTestGatewaySAN)
	policy := authzguard.NewCallerPolicy(true, authzguard.GatewayFrontedInternalRPCs()).WithModuleRoster(testModuleRoster())
	chain := append(identityStream(cfg), policy.Stream(), authzguard.NewAddressGate(marks).Stream())
	server := grpc.NewServer(grpc.Creds(credentials.NewTLS(serverTLS)), grpc.ChainStreamInterceptor(chain...))
	subscriptionv1.RegisterInternalSubscriptionServiceServer(server, service)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(server.Stop)
	conn, err := grpc.NewClient(listener.Addr().String(), grpc.WithTransportCredentials(credentials.NewTLS(clientTLS)))
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	client := subscriptionv1.NewInternalSubscriptionServiceClient(conn)
	request := func(project string, projects ...string) *subscriptionv1.SubscriptionRequest {
		return &subscriptionv1.SubscriptionRequest{ProjectId: project, Kinds: []string{"project"}, Ids: projects,
			Start: &subscriptionv1.SubscriptionRequest_Anchor{Anchor: subscriptionv1.SubscriptionAnchor_CURRENT_END}}
	}
	open := func(login context.Context, req *subscriptionv1.SubscriptionRequest) subscriptionv1.InternalSubscriptionService_SubscribeClient {
		t.Helper()
		stream, err := client.Subscribe(login, req)
		require.NoError(t, err)
		message, err := stream.Recv()
		require.NoError(t, err)
		require.NotNil(t, message.GetOpened())
		require.NotEmpty(t, message.GetOpened().GetPosition())
		return stream
	}
	expectClose := func(stream subscriptionv1.InternalSubscriptionService_SubscribeClient, want codes.Code) {
		t.Helper()
		message, err := stream.Recv()
		require.Nil(t, message)
		require.Equal(t, want, status.Code(err), "%v", err)
	}
	expectEvent := func(stream subscriptionv1.InternalSubscriptionService_SubscribeClient, id string, sequence int64) {
		t.Helper()
		message, err := stream.Recv()
		require.NoError(t, err)
		event := message.GetEvent()
		require.NotNil(t, event)
		require.Equal(t, "project", event.GetKind())
		require.Equal(t, id, event.GetResourceId())
		require.Equal(t, id, event.GetProjectId())
		require.Equal(t, subscriptionv1.SubscriptionEvent_UPDATED, event.GetChange())
		position, ok := pagetoken.DecodeSubscriptionPosition(event.GetPosition())
		require.True(t, ok)
		require.NotNil(t, position)
		require.Equal(t, sequence, position.Settled)
	}

	streamA := open(loginA, request(projectA, projectA))
	streamB := open(loginB, request(projectB, projectB))
	combinedA := open(loginA, request("", projectA, projectB))
	hidden, err := client.Subscribe(loginA, request(projectB, projectB))
	require.NoError(t, err)
	expectClose(hidden, codes.NotFound)

	// Put the B event first. The combined A stream must advance past it to
	// deliver the following live A event.
	before := updateAccountOwnerSubscriptionProjects(t, ctx, owner, "before logout", projectB, projectA)
	require.Less(t, before[projectB], before[projectA])
	expectEvent(streamB, projectB, before[projectB])
	expectEvent(streamA, projectA, before[projectA])
	expectEvent(combinedA, projectA, before[projectA])

	logout, err := humansession.NewLogoutUseCase(store, nil, nil, logger)
	require.NoError(t, err)
	ended, err := logout.Execute(ctx, bearerA)
	require.NoError(t, err)
	require.True(t, ended)
	after := updateAccountOwnerSubscriptionProjects(t, ctx, owner, "after logout", projectA, projectB)
	expectClose(streamA, codes.PermissionDenied)
	expectClose(combinedA, codes.PermissionDenied)
	expectEvent(streamB, projectB, after[projectB])
}

func updateAccountOwnerSubscriptionProjects(t *testing.T, ctx context.Context, pool *pgxpool.Pool, description string, projects ...string) map[string]int64 {
	t.Helper()
	tx, err := pool.Begin(ctx)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback(ctx) }()
	positions := make(map[string]int64, len(projects))
	for _, id := range projects {
		tag, err := tx.Exec(ctx, `UPDATE kaname.projects SET description=$2 WHERE id=$1`, id, description)
		require.NoError(t, err)
		require.EqualValues(t, 1, tag.RowsAffected())
		var sequence int64
		require.NoError(t, tx.QueryRow(ctx, `SELECT sequence_no FROM kaname.resource_journal
 WHERE resource_kind='project' AND resource_id=$1 AND event_type='UPDATED' ORDER BY sequence_no DESC LIMIT 1`, id).Scan(&sequence))
		positions[id] = sequence
	}
	require.NoError(t, tx.Commit(ctx))
	return positions
}
