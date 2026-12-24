// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"log/slog"
	"net"
	"net/url"
	"strconv"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"

	subscriptionv1 "github.com/PRO-Robotech/corelib/api/corelib/subscription"
	"github.com/PRO-Robotech/corelib/operations"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/config"
)

type suspensionSubscriber struct {
	grpc.ServerStream
	ctx context.Context
}

func (s suspensionSubscriber) Context() context.Context { return s.ctx }

// Use the restricted runtime login for both the standalone journal
// connection and the primary pool. Replay the two actual creation events.
func suspensionSubscriptions(t *testing.T, runtime *pgxpool.Pool, svcs *services, owner, a, b, project string) func(codes.Code) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 55*time.Second)
	t.Cleanup(cancel)
	pg := runtime.Config().ConnConfig
	addr := url.URL{Scheme: "postgres", User: url.UserPassword(pg.User, pg.Password), Path: "/" + pg.Database, RawQuery: url.Values{"host": {pg.Host}, "port": {strconv.Itoa(int(pg.Port))}}.Encode()}
	var cfg config.Config
	cfg.Repository.Postgres.URL = addr.String()
	cfg.APIServer.Subscription.MaxStreams = 6
	cfg.APIServer.Subscription.IdlePoll = 50 * time.Millisecond
	cfg.APIServer.Subscription.StreamBudget = time.Minute
	srv, err := buildSubscriptionServer(cfg, runtime, svcs.subscriptionDoor, svcs.accountDecisions, svcs.subscriptionPublication, slog.Default())
	require.NoError(t, err)
	require.NotNil(t, srv)
	st, ct := secondLockTLS(t, acrTestGatewaySAN)
	server := grpc.NewServer(grpc.Creds(credentials.NewTLS(st)), grpc.StreamInterceptor(func(srv any, ss grpc.ServerStream, _ *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
		return handler(srv, suspensionSubscriber{ss, operations.WithPrincipal(ss.Context(), operations.Principal{Type: "user", ID: owner})})
	}))
	subscriptionv1.RegisterInternalSubscriptionServiceServer(server, srv)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(server.Stop)
	conn, err := grpc.NewClient(listener.Addr().String(), grpc.WithTransportCredentials(credentials.NewTLS(ct)))
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	client := subscriptionv1.NewInternalSubscriptionServiceClient(conn)
	open := func(ctx context.Context, req *subscriptionv1.SubscriptionRequest) (subscriptionv1.InternalSubscriptionService_SubscribeClient, string) {
		t.Helper()
		stream, e := client.Subscribe(ctx, req)
		require.NoError(t, e)
		first, e := stream.Recv()
		require.NoError(t, e)
		require.NotNil(t, first.GetOpened())
		return stream, first.GetOpened().GetPosition()
	}
	idleCtx, stopIdle := context.WithTimeout(ctx, 10*time.Second)
	t.Cleanup(stopIdle)
	one := &subscriptionv1.SubscriptionRequest{ProjectId: project}
	idle, _ := open(idleCtx, one)
	both := &subscriptionv1.SubscriptionRequest{Kinds: []string{"account"}, Ids: []string{a, b}, Start: &subscriptionv1.SubscriptionRequest_Anchor{Anchor: subscriptionv1.SubscriptionAnchor_BEGINNING}}
	mixed, cursor := open(ctx, both)
	expect := func(stream subscriptionv1.InternalSubscriptionService_SubscribeClient, id string) {
		t.Helper()
		msg, e := stream.Recv()
		require.NoError(t, e)
		require.Equal(t, id, msg.GetEvent().GetResourceId())
		require.NotEmpty(t, msg.GetEvent().GetPosition())
	}
	expect(mixed, a)
	expect(mixed, b)
	idleChecked := false
	return func(want codes.Code) {
		t.Helper()
		retryCtx, stop := context.WithTimeout(ctx, 10*time.Second)
		defer stop()
		resume := &subscriptionv1.SubscriptionRequest{Kinds: both.Kinds, Ids: both.Ids, Start: &subscriptionv1.SubscriptionRequest_Position{Position: cursor}}
		if want == codes.Unavailable {
			retry, e := client.Subscribe(retryCtx, resume)
			require.NoError(t, e)
			msg, e := retry.Recv()
			require.Nil(t, msg)
			require.Equal(t, codes.Unavailable, status.Code(e), "%v", e)
			return
		}
		retry, position := open(retryCtx, resume)
		require.Equal(t, cursor, position)
		switch want {
		case codes.NotFound:
			expect(retry, b)
			if !idleChecked {
				_, e := idle.Recv()
				require.Equal(t, codes.NotFound, status.Code(e), "%v", e)
				idleChecked = true
			}
			refused, e := client.Subscribe(retryCtx, one)
			require.NoError(t, e)
			_, e = refused.Recv()
			require.Equal(t, codes.NotFound, status.Code(e), "%v", e)
		case codes.OK:
			expect(retry, a)
			expect(retry, b)
			open(retryCtx, one)
		default:
			t.Fatalf("unexpected stream status %v", want)
		}
	}
}
