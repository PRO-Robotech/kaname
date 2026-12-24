// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package subscriptionjournal

import (
	"context"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	subscriptionv1 "github.com/PRO-Robotech/corelib/api/corelib/subscription"
	"github.com/PRO-Robotech/corelib/grpcsrv"
	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/corelib/pagetoken"
	"github.com/PRO-Robotech/corelib/principalwire"
	"github.com/PRO-Robotech/corelib/subscription"

	"github.com/PRO-Robotech/kaname/internal/callerorigin"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/edgecredential"
	"github.com/PRO-Robotech/kaname/internal/service"
)

const (
	subscriberID = "usr00000000000000001"
	subscriber   = "user:" + subscriberID
	subscriberA  = "acc00000000000000001"
	subscriberB  = "acc00000000000000002"
	projectA     = "prj00000000000000001"
	projectB     = "prj00000000000000002"
)

type guardDecision struct {
	service.DecisionReader
	revoked        atomic.Bool
	suspended      atomic.Bool
	relationsAsked int
}

func (d *guardDecision) SubscriptionAccountActive(_ context.Context, account domain.AccountID) (bool, error) {
	return account == subscriberA && !d.suspended.Load(), nil
}

func (d *guardDecision) WithAccountDecisions(_ context.Context, targets []service.ResourceRef, read func(service.DecisionReader, time.Time, []bool) error) error {
	if len(targets) != 1 {
		return unavailable()
	}
	return read(d, time.Unix(1, 0), []bool{true})
}

func (d *guardDecision) OperationSession(_ context.Context, user domain.UserID, sid domain.HumanSessionID, _ string) (domain.HumanSessionID, domain.OperationScope, bool, error) {
	if !d.revoked.Load() && user == subscriberID && sid != "" {
		return sid, domain.OperationScope{AccountID: subscriberA}, true, nil
	}
	return "", domain.OperationScope{}, false, nil
}

func (d *guardDecision) TargetScope(target service.ResourceRef) service.TargetScope {
	if target.ID == projectA {
		return service.TargetScope{Kind: service.TargetScopeAccount, AccountID: subscriberA, Active: true}
	}
	return service.TargetScope{Kind: service.TargetScopeAccount, AccountID: subscriberB, Active: true}
}

func (d *guardDecision) BatchCheckWithContext(_ context.Context, _, _ string, objects []string, _ map[string]any) ([]bool, error) {
	d.relationsAsked++
	out := make([]bool, len(objects))
	for i := range out {
		out[i] = true
	}
	return out, nil
}

func (d *guardDecision) SubscriptionVisible(ctx context.Context, subject string, row subscription.Row) (bool, error) {
	login, err := ResolveLogin(ctx, subject, d)
	return err == nil && login.Allows(domain.AccountID(row.ID)), err
}

func subscriptionCaller(ctx context.Context) context.Context {
	principal := operations.Principal{Type: "user", ID: subscriberID}
	return grpcsrv.WithTrustedPrincipal(operations.WithPrincipal(ctx, principal), principal, true)
}

func subscriptionSession(ctx context.Context) context.Context {
	const sid = "hss-00000000000000001"
	ctx = callerorigin.WithSessionID(subscriptionCaller(ctx), sid)
	return metadata.NewIncomingContext(ctx, metadata.Pairs(edgecredential.MetaSessionID, sid))
}

type checkpointSubscription struct {
	subscriptionv1.InternalSubscriptionServiceServer
	got string
}

func (s *checkpointSubscription) Subscribe(req *subscriptionv1.SubscriptionRequest, _ subscriptionv1.InternalSubscriptionService_SubscribeServer) error {
	s.got = req.GetPosition()
	return nil
}

type guardStream struct {
	subscriptionv1.InternalSubscriptionService_SubscribeServer
	ctx context.Context
}

func (s guardStream) Context() context.Context { return s.ctx }

func (s guardStream) Send(*subscriptionv1.SubscriptionMessage) error { return nil }

type quietSubscription struct {
	subscriptionv1.InternalSubscriptionServiceServer
	decision *guardDecision
}

func (s quietSubscription) Subscribe(_ *subscriptionv1.SubscriptionRequest, stream subscriptionv1.InternalSubscriptionService_SubscribeServer) error {
	err := stream.Send(&subscriptionv1.SubscriptionMessage{Message: &subscriptionv1.SubscriptionMessage_Opened{Opened: &subscriptionv1.SubscriptionOpened{}}})
	if err != nil {
		return err
	}
	synctest.Wait()
	s.decision.suspended.Store(true)
	select {
	case <-stream.Context().Done():
		return stream.Context().Err()
	case <-time.After(3 * projectPoll):
		return status.Error(codes.DeadlineExceeded, "quiet stream did not recheck its login")
	}
}

func TestQuietAccountSessionStopsWithoutProjectFilter(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		decision := &guardDecision{}
		guard := GuardDelivery(quietSubscription{decision: decision}, decision, nil, subscription.ProjectGate{})
		req := &subscriptionv1.SubscriptionRequest{Kinds: []string{"account"}, Ids: []string{subscriberA}}
		err := guard.Subscribe(req, guardStream{ctx: subscriptionSession(t.Context())})
		require.Equal(t, codes.PermissionDenied, status.Code(err), "%v", err)
		require.True(t, decision.suspended.Load())
		require.False(t, decision.revoked.Load())
		require.Zero(t, decision.relationsAsked)
	})
}

func TestSubscriptionOpenChecksIssuedScopeAndKeepsCheckpoint(t *testing.T) {
	checkpoint := pagetoken.EncodeSubscriptionPosition(pagetoken.SubscriptionPosition{Settled: 7})
	inner := &checkpointSubscription{}
	decision := &guardDecision{}
	guard := GuardDelivery(inner, decision, nil, subscription.ProjectGate{NotFoundFormat: "Project %s not found"})
	request := &subscriptionv1.SubscriptionRequest{
		ProjectId: projectB,
		Start:     &subscriptionv1.SubscriptionRequest_Position{Position: checkpoint},
	}
	stream := guardStream{ctx: subscriptionSession(t.Context())}
	err := guard.Subscribe(request, stream)
	require.Equal(t, codes.NotFound, status.Code(err))
	require.Empty(t, inner.got)
	require.Zero(t, decision.relationsAsked)

	request.ProjectId = projectA
	require.NoError(t, guard.Subscribe(request, stream))
	require.Equal(t, checkpoint, inner.got)
	require.Positive(t, decision.relationsAsked)

	inner.got = ""
	request.ProjectId = ""
	// A malformed or partial reference must be refused even on a quiet
	// subscription without an explicit project.
	jtiOnly := metadata.NewIncomingContext(subscriptionCaller(t.Context()),
		metadata.Pairs(principalwire.MetaTokenJti, "issuance-only"))
	err = guard.Subscribe(request, guardStream{ctx: jtiOnly})
	require.Equal(t, codes.PermissionDenied, status.Code(err))
	require.Empty(t, inner.got)
}

func TestQuietProjectSubscriptionRechecksItsLogin(t *testing.T) {
	decision := &guardDecision{}
	guard := GuardDelivery(nil, decision, nil, subscription.ProjectGate{NotFoundFormat: "Project %s not found"})
	ctx := edgecredential.From(subscriptionSession(t.Context()))
	allowed, err := guard.check(ctx, subscriber, projectA, nil)
	require.NoError(t, err)
	require.True(t, allowed)
	decision.revoked.Store(true)

	ctx, cancel := context.WithCancelCause(ctx)
	stream := &deliveryStream{ctx: ctx, cancel: cancel, guard: guard, subject: subscriber, project: projectA, done: make(chan struct{})}
	go stream.watch()
	t.Cleanup(func() {
		cancel(nil)
		<-stream.done
	})
	select {
	case <-ctx.Done():
		require.Equal(t, codes.PermissionDenied, status.Code(context.Cause(ctx)))
	case <-time.After(3 * projectPoll):
		t.Fatal("quiet project subscription did not recheck its revoked login")
	}
}
