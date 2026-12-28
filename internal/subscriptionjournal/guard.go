// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package subscriptionjournal

import (
	"context"
	"errors"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	subscriptionv1 "github.com/PRO-Robotech/corelib/api/corelib/subscription"
	"github.com/PRO-Robotech/corelib/listnarrow"
	"github.com/PRO-Robotech/corelib/pagetoken"
	"github.com/PRO-Robotech/corelib/subscription"

	"github.com/PRO-Robotech/kaname/internal/authzfilter"
	"github.com/PRO-Robotech/kaname/internal/authzsnapshot"
	"github.com/PRO-Robotech/kaname/internal/service"
)

// The journal reader uses a dedicated connection. Its cursor and cached
// visibility are not authority for delivery on a long-running stream.
type DeliveryDecisions interface {
	WithSubscriptionDecisions(context.Context, []service.ResourceRef, func(service.DecisionReader, time.Time, []bool) error) error
	SubscriptionVisible(context.Context, string, subscription.Row) (bool, error)
}

const (
	projectPoll     = 2 * time.Second
	decisionTimeout = 2 * time.Second
)

var ErrPositionGone = errors.New("subscription position requires a fresh snapshot")

func unavailable() error {
	return status.Error(codes.Unavailable, "subscription visibility unavailable")
}

// DeliveryGuard revalidates the caller immediately before delivery.
type DeliveryGuard struct {
	subscriptionv1.InternalSubscriptionServiceServer
	decisions    DeliveryDecisions
	publications *authzsnapshot.Store
	missing      string
}

func GuardDelivery(srv subscriptionv1.InternalSubscriptionServiceServer, d DeliveryDecisions, store *authzsnapshot.Store, gate subscription.ProjectGate) *DeliveryGuard {
	return &DeliveryGuard{srv, d, store, gate.NotFoundFormat}
}

// Each decision gets a new publication. A stream can span multiple
// publications. Never let a successful old request pin the next one.
func (g *DeliveryGuard) check(ctx context.Context, subject, project string, row *subscription.Row) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, decisionTimeout)
	defer cancel()
	var err error
	if g.publications != nil {
		ctx, err = g.publications.Pin(ctx)
		if err != nil {
			return false, unavailable()
		}
	}
	var allowed bool
	if row != nil {
		allowed, err = g.decisions.SubscriptionVisible(ctx, subject, *row)
	} else {
		target := service.ResourceRef{Type: KindProject, ID: project}
		err = g.decisions.WithSubscriptionDecisions(ctx, []service.ResourceRef{target}, func(reader service.DecisionReader, _ time.Time, active []bool) error {
			if len(active) != 1 {
				return unavailable()
			}
			if !active[0] {
				return nil
			}
			visible, e := authzfilter.VisibleSet(ctx, reader, subject, KindProject, []string{project})
			allowed = visible[project]
			return e
		})
	}
	if errors.Is(err, ErrPositionGone) {
		return false, status.Error(codes.OutOfRange, "subscription position unavailable, re-list resources and subscribe again")
	}
	if err != nil || ctx.Err() != nil || (g.publications != nil && g.publications.ConfirmPin(ctx) != nil) {
		return false, unavailable()
	}
	if row == nil && !allowed {
		return false, status.Errorf(codes.NotFound, g.missing, project)
	}
	return allowed, nil
}

type deliveryStream struct {
	subscriptionv1.InternalSubscriptionService_SubscribeServer
	ctx              context.Context
	cancel           context.CancelCauseFunc
	guard            *DeliveryGuard
	subject, project string
	done             chan struct{}
}

func (s *deliveryStream) Context() context.Context { return s.ctx }

func (g *DeliveryGuard) Subscribe(req *subscriptionv1.SubscriptionRequest, stream subscriptionv1.InternalSubscriptionService_SubscribeServer) error {
	subject, err := listnarrow.SubjectFromContext(stream.Context())
	if err != nil {
		return status.Error(codes.PermissionDenied, "subscription requires an authenticated caller")
	}
	if g.decisions == nil {
		return unavailable()
	}
	if project := req.GetProjectId(); project != "" {
		// Keep the owner's validation order and reject a hidden project
		// before resolving its cursor (including an out-of-range one).
		if _, err := Journal().Accept(req); err != nil {
			return err
		}
		if _, err := subscription.AcceptStart(req); err != nil {
			return err
		}
		if _, err := g.check(stream.Context(), subject, project, nil); err != nil {
			return err
		}
	}
	ctx, cancel := context.WithCancelCause(stream.Context())
	s := &deliveryStream{InternalSubscriptionService_SubscribeServer: stream, ctx: ctx, cancel: cancel, guard: g, subject: subject, project: req.GetProjectId()}
	defer func() {
		cancel(nil)
		if s.done != nil {
			<-s.done
		}
	}()
	err = g.InternalSubscriptionServiceServer.Subscribe(req, s)
	if cause := context.Cause(ctx); cause != nil && stream.Context().Err() == nil {
		return cause
	}
	return err
}

// Corelib rechecks project visibility when draining rows. A project
// can be suspended while the journal is quiet. Start this timer only
// once the subscription has a stream slot and has opened.
func (s *deliveryStream) watch() {
	defer close(s.done)
	ticker := time.NewTicker(projectPoll)
	defer ticker.Stop()
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-ticker.C:
			if _, err := s.guard.check(s.ctx, s.subject, s.project, nil); err != nil {
				s.cancel(err)
				return
			}
		}
	}
}

func (s *deliveryStream) Send(m *subscriptionv1.SubscriptionMessage) error {
	if err := context.Cause(s.ctx); err != nil {
		return err
	}
	if m.GetOpened() != nil {
		if s.project != "" {
			if _, err := s.guard.check(s.ctx, s.subject, s.project, nil); err != nil {
				return err
			}
			s.done = make(chan struct{})
			go s.watch()
		}
	} else {
		ev := m.GetEvent()
		pos, ok := pagetoken.DecodeSubscriptionPosition(ev.GetPosition())
		if !ok || pos == nil || pos.Settled <= 0 {
			return unavailable()
		}
		row := subscription.Row{Position: pos.Settled, Kind: ev.GetKind(), ID: ev.GetResourceId(), ProjectID: ev.GetProjectId(), Change: ev.GetChange().String()}
		allowed, err := s.guard.check(s.ctx, s.subject, s.project, &row)
		if err != nil || !allowed {
			return err
		}
	}
	if err := context.Cause(s.ctx); err != nil {
		return err
	}
	return s.InternalSubscriptionService_SubscribeServer.Send(m)
}
