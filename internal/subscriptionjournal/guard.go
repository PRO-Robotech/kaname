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
	"github.com/PRO-Robotech/kaname/internal/callerorigin"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/edgecredential"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/service"
)

// The journal reader uses a dedicated connection. Its cursor and cached
// visibility are not authority for delivery on a long-running stream.
type DeliveryDecisions interface {
	service.AccountDecisions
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
		if project != "" && row.ProjectID != project {
			return false, nil
		}
		allowed, err = g.decisions.SubscriptionVisible(ctx, subject, *row)
	} else {
		target := service.ResourceRef{Type: KindProject, ID: project}
		if project == "" {
			// A subscription without a project still needs a primary
			// snapshot to verify its login before opening the journal.
			target = service.ResourceRef{Type: "cluster", ID: domain.ClusterSingletonID}
		}
		err = g.decisions.WithAccountDecisions(ctx, []service.ResourceRef{target}, func(reader service.DecisionReader, _ time.Time, active []bool) error {
			if len(active) != 1 {
				return unavailable()
			}
			login, e := ResolveLogin(ctx, subject, reader)
			if e != nil {
				return e
			}
			if project == "" {
				allowed = true
				return nil
			}
			scope := reader.TargetScope(target)
			if !active[0] || !scope.Active || scope.Kind != service.TargetScopeAccount || !login.Allows(scope.AccountID) {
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
	if errors.Is(err, iamerr.ErrPermissionDenied) {
		return false, status.Error(codes.PermissionDenied, "subscription requires an authenticated caller")
	}
	if err != nil || ctx.Err() != nil || (g.publications != nil && g.publications.ConfirmPin(ctx) != nil) {
		return false, unavailable()
	}
	if row == nil && !allowed {
		if project == "" {
			return false, unavailable()
		}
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
	ctx := edgecredential.From(stream.Context())
	subject, err := listnarrow.SubjectFromContext(ctx)
	if err != nil {
		return status.Error(codes.PermissionDenied, "subscription requires an authenticated caller")
	}
	if g.decisions == nil {
		return unavailable()
	}
	// Keep the owner's validation order and reject a hidden project
	// before resolving its journal checkpoint, even if it is out of range.
	if _, err := Journal().Accept(req); err != nil {
		return err
	}
	if _, err := subscription.AcceptStart(req); err != nil {
		return err
	}
	project := req.GetProjectId()
	if _, err := g.check(ctx, subject, project, nil); err != nil {
		return err
	}
	ctx, cancel := context.WithCancelCause(ctx)
	s := &deliveryStream{InternalSubscriptionService_SubscribeServer: stream, ctx: ctx, cancel: cancel, guard: g, subject: subject, project: project}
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
	// The narrower reports a failed batch to the journal as Unavailable.
	// A logout can reach that batch before the watcher or the final Send.
	// Only a fresh primary decision can classify it as a terminal denial.
	if status.Code(err) == codes.Unavailable && ctx.Err() == nil {
		if _, current := g.check(ctx, subject, project, nil); status.Code(current) == codes.PermissionDenied {
			return current
		}
	}
	return err
}

// The session or the project can stop being admissible even when the
// journal is quiet. Start polling only after the stream has a slot.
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
		if _, err := s.guard.check(s.ctx, s.subject, s.project, nil); err != nil {
			return err
		}
		if _, session := callerorigin.SessionIDFrom(s.ctx); s.project != "" || session {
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
