// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package maildelivery

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"

	"github.com/PRO-Robotech/corelib/outbox/drainer"
	"github.com/PRO-Robotech/kaname/internal/clients"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/invite_mail_outbox"
)

type Config struct {
	MaxAttempts  int
	ApplyTimeout time.Duration
	PollInterval time.Duration
}

type Worker struct {
	queue  *invite_mail_outbox.DeliveryQueue
	domain string
	apply  drainer.Applier[clients.MailEvent]
	config Config
	logger *slog.Logger
}

func New(queue *invite_mail_outbox.DeliveryQueue, domain string, apply drainer.Applier[clients.MailEvent], cfg Config, logger *slog.Logger) *Worker {
	return &Worker{queue: queue, domain: domain, apply: apply, config: cfg, logger: logger}
}

// A second sender lets an independent recipient progress even with one pod
// and one database connection. Each sender uses the pool only for claim and CAS.
func (w *Worker) Run(ctx context.Context) error {
	var senders sync.WaitGroup
	for range 2 {
		senders.Go(func() { w.poll(ctx) })
	}
	senders.Wait()
	return nil
}

func (w *Worker) poll(ctx context.Context) {
	tick := time.NewTicker(w.config.PollInterval)
	defer tick.Stop()
	for ctx.Err() == nil {
		moved, contended := w.deliverOne(ctx)
		if moved {
			continue
		}
		wake := tick.C
		if contended {
			wake = time.After(claimContentionDelay)
		}
		select {
		case <-ctx.Done():
			return
		case <-wake:
		}
	}
}

const (
	databaseTimeout      = 2 * time.Second
	claimContentionDelay = 25 * time.Millisecond
	redriveDelay         = 5 * time.Minute
)

// DeliverOne attempts one ready intent. The timeout starts before claim to
// keep a delayed worker's SMTP deadline strictly inside its database lease.
func (w *Worker) DeliverOne(ctx context.Context) bool {
	moved, _ := w.deliverOne(ctx)
	return moved
}

func (w *Worker) deliverOne(ctx context.Context) (moved, contended bool) {
	start := time.Now()
	claimCtx, stopClaim := context.WithTimeout(ctx, databaseTimeout)
	claim, err := w.queue.Claim(claimCtx, w.config.ApplyTimeout+2*databaseTimeout, w.domain)
	stopClaim()
	if errors.Is(err, invite_mail_outbox.ErrDeliveryClaimContended) {
		return false, true
	}
	if err != nil {
		if ctx.Err() == nil {
			w.logger.WarnContext(ctx, "invite mail claim failed", slog.Any("err", err))
		}
		return false, false
	}
	if claim == nil {
		return false, false
	}

	applyCtx, stopApply := context.WithDeadline(ctx, start.Add(w.config.ApplyTimeout))
	outcome, delay := w.applyClaim(applyCtx, *claim)
	stopApply()
	ackCtx, stopAck := context.WithTimeout(context.WithoutCancel(ctx), databaseTimeout)
	defer stopAck()
	if err := w.queue.Finish(ackCtx, *claim, outcome, delay); err != nil {
		w.logger.WarnContext(ackCtx, "invite mail outcome could not be recorded", slog.Int64("id", claim.ID), slog.Any("err", err))
		return false, false
	}
	if outcome == invite_mail_outbox.DeliveryObsolete {
		w.logger.InfoContext(ackCtx, "recovery mail skipped because its code is no longer usable", slog.Int64("id", claim.ID))
	} else if outcome == invite_mail_outbox.DeliveryPoisoned || outcome == invite_mail_outbox.DeliveryInvalid {
		w.logger.WarnContext(ackCtx, "invite mail delivery deferred", slog.Int64("id", claim.ID),
			slog.Int("attempt", claim.Attempts), slog.Duration("retry_after", delay), slog.Bool("terminal", outcome == invite_mail_outbox.DeliveryInvalid))
	}
	return true, false
}

func (w *Worker) applyClaim(ctx context.Context, claim invite_mail_outbox.DeliveryClaim) (invite_mail_outbox.DeliveryOutcome, time.Duration) {
	event, err := clients.DecodeMailEvent(claim.Payload)
	if err != nil {
		return invite_mail_outbox.DeliveryInvalid, 0
	}
	if claim.RecoveryCodeUsed {
		return invite_mail_outbox.DeliveryObsolete, 0
	}
	if event.CodeExpiresAt.IsZero() {
		event.CodeExpiresAt = claim.LegacyDeadline
	}
	event.Delivery = &clients.MailDeliveryStamp{
		Key: claim.MessageKey, Domain: claim.MessageDomain, Date: claim.MessageDate,
		DatabaseTime: claim.DatabaseTime, ClockSampleStart: claim.ClockSampleStart,
	}
	if err = ctx.Err(); err == nil {
		err = w.apply(ctx, claim.EventType, event)
	}
	switch {
	case err == nil:
		return invite_mail_outbox.DeliveryAccepted, 0
	case errors.Is(err, clients.ErrRecoveryMailExpired):
		return invite_mail_outbox.DeliveryObsolete, 0
	case errors.Is(err, clients.ErrMailMisconfigured):
		return invite_mail_outbox.DeliveryPoisoned, redriveDelay
	case errors.Is(err, drainer.ErrPermanent):
		return invite_mail_outbox.DeliveryInvalid, 0
	case claim.Attempts >= w.config.MaxAttempts:
		return invite_mail_outbox.DeliveryPoisoned, redriveDelay
	default:
		return invite_mail_outbox.DeliveryRetry, min(30*time.Second, time.Second<<min(5, claim.Attempts-1))
	}
}
