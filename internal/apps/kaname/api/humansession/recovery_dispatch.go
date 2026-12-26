// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package humansession

import (
	"context"
	"errors"
	"time"

	"github.com/PRO-Robotech/corelib/ids"

	"github.com/PRO-Robotech/kaname/internal/domain"
)

// A recovery request is acknowledged only after its asynchronous work is
// durable. The queue stores neither a code nor a clear-text address. A
// request without an eligible target follows the same write path and can
// never turn into an issuance if someone registers that address later.
type RecoveryQueue interface {
	PublishRecovery(context.Context, string, RecoveryTarget, time.Duration) error
	ConsumeRecovery(context.Context, RecoveryIssue) (bool, RecoveryRequestOutcome, error)
}

// ErrRecoveryDispatchExpired means the request expired before the atomic
// publication of its code and mail. No replacement may be made on retry.
var ErrRecoveryDispatchExpired = errors.New("recovery request expired before dispatch")

// RecoveryIssuer cannot commit. Issuance, pacing, outbox and removal of the
// request belong to the consumer's single transaction.
type RecoveryIssuer interface {
	SupersedeRecoveryCodes(context.Context, domain.UserID) (int, error)
	InsertRecoveryCode(context.Context, domain.RecoveryCode) error
	EmitRecoveryMail(context.Context, RecoveryMailIntent) error
}

// The three timestamps come from the database: admission, deadline and
// current time after obtaining the person lock.
type RecoveryIssue func(context.Context, RecoveryIssuer, RecoveryTarget, time.Time, time.Time, time.Time) error

func (uc *RequestRecoveryUseCase) persist(ctx context.Context, address string, t RecoveryTarget, found bool) error {
	var outcome RecoveryRequestOutcome
	if !found {
		outcome = RecoveryRequestNoRow
	} else if !t.EmailVerified && !unverifiedMayRecover(t) {
		outcome = RecoveryRequestUnverified
	}
	if outcome != "" {
		t = RecoveryTarget{}
	}
	if err := uc.queue.PublishRecovery(ctx, address, t, uc.codeTTL); err != nil {
		uc.observer.RecoveryRequestObserved(RecoveryRequestStoreFailed)
		return ErrStoreUnavailable
	}
	if outcome != "" {
		uc.observer.RecoveryRequestObserved(outcome)
	}
	select {
	case uc.wake <- struct{}{}:
	default:
	}
	return nil
}

func (uc *RequestRecoveryUseCase) issuePending(ctx context.Context, w RecoveryIssuer, target RecoveryTarget, start, deadline, now time.Time) error {
	if !deadline.After(now) {
		return ErrRecoveryDispatchExpired
	}
	if !target.EmailVerified && !unverifiedMayRecover(target) {
		return ErrRecoveryAddressMoved
	}
	value, err := domain.NewRecoveryCodeValue()
	if err != nil {
		return err
	}
	code := domain.RecoveryCode{
		ID:     domain.RecoveryCodeID(ids.NewHyphenID(recoveryCodeIDPrefix)),
		UserID: target.User.ID, Digest: value.Digest(), IssuedAt: start, ExpiresAt: deadline,
	}
	return uc.issue(ctx, w, target.User, code, value, deadline.Sub(now))
}

// ProcessRecovery does one bounded attempt. A lost commit response leaves
// either the original work item or its complete effect, never both.
func (uc *RequestRecoveryUseCase) ProcessRecovery(ctx context.Context) (bool, error) {
	processed, outcome, err := uc.queue.ConsumeRecovery(ctx, uc.issuePending)
	if err != nil {
		// A stopped worker can interrupt an empty poll or an attempt that
		// will be retried by a peer. Keep timeouts and storage errors visible.
		if ctx.Err() != context.Canceled || !errors.Is(err, context.Canceled) {
			uc.observer.RecoveryRequestObserved(RecoveryRequestStoreFailed)
		}
		return processed, err
	}
	if outcome != "" {
		uc.observer.RecoveryRequestObserved(outcome)
	}
	return processed, nil
}

// RunRecovery serves all replicas' requests. The wake-up is only a local
// latency optimization. There is at most one database consumer per process.
func (uc *RequestRecoveryUseCase) RunRecovery(ctx context.Context) {
	const poll = time.Second
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-uc.wake:
		case <-timer.C:
		}
		for ctx.Err() == nil {
			attempt, cancel := context.WithTimeout(ctx, 5*time.Second)
			more, err := uc.ProcessRecovery(attempt)
			cancel()
			if err != nil {
				if ctx.Err() == nil {
					uc.logger.Warn("recovery dispatch could not complete, will poll again")
				}
				break
			}
			if !more {
				break
			}
		}
		timer.Reset(poll)
	}
}
