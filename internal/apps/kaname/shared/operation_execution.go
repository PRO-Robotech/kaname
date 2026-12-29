// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package shared

import (
	"context"
	"time"

	"github.com/PRO-Robotech/corelib/operations"
	kanamerepo "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/transaction"
	rpcstatus "google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/anypb"
)

// One attempt is bound to one dispatch. Corelib detaches both the worker
// and its terminal calls, so the repository, not the caller context, must
// retain the identity of the attempt across those calls.
type OperationExecution interface {
	operations.Repo
	ClaimForExecution(context.Context, string) (bool, error)
	RenewExecution(context.Context) (bool, error)
	RecordEffect(context.Context, transaction.Tx) error
}

type OperationExecutor interface {
	NewOperationExecution(string) OperationExecution
}

type executionKey struct{}
type executionParentKey struct{}

const operationConfirmationTimeout = 3 * time.Second

// OperationExecutionFromContext returns the capability held by this caller.
// A terminal on it still checks the operation ID against its own admission.
func OperationExecutionFromContext(ctx context.Context) (OperationExecution, bool) {
	e, ok := ctx.Value(executionKey{}).(OperationExecution)
	return e, ok
}

func operationRequestContext(ctx context.Context) context.Context {
	if parent, ok := ctx.Value(executionParentKey{}).(context.Context); ok {
		return parent
	}
	return ctx
}

// OperationRequestErr checks whether the invocation can still receive an
// already committed result. Effect writers must use their execution context.
func OperationRequestErr(ctx context.Context) error {
	return operationRequestContext(ctx).Err()
}

func confirmOperationTerminal(ctx context.Context, read func(context.Context) error) error {
	// Renewal stops when the operation is done, possibly while COMMIT's
	// response is still in flight. Read the receipt under the parent, with
	// the caller's earlier deadline and a fixed upper bound.
	deadline := time.Now().Add(operationConfirmationTimeout)
	if limit, ok := ctx.Deadline(); ok && limit.Before(deadline) {
		deadline = limit
	}
	check, release := context.WithDeadline(operationRequestContext(ctx), deadline)
	defer release()
	if err := check.Err(); err != nil {
		return err
	}
	if err := read(check); err != nil {
		return err
	}
	return check.Err()
}

// StartOperation claims an admitted synchronous command. Call stop on every
// exit after a successful start. The authenticated request remains the
// parent context, including its deadline and cancellation.
func StartOperation(ctx context.Context, repo operations.Repo, id string) (context.Context, func(), error) {
	provider, ok := repo.(OperationExecutor)
	if !ok {
		return ctx, func() {}, nil
	}
	e := provider.NewOperationExecution(id)
	claimed, err := e.ClaimForExecution(ctx, id)
	if err != nil || !claimed {
		return ctx, nil, status.Error(codes.Unavailable, UnavailableMessage)
	}
	current, stop := keepOperationAlive(ctx, e)
	return current, stop, nil
}

// RecordOperationResult is for commands whose durable typed response must
// survive loss of the COMMIT reply or the originating process. Metadata
// may be nil when the immutable admission is already complete.
func RecordOperationResult(ctx context.Context, tx transaction.Tx, metadata, reply *anypb.Any) error {
	e, ok := OperationExecutionFromContext(ctx)
	if !ok {
		return nil
	}
	recorder, ok := e.(interface {
		RecordResult(context.Context, transaction.Tx, *anypb.Any, *anypb.Any) error
	})
	if !ok || reply == nil {
		return status.Error(codes.Unavailable, UnavailableMessage)
	}
	return recorder.RecordResult(ctx, tx, metadata, reply)
}

// ConfirmOperationResult is only for the original, still bound invocation.
// A resource lookup or an unscoped operation read cannot replace this check.
func ConfirmOperationResult(ctx context.Context, metadata, reply *anypb.Any) error {
	e, _ := OperationExecutionFromContext(ctx)
	proof, ok := e.(interface {
		ConfirmResult(context.Context, *anypb.Any, *anypb.Any) error
	})
	if !ok || reply == nil {
		return status.Error(codes.Unavailable, UnavailableMessage)
	}
	return confirmOperationTerminal(ctx, func(check context.Context) error {
		return proof.ConfirmResult(check, metadata, reply)
	})
}

// RecordOperationFailure protects a known partial effect such as a
// fallback cutoff. A plain error before any effect uses MarkError.
func RecordOperationFailure(ctx context.Context, tx transaction.Tx, cause *rpcstatus.Status) error {
	e, active := OperationExecutionFromContext(ctx)
	if !active {
		return nil
	}
	recorder, ok := e.(interface {
		RecordFailure(context.Context, transaction.Tx, *rpcstatus.Status) error
	})
	if !ok || cause == nil || cause.Code == 0 {
		return status.Error(codes.Unavailable, UnavailableMessage)
	}
	return recorder.RecordFailure(ctx, tx, cause)
}

func ConfirmOperationFailure(ctx context.Context, cause *rpcstatus.Status) error {
	e, _ := OperationExecutionFromContext(ctx)
	proof, ok := e.(interface {
		ConfirmFailure(context.Context, *rpcstatus.Status) error
	})
	if !ok || cause == nil || cause.Code == 0 {
		return status.Error(codes.Unavailable, UnavailableMessage)
	}
	return confirmOperationTerminal(ctx, func(check context.Context) error {
		return proof.ConfirmFailure(check, cause)
	})
}

// ConfirmOperationCancellation checks the terminal cancellation of the
// original, bound attempt on its authoritative primary.
func ConfirmOperationCancellation(ctx context.Context, op operations.Operation) error {
	e, _ := OperationExecutionFromContext(ctx)
	proof, ok := e.(interface {
		ConfirmCancellation(context.Context, operations.Operation) error
	})
	if !ok {
		return status.Error(codes.Unavailable, UnavailableMessage)
	}
	return confirmOperationTerminal(ctx, func(check context.Context) error {
		return proof.ConfirmCancellation(check, op)
	})
}

// Only the transaction that applied the command can supply this proof.
// Callers must never attach it to a read, preparatory transaction or a
// later best-effort projection. The owning writer still performs COMMIT.
func RecordOperationEffect(ctx context.Context, tx transaction.Tx) error {
	e, ok := ctx.Value(executionKey{}).(OperationExecution)
	if !ok {
		return nil
	}
	return e.RecordEffect(ctx, tx)
}

func operationHeartbeat(ctx context.Context, e OperationExecution) (bool, error) {
	if heartbeat, ok := e.(interface {
		HeartbeatExecution(context.Context) (bool, error)
	}); ok {
		return heartbeat.HeartbeatExecution(ctx)
	}
	renew, release := context.WithTimeout(ctx, 3*time.Second)
	defer release()
	return e.RenewExecution(renew)
}

func keepOperationAlive(ctx context.Context, e OperationExecution) (context.Context, func()) {
	bound := context.WithValue(ctx, executionKey{}, e)
	current, cancel := context.WithCancel(context.WithValue(bound, executionParentKey{}, ctx))
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		timer := time.NewTimer(10 * time.Second)
		defer timer.Stop()
		for {
			select {
			case <-current.Done():
				return
			case <-timer.C:
				ok, err := operationHeartbeat(current, e)
				if err != nil || !ok {
					// A lost reply cannot license a late commit. The
					// transaction checks the deadline again at the effect.
					cancel()
					return
				}
				timer.Reset(10 * time.Second)
			}
		}
	}()
	return current, func() { cancel(); <-stopped }
}

func runExecution(ctx context.Context, e OperationExecution, work func(context.Context) (*anypb.Any, error)) (*anypb.Any, error) {
	current, stop := keepOperationAlive(ctx, e)
	defer stop()
	return work(current)
}

// Some commands already persist a typed terminal inside their own
// transaction. Keep their exact response check without delegating claims
// or terminal errors to an unbound repository.
type atomicCompletion struct {
	OperationExecution
	completion operations.Repo
}

func (a *atomicCompletion) HeartbeatExecution(ctx context.Context) (bool, error) {
	return operationHeartbeat(ctx, a.OperationExecution)
}

func (a *atomicCompletion) MarkDone(ctx context.Context, id string, reply *anypb.Any) error {
	return a.completion.MarkDone(ctx, id, reply)
}

type operationTerminalGuard struct {
	operations.Repo
	cleanupFailed bool
}

type operationTerminalGuardKey struct{}

func markOperationCleanupFailed(ctx context.Context) {
	if guard, ok := ctx.Value(operationTerminalGuardKey{}).(*operationTerminalGuard); ok {
		guard.cleanupFailed = true
	}
}

func (g *operationTerminalGuard) MarkError(ctx context.Context, id string, st *rpcstatus.Status) error {
	if g.cleanupFailed {
		return nil
	}
	return g.Repo.MarkError(ctx, id, st)
}

type operationClaimer interface {
	ClaimForExecution(context.Context, string) (bool, error)
}

type guardedOperationClaim struct {
	*operationTerminalGuard
	operationClaimer
}

func runWithOperationTerminalGuard(ctx context.Context, repo operations.Repo, id string, work func(context.Context) (*anypb.Any, error)) {
	guard := &operationTerminalGuard{Repo: repo}
	var dispatch operations.Repo = guard
	if claim, ok := repo.(operationClaimer); ok {
		dispatch = &guardedOperationClaim{operationTerminalGuard: guard, operationClaimer: claim}
	}
	operations.Run(ctx, dispatch, id, func(worker context.Context) (*anypb.Any, error) {
		worker = context.WithValue(worker, operationTerminalGuardKey{}, guard)
		response, err := work(worker)
		// The dispatcher converts errors to protobuf statuses before calling
		// MarkError. Keep the evidence requirement on this dispatch so the
		// durable operation remains available for recovery.
		ObserveOperationCleanup(worker, err)
		return response, err
	})
}

// RunOperation keeps the bounded corelib dispatcher, including its
// pre-execution claim, timeout, panic handling and terminal retry budget.
func RunOperation(ctx context.Context, repo operations.Repo, id string, work func(context.Context) (*anypb.Any, error)) {
	backend := repo
	wrapper, atomic := repo.(interface{ OperationExecutionBackend() operations.Repo })
	if atomic {
		backend = wrapper.OperationExecutionBackend()
	}
	if provider, ok := backend.(OperationExecutor); ok {
		e := provider.NewOperationExecution(id)
		// The lease is claimed on a detached context. Pass only its private
		// timing record to the exact attempt, never the caller context.
		if timing := kanamerepo.BindingTimingFromContext(ctx); timing != nil {
			if observed, ok := e.(interface {
				ObserveBindingClaim(*kanamerepo.BindingTiming)
			}); ok {
				observed.ObserveBindingClaim(timing)
			}
		}
		if atomic {
			e = &atomicCompletion{OperationExecution: e, completion: repo}
		}
		runWithOperationTerminalGuard(ctx, e, id, func(worker context.Context) (*anypb.Any, error) {
			return runExecution(worker, e, work)
		})
		return
	}
	// Injected repositories outside the production composition root retain
	// their own execution contract.
	runWithOperationTerminalGuard(ctx, repo, id, work)
}

// OperationMetadataKnown restricts recovery to the reviewed RPC inventory.
// Public response visibility is checked separately when the result is read.
func OperationMetadataKnown(m *anypb.Any) bool {
	_, ok := knownOperationKind(m, nil)
	return ok
}

// OperationTerminalStatus keeps the same conflict wording for the fenced
// terminal writer and for the ordinary repository.
func OperationTerminalStatus(st *rpcstatus.Status) *rpcstatus.Status {
	return terminalRefusalStatus(st)
}
