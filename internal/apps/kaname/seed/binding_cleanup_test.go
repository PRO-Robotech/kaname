// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package seed

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"testing"
	"time"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/reconcile_outbox"
	"github.com/stretchr/testify/require"
)

type bindingCleanupError struct{ error }

func (e bindingCleanupError) Unwrap() error             { return e.error }
func (bindingCleanupError) Error() string               { return "prepared transaction cleanup failed" }
func (bindingCleanupError) PreparedCleanupFailed() bool { return true }

type bindingCleanupWork struct {
	BindingWork
	outcomes []string
}

func (w *bindingCleanupWork) AcknowledgeBinding(_ context.Context, _ BindingClaim, outcome string) (string, error) {
	w.outcomes = append(w.outcomes, outcome)
	return BindingConvergeOutcomeConverged, nil
}

type bindingCleanupEngine struct {
	DistributedBindingEngine
	apply func() error
}

func (e bindingCleanupEngine) SweepBinding(context.Context, domain.AccessBindingID) error {
	return e.apply()
}

func (e bindingCleanupEngine) ConvergeBinding(context.Context, domain.AccessBindingID) error {
	return e.apply()
}

func TestBindingCleanupClaimRetainsLeaseUntilReceiptRecovery(t *testing.T) {
	for _, tc := range []struct {
		name, applied, pass string
		result              error
		outcomes            []string
		calls               int
	}{
		{"unconfirmed_sweep", "", "", bindingCleanupError{kaname.ErrBindingStageEpochChanged}, nil, 1},
		{"unconfirmed_converge", "", "p8", bindingCleanupError{kaname.ErrAccountReconcileSuspended}, nil, 1},
		{"unknown_commit_response", "", "p8", errors.New("commit response lost"), []string{BindingConvergeOutcomeFailed}, 1},
		{"takeover_with_receipt", BindingConvergeOutcomeConverged, "p8", nil, []string{BindingConvergeOutcomeConverged}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			queue := &bindingCleanupWork{}
			calls := 0
			engine := bindingCleanupEngine{apply: func() error {
				calls++
				return tc.result
			}}
			var log bytes.Buffer
			worker := &ReconcileWorker{
				work: queue, distributed: engine, bindingTimeout: time.Second,
				logger: slog.New(slog.NewTextHandler(&log, nil)),
			}
			worker.applyClaim(t.Context(), BindingClaim{ID: "binding", Token: "receipt", Generation: 1, Applied: tc.applied, Pass: tc.pass})
			require.Equal(t, tc.calls, calls)
			require.Equal(t, tc.outcomes, queue.outcomes)
			if tc.outcomes == nil {
				require.Contains(t, log.String(), "binding claim cleanup unconfirmed")
			}
		})
	}
}

func TestBindingCleanupLegacySweepLeavesOnlyConfirmedConflictForRestage(t *testing.T) {
	var visited []domain.AccessBindingID
	queue := &fakeNotifyQueue{selectors: []domain.AccessBindingID{"unconfirmed", "confirmed", "next"}}
	engine := &fakeNotifyEngine{onBinding: func(_ context.Context, id domain.AccessBindingID) error {
		visited = append(visited, id)
		if id == "unconfirmed" {
			return bindingCleanupError{kaname.ErrBindingStageEpochChanged}
		}
		if id == "confirmed" && len(visited) == 2 {
			return kaname.ErrBindingStageEpochChanged
		}
		return nil
	}}
	worker := NewReconcileWorker(engine, queue, ReconcileWorkerConfig{})
	worker.sweep(t.Context(), func() {})
	require.Equal(t, []domain.AccessBindingID{"unconfirmed", "confirmed", "next", "confirmed"}, visited)
}

func TestBindingCleanupLegacyEventRemainsUnsent(t *testing.T) {
	f := &bindingEventDrain{
		event:      reconcile_outbox.Event{ID: 7, ObjectType: "iam.accessBinding", ObjectID: "binding", EventType: reconcile_outbox.EventUpsert},
		bindingErr: bindingCleanupError{kaname.ErrBindingStageEpochChanged},
	}
	worker := NewReconcileWorker(f, f, ReconcileWorkerConfig{})
	worker.drain(t.Context())
	require.Equal(t, []string{"binding binding", "failed 7: reconcile own binding membership: prepared transaction cleanup failed"}, f.calls)
	require.False(t, f.sent)
}

func TestBindingCleanupLegacyBackfillKeepsFailedBindingInCensus(t *testing.T) {
	store := &convergeStore{ids: fiveBindings()}
	engine := &convergeEngine{fail: func(_ context.Context, id domain.AccessBindingID, attempt int) error {
		if id == store.ids[0] {
			return bindingCleanupError{kaname.ErrAccountReconcileSuspended}
		}
		if attempt == 1 {
			return kaname.ErrBindingStageEpochChanged
		}
		return nil
	}}
	result, err := NewBackfillRunner(engine, store, BackfillConfig{}).RunOnce(t.Context())
	require.ErrorIs(t, err, kaname.ErrAccountReconcileSuspended)
	require.True(t, bindingCleanupFailed(err))
	require.Equal(t, []domain.AccessBindingID{store.ids[0]}, result.FailedBindings)
	require.Equal(t, 4, result.BindingsReconciled)
	require.Zero(t, result.BindingsDeferred)
	require.Equal(t, 1, engine.callsOf(store.ids[0]))
	for _, id := range store.ids[1:] {
		require.Equal(t, 2, engine.callsOf(id))
	}
}
