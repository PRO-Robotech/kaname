// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package seed

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/reconcile_outbox"
	"github.com/stretchr/testify/require"
)

type bindingConsumerAck struct {
	id         domain.AccessBindingID
	generation int64
	token      string
	outcome    string
}

type bindingConsumerAttemptFinish struct {
	attempt ReconcileAttempt
	cause   error
	pending bool
}

type bindingConsumerProbe struct {
	BindingWork
	*fakeNotifyEngine

	pending  chan BindingClaim
	outbox   chan ReconcileAttempt
	expiry   chan ReconcileAttempt
	finished chan bindingConsumerAttemptFinish
	acked    chan bindingConsumerAck
	sweeps   atomic.Int32

	started  chan BindingClaim
	canceled chan domain.AccessBindingID
	release  map[domain.AccessBindingID]chan struct{}
}

func (p *bindingConsumerProbe) ClaimBinding(context.Context, time.Duration) (BindingClaim, error) {
	select {
	case claim := <-p.pending:
		return claim, nil
	default:
		return BindingClaim{}, nil
	}
}

func (p *bindingConsumerProbe) AcknowledgeBinding(_ context.Context, claim BindingClaim, outcome string) (string, error) {
	p.acked <- bindingConsumerAck{claim.ID, claim.Generation, claim.Token, outcome}
	return outcome, nil
}

func (p *bindingConsumerProbe) ScheduleSelectors(context.Context, time.Duration) error {
	p.sweeps.Add(1)
	return nil
}

func (p *bindingConsumerProbe) ClaimReconcileAttempt(context.Context, time.Duration) (ReconcileAttempt, error) {
	select {
	case attempt := <-p.outbox:
		return attempt, nil
	default:
		return ReconcileAttempt{}, nil
	}
}

func (p *bindingConsumerProbe) ClaimExpiryAttempt(context.Context, time.Duration) (ReconcileAttempt, error) {
	select {
	case attempt := <-p.expiry:
		return attempt, nil
	default:
		return ReconcileAttempt{}, nil
	}
}

func (p *bindingConsumerProbe) FinishReconcileAttempt(_ context.Context, attempt ReconcileAttempt, cause error, pending bool) (int, error) {
	p.finished <- bindingConsumerAttemptFinish{attempt, cause, pending}
	return 0, nil
}

func (p *bindingConsumerProbe) SweepBinding(ctx context.Context, id domain.AccessBindingID) error {
	claim, _ := BindingClaimFromContext(ctx)
	p.started <- claim
	release := p.release[id]
	select {
	case <-release:
		return nil
	case <-ctx.Done():
		p.canceled <- id
		// Keep the callback in cleanup after cancellation until the test
		// releases it. Run must join each consumer before returning.
		<-release
		return ctx.Err()
	}
}

func (p *bindingConsumerProbe) ConvergeBinding(ctx context.Context, id domain.AccessBindingID) error {
	return p.SweepBinding(ctx, id)
}

type bindingConflictProbe struct {
	error
	stage BindingConflictStage
}

func (e bindingConflictProbe) BindingConflictStage() BindingConflictStage { return e.stage }

func TestReconcileWorkerBindingClaimFailureDiagnostic(t *testing.T) {
	for _, tc := range []struct {
		name, pass, kind, wantStage string
		stage                       BindingConflictStage
	}{
		{"sweep", "", "sweep", "epoch_lock", BindingConflictStageEpochLock},
		{"p8", "private-pass", "p8", "rebase_publication_v4", BindingConflictStageRebasePublicationV4},
		{"project_confirmation", "private-pass", "p8", "rebase_publication_v5", BindingConflictStageRebasePublicationV5},
		{"unknown_stage", "", "sweep", "", BindingConflictStage(255)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			queue := &bindingConsumerProbe{acked: make(chan bindingConsumerAck, 1)}
			var output bytes.Buffer
			worker := &ReconcileWorker{work: queue, logger: slog.New(slog.NewJSONHandler(&output, nil))}
			claim := BindingClaim{ID: "test-binding", Token: "private-token", Generation: 1, Pass: tc.pass}
			err := bindingConflictProbe{
				error: errors.New("binding stage retry exhausted: aborted\nbinding materialization epoch changed\nERROR: binding stage changed (SQLSTATE 40001)"),
				stage: tc.stage,
			}
			worker.acknowledgeClaim(t.Context(), claim, BindingConvergeOutcomeFailed, err, 0)
			require.Len(t, queue.acked, 1)
			require.Equal(t, bindingConsumerAck{claim.ID, claim.Generation, claim.Token, BindingConvergeOutcomeFailed}, <-queue.acked)

			var row map[string]any
			require.NoError(t, json.Unmarshal(output.Bytes(), &row))
			require.Equal(t, "WARN", row["level"])
			require.Equal(t, "reconcile sweep: reconcile binding failed", row["msg"])
			require.Equal(t, err.Error(), row["err"])
			require.Equal(t, tc.kind, row["work_kind"])
			if tc.wantStage == "" {
				require.NotContains(t, row, "conflict_stage")
			} else {
				require.Equal(t, tc.wantStage, row["conflict_stage"])
			}
			require.NotContains(t, output.String(), "private-pass")
			require.NotContains(t, output.String(), "private-token")
		})
	}
}

type bindingObservationProbe struct {
	BindingWork
	DistributedBindingEngine

	attempts  []BindingAttemptTiming
	applyErr  error
	applied   string
	resolved  string
	requested string
	observed  *BindingObservation
}

func (p *bindingObservationProbe) apply(ctx context.Context, kind string) error {
	p.applied = kind
	claim, _ := BindingClaimFromContext(ctx)
	claim.Observation.Attempts = append(claim.Observation.Attempts, p.attempts...)
	return p.applyErr
}

func (p *bindingObservationProbe) SweepBinding(ctx context.Context, _ domain.AccessBindingID) error {
	return p.apply(ctx, "sweep")
}

func (p *bindingObservationProbe) ConvergeBinding(ctx context.Context, _ domain.AccessBindingID) error {
	return p.apply(ctx, "p8")
}

func (p *bindingObservationProbe) AcknowledgeBinding(_ context.Context, c BindingClaim, outcome string) (string, error) {
	p.requested = outcome
	p.observed = c.Observation
	if p.resolved != "" {
		return p.resolved, nil
	}
	return outcome, nil
}

func TestReconcileWorkerBindingClaimTerminalSnapshotObservation(t *testing.T) {
	snapshot := BindingAttemptTiming{Path: "global", Conflict: "snapshot"}
	exhausted := fmt.Errorf("converge: %w", bindingConflictProbe{
		error: kaname.ErrBindingStageEpochChanged,
		stage: BindingConflictStageRebasePublicationV5,
	})
	for _, tc := range []struct {
		name           string
		attempts       []BindingAttemptTiming
		err            error
		sweep          bool
		appliedReceipt string
		resolved       string
		wantOutcome    string
		wantStage      string
	}{
		{
			name: "exhausted_snapshot", err: exhausted,
			attempts:    []BindingAttemptTiming{snapshot, snapshot, snapshot, snapshot},
			wantOutcome: BindingConvergeOutcomeFailed, wantStage: "rebase_publication_v5",
		},
		{
			name: "local_snapshot", err: bindingConflictProbe{
				error: kaname.ErrBindingStageEpochChanged, stage: BindingConflictStageEpochLock,
			},
			attempts: []BindingAttemptTiming{
				{Path: "accounts", Conflict: "40001"},
				{Path: "accounts", Conflict: "snapshot"},
				{Path: "accounts", Conflict: "snapshot"},
			},
			wantOutcome: BindingConvergeOutcomeFailed, wantStage: "epoch_lock",
		},
		{
			name: "sweep", sweep: true, err: exhausted,
			attempts: []BindingAttemptTiming{snapshot}, wantOutcome: BindingConvergeOutcomeFailed,
		},
		{
			name: "missing_attempts", err: exhausted, wantOutcome: BindingConvergeOutcomeFailed,
		},
		{
			name: "non_snapshot_terminal_conflict", err: exhausted,
			attempts:    []BindingAttemptTiming{snapshot, {Path: "global", Conflict: "scope"}},
			wantOutcome: BindingConvergeOutcomeFailed,
		},
		{
			name: "terminal_conflict_with_failure", err: exhausted,
			attempts:    []BindingAttemptTiming{snapshot, {Path: "global", Conflict: "snapshot", Failure: "54000"}},
			wantOutcome: BindingConvergeOutcomeFailed,
		},
		{
			name: "old_snapshot_without_typed_stage", err: kaname.ErrBindingStageEpochChanged,
			attempts: []BindingAttemptTiming{snapshot}, wantOutcome: BindingConvergeOutcomeFailed,
		},
		{
			name: "unlisted_stage", err: bindingConflictProbe{error: kaname.ErrBindingStageEpochChanged, stage: 255},
			attempts: []BindingAttemptTiming{snapshot}, wantOutcome: BindingConvergeOutcomeFailed,
		},
		{
			name:     "converged_after_retry",
			attempts: []BindingAttemptTiming{snapshot, {Path: "global"}}, wantOutcome: BindingConvergeOutcomeConverged,
		},
		{
			name: "deferred", err: errors.Join(exhausted, kaname.ErrAccountReconcileSuspended),
			attempts: []BindingAttemptTiming{snapshot}, wantOutcome: BindingConvergeOutcomeDeferred,
		},
		{
			name: "ambiguous_commit", err: io.ErrUnexpectedEOF, resolved: BindingConvergeOutcomeConverged,
			attempts: []BindingAttemptTiming{snapshot}, wantOutcome: BindingConvergeOutcomeFailed,
		},
		{
			name: "taken_over_with_receipt", appliedReceipt: BindingConvergeOutcomeConverged,
			wantOutcome: BindingConvergeOutcomeConverged,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			probe := &bindingObservationProbe{attempts: tc.attempts, applyErr: tc.err, resolved: tc.resolved}
			worker := &ReconcileWorker{
				work: probe, distributed: probe, bindingTimeout: time.Hour, logger: slog.New(slog.DiscardHandler),
			}
			claim := BindingClaim{ID: "binding", Token: "lease", Generation: 1, Pass: "p8", Applied: tc.appliedReceipt}
			wantApply := "p8"
			if tc.sweep {
				claim.Pass = ""
				wantApply = "sweep"
			}
			if tc.appliedReceipt != "" {
				wantApply = ""
			}

			worker.applyClaim(t.Context(), claim)

			require.Equal(t, wantApply, probe.applied)
			require.Equal(t, tc.wantOutcome, probe.requested)
			require.NotNil(t, probe.observed)
			data, err := json.Marshal(probe.observed)
			require.NoError(t, err)
			var serialized struct {
				Attempts []map[string]json.RawMessage `json:"attempts"`
			}
			require.NoError(t, json.Unmarshal(data, &serialized))
			require.Len(t, serialized.Attempts, len(tc.attempts))
			for i, attempt := range serialized.Attempts {
				if i == len(serialized.Attempts)-1 && tc.wantStage != "" {
					require.JSONEq(t, fmt.Sprintf("%q", tc.wantStage), string(attempt["conflict_stage"]))
				} else {
					require.NotContains(t, attempt, "conflict_stage")
				}
			}
		})
	}
}

func TestReconcileWorkerDistributedBindingConsumers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		claims := []BindingClaim{
			{ID: "acb-stalled", Generation: 1, Token: "lease-stalled"},
			{ID: "acb-pass", Generation: 2, Token: "lease-pass", Pass: "p8"},
			{ID: "acb-next", Generation: 3, Token: "lease-next"},
			{ID: "acb-shutdown", Generation: 4, Token: "lease-shutdown"},
		}
		probe := &bindingConsumerProbe{
			fakeNotifyEngine: &fakeNotifyEngine{expired: make(chan domain.AccessBindingID, 2)},
			pending:          make(chan BindingClaim, len(claims)),
			outbox:           make(chan ReconcileAttempt, 1),
			expiry:           make(chan ReconcileAttempt, 1),
			finished:         make(chan bindingConsumerAttemptFinish, 2),
			acked:            make(chan bindingConsumerAck, len(claims)),
			started:          make(chan BindingClaim, len(claims)),
			canceled:         make(chan domain.AccessBindingID, len(claims)),
			release:          make(map[domain.AccessBindingID]chan struct{}, len(claims)),
		}
		unblock := make(map[domain.AccessBindingID]func(), len(claims))
		for _, claim := range claims {
			probe.pending <- claim
			release := make(chan struct{})
			probe.release[claim.ID] = release
			unblock[claim.ID] = sync.OnceFunc(func() { close(release) })
		}

		notifyOutbox := make(chan struct{})
		const sweepInterval = time.Second
		worker := NewReconcileWorker(probe, nil, ReconcileWorkerConfig{
			Work:           probe,
			BindingTimeout: time.Hour,
			SweepInterval:  sweepInterval,
			DrainInterval:  time.Hour,
			Notify:         sweepNotifyWatcher{firstBinding: notifyOutbox, delivered: make(chan struct{})},
		})
		ctx, cancel := context.WithCancel(t.Context())
		defer func() {
			cancel()
			for _, release := range unblock {
				release()
			}
		}()
		done := make(chan error, 1)
		go func() { done <- worker.Run(ctx) }()

		synctest.Wait()
		require.Len(t, probe.started, 2, "two independent bindings must enter apply on one replica")
		require.ElementsMatch(t, []domain.AccessBindingID{claims[0].ID, claims[1].ID},
			[]domain.AccessBindingID{(<-probe.started).ID, (<-probe.started).ID})
		require.Len(t, probe.pending, 2, "the third binding must stay unleased while both consumers are occupied")
		require.Empty(t, probe.acked)
		require.EqualValues(t, 1, probe.sweeps.Load(), "one scheduler runs on startup")

		outbox := ReconcileAttempt{
			Event: reconcile_outbox.Event{ID: 7, ObjectType: "compute.instance", ObjectID: "instance-notified", EventType: reconcile_outbox.EventUpsert},
			Token: "lease-outbox",
		}
		expiry := ReconcileAttempt{Expiry: "acb-expired", Token: "lease-expiry"}
		probe.outbox <- outbox
		probe.expiry <- expiry
		close(notifyOutbox)
		synctest.Wait()
		require.Equal(t, []string{"compute.instance:instance-notified"}, probe.objects)
		require.Len(t, probe.finished, 1, "outbox receipt must finish while both bindings wait")
		require.Equal(t, bindingConsumerAttemptFinish{attempt: outbox}, <-probe.finished)

		// Advance only the synctest clock to drive the periodic expiry and sweep.
		<-time.After(sweepInterval)
		synctest.Wait()
		require.Len(t, probe.expired, 1)
		require.Equal(t, expiry.Expiry, <-probe.expired)
		require.Len(t, probe.finished, 1, "expiry receipt must finish while both bindings wait")
		require.Equal(t, bindingConsumerAttemptFinish{attempt: expiry}, <-probe.finished)
		require.EqualValues(t, 2, probe.sweeps.Load(), "one scheduler runs per tick")
		require.Len(t, probe.pending, 2, "the third binding stays unleased across background progress")

		for i := 1; i <= 2; i++ {
			claim := claims[i]
			unblock[claim.ID]()
			synctest.Wait()
			require.Len(t, probe.acked, 1, "independent binding must finish while the first is stalled")
			require.Equal(t, bindingConsumerAck{claim.ID, claim.Generation, claim.Token, BindingConvergeOutcomeConverged}, <-probe.acked)
			require.Len(t, probe.started, 1)
			require.Equal(t, claims[i+1].ID, (<-probe.started).ID)
		}

		cancel()
		synctest.Wait()
		require.Len(t, probe.canceled, 2)
		require.ElementsMatch(t, []domain.AccessBindingID{claims[0].ID, claims[3].ID},
			[]domain.AccessBindingID{<-probe.canceled, <-probe.canceled})
		require.Empty(t, done, "Run must wait for both canceled consumers to clean up")

		unblock[claims[0].ID]()
		synctest.Wait()
		require.Empty(t, done, "Run must still wait for the second canceled consumer")
		require.Empty(t, probe.acked, "canceled work must not be acknowledged")

		unblock[claims[3].ID]()
		synctest.Wait()
		require.Len(t, done, 1, "Run must return once both consumers stop")
		require.NoError(t, <-done)
		require.Empty(t, probe.acked, "neither canceled claim may be acknowledged")
		require.Empty(t, probe.started)
	})
}
