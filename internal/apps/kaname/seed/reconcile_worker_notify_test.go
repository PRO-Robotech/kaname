// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package seed

// reconcile_worker_notify_test.go — unit-тест NOTIFY-driven дренажа reconcile-
// очереди. Подтверждает, что worker делает drain по NOTIFY-wakeup (а не только по
// poll-тику): DrainInterval/SweepInterval выставлены заведомо длинными, поэтому
// единственный путь к дренажу в окне теста — сигнал от NotifyWatcher.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/reconcile_outbox"
	"github.com/stretchr/testify/require"
)

// fakeNotifyEngine — фиксирует вызовы ReconcileObject и сигналит о первом.
type fakeNotifyEngine struct {
	mu        sync.Mutex
	objects   []string
	called    chan struct{}
	expired   chan domain.AccessBindingID
	onBinding func(context.Context, domain.AccessBindingID) error
}

func (f *fakeNotifyEngine) ReconcileObject(_ context.Context, objectType, objectID string) error {
	f.mu.Lock()
	f.objects = append(f.objects, objectType+":"+objectID)
	f.mu.Unlock()
	select {
	case f.called <- struct{}{}:
	default:
	}
	return nil
}
func (f *fakeNotifyEngine) ReconcileBinding(ctx context.Context, id domain.AccessBindingID) error {
	if f.onBinding != nil {
		return f.onBinding(ctx, id)
	}
	return nil
}
func (f *fakeNotifyEngine) ExpireBinding(ctx context.Context, id domain.AccessBindingID) error {
	select {
	case f.expired <- id:
	case <-ctx.Done():
	default:
	}
	return nil
}

// fakeNotifyQueue — отдает ровно одно событие на первом claim, затем пусто.
type fakeNotifyQueue struct {
	mu        sync.Mutex
	claimed   bool
	marked    []int64
	selectors []domain.AccessBindingID
	expired   []domain.AccessBindingID
}

func (*fakeNotifyQueue) DeferReconcileEvent(context.Context, int64) error { return nil }

func (q *fakeNotifyQueue) ClaimReconcileEvents(context.Context, int) ([]reconcile_outbox.Event, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.claimed {
		return nil, nil
	}
	q.claimed = true
	return []reconcile_outbox.Event{{
		ID: 7, ObjectType: "compute.instance", ObjectID: "cinst-notify",
		EventType: reconcile_outbox.EventUpsert,
	}}, nil
}
func (q *fakeNotifyQueue) MarkReconcileEventSent(_ context.Context, id int64) error {
	q.mu.Lock()
	q.marked = append(q.marked, id)
	q.mu.Unlock()
	return nil
}

// RecordReconcileEventFailure — порт учёта отказа (kacho#2050). Здесь он не предмет:
// сверка в этих пробах не отказывает, поэтому дублёр обязан молчать, а не
// считать. Вызов на успешном пути — находка, и её ловит
// `TestReconcileDrain_SuccessIsNotCounted`.
func (q *fakeNotifyQueue) RecordReconcileEventFailure(context.Context, int64, string) (int, error) {
	return 0, nil
}

func (q *fakeNotifyQueue) ListSelectorBindingIDs(context.Context) ([]domain.AccessBindingID, error) {
	return q.selectors, nil
}
func (q *fakeNotifyQueue) ListExpiredBindingIDs(context.Context) ([]domain.AccessBindingID, error) {
	return q.expired, nil
}

// fakeNotifyWatcher — имитирует доставленный NOTIFY: один раз сигналит wakeup,
// затем блокируется до отмены ctx (как реальный LISTEN-loop).
type fakeNotifyWatcher struct{}

func (fakeNotifyWatcher) Watch(ctx context.Context, wakeup chan<- struct{}) {
	select {
	case wakeup <- struct{}{}:
	default:
	}
	<-ctx.Done()
}

type sweepNotifyWatcher struct {
	firstBinding <-chan struct{}
	delivered    chan<- struct{}
}

func (w sweepNotifyWatcher) Watch(ctx context.Context, wakeup chan<- struct{}) {
	select {
	case <-ctx.Done():
		return
	case <-w.firstBinding:
	}
	select {
	case <-ctx.Done():
		return
	case wakeup <- struct{}{}:
		close(w.delivered)
	}
	<-ctx.Done()
}

func TestReconcileWorkerDrainsBeforeNextSweepBinding(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()

	firstBinding, delivered := make(chan struct{}), make(chan struct{})
	queue := &fakeNotifyQueue{selectors: []domain.AccessBindingID{"acb-first", "acb-second"}}
	engine := &fakeNotifyEngine{called: make(chan struct{}, 1)}
	between := make(chan bool, 1)
	engine.onBinding = func(ctx context.Context, id domain.AccessBindingID) error {
		if id == "acb-first" {
			close(firstBinding)
			select {
			case <-delivered:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		queue.mu.Lock()
		between <- len(queue.marked) == 1 && queue.marked[0] == 7
		queue.mu.Unlock()
		return nil
	}
	w := NewReconcileWorker(engine, queue, ReconcileWorkerConfig{
		DrainInterval: time.Hour,
		SweepInterval: time.Hour,
		Notify:        sweepNotifyWatcher{firstBinding: firstBinding, delivered: delivered},
	})
	done := make(chan struct{})
	go func() {
		_ = w.Run(ctx)
		close(done)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	select {
	case acknowledged := <-between:
		if !acknowledged {
			t.Fatal("the event was still pending when the second sweep binding started")
		}
	case <-ctx.Done():
		t.Fatal("the startup sweep did not reach the second binding")
	}
}

func TestReconcileWorkerRetriesOnlyStaleBindingsAtEndOfSweep(t *testing.T) {
	var log bytes.Buffer
	var visited []domain.AccessBindingID
	drains := 0
	queue := &fakeNotifyQueue{selectors: []domain.AccessBindingID{"recover", "busy", "bad", "suspended", "next"}}
	engine := &fakeNotifyEngine{onBinding: func(_ context.Context, id domain.AccessBindingID) error {
		visited = append(visited, id)
		require.Equal(t, len(visited), drains, "drain before every visit, including retries")
		switch id {
		case "recover", "busy":
			if id == "busy" || len(visited) == 1 {
				return fmt.Errorf("restage: %w", kaname.ErrBindingStageEpochChanged)
			}
		case "bad":
			return errors.New("unrelated failure")
		case "suspended":
			return kaname.ErrAccountReconcileSuspended
		}
		return nil
	}}
	w := NewReconcileWorker(engine, queue, ReconcileWorkerConfig{Logger: slog.New(slog.NewTextHandler(&log, nil))})
	w.sweep(t.Context(), func() { drains++ })
	require.Equal(t, []domain.AccessBindingID{"recover", "busy", "bad", "suspended", "next", "recover", "busy"}, visited)
	require.Contains(t, log.String(), "binding_id=busy")
	require.Contains(t, log.String(), "binding_id=bad")
	require.NotContains(t, log.String(), "binding_id=recover")
	require.NotContains(t, log.String(), "binding_id=suspended")
}

func TestReconcileWorkerUsesStartupConvergenceAndKeepsPeriodicSweep(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		swept := make(chan domain.AccessBindingID, 1)
		engine := &fakeNotifyEngine{
			called:  make(chan struct{}, 1),
			expired: make(chan domain.AccessBindingID, 1),
			onBinding: func(_ context.Context, id domain.AccessBindingID) error {
				swept <- id
				return nil
			},
		}
		queue := &fakeNotifyQueue{
			selectors: []domain.AccessBindingID{"acb-selector"},
			expired:   []domain.AccessBindingID{"acb-expired"},
		}
		w := NewReconcileWorker(engine, queue, ReconcileWorkerConfig{
			DrainInterval:              time.Hour,
			SweepInterval:              time.Minute,
			InitialSweepViaConvergence: true,
			Notify:                     fakeNotifyWatcher{},
		})
		go func() { _ = w.Run(ctx) }()
		synctest.Wait()
		if len(queue.marked) != 1 || queue.marked[0] != 7 || len(engine.expired) != 1 {
			t.Fatal("notification drain and expiry must run at startup")
		}
		if len(swept) != 0 {
			t.Fatal("selector sweep duplicated the startup convergence pass")
		}
		time.Sleep(time.Minute)
		synctest.Wait()
		if len(swept) != 1 || <-swept != "acb-selector" {
			t.Fatal("selector sweep did not run on the first periodic tick")
		}
	})
}

func TestReconcileWorker_DrainsOnNotify_NotOnlyPoll(t *testing.T) {
	engine := &fakeNotifyEngine{called: make(chan struct{}, 1)}
	queue := &fakeNotifyQueue{}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Длинные интервалы: poll-тик не сработает в окне теста, поэтому единственный
	// путь к дренажу — NOTIFY-wakeup от watcher'а.
	w := NewReconcileWorker(engine, queue, ReconcileWorkerConfig{
		DrainInterval: time.Hour,
		SweepInterval: time.Hour,
		Notify:        fakeNotifyWatcher{},
	})

	done := make(chan struct{})
	go func() { _ = w.Run(ctx); close(done) }()

	select {
	case <-engine.called:
		// drain произошел по NOTIFY-wakeup, а не по poll-тику.
	case <-time.After(2 * time.Second):
		t.Fatal("worker не сделал drain по NOTIFY в пределах 2s (poll-тик отключен длинным интервалом)")
	}

	cancel()
	<-done

	engine.mu.Lock()
	defer engine.mu.Unlock()
	if len(engine.objects) == 0 || engine.objects[0] != "compute.instance:cinst-notify" {
		t.Fatalf("ожидали ReconcileObject(compute.instance, cinst-notify), got %v", engine.objects)
	}

	queue.mu.Lock()
	defer queue.mu.Unlock()
	if len(queue.marked) != 1 || queue.marked[0] != 7 {
		t.Fatalf("ожидали MarkReconcileEventSent(7) после успешного reconcile, got %v", queue.marked)
	}
}
