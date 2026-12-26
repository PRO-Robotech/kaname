// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package seed

// reconcile_worker.go — reconciler-worker orchestration.
//
// A thin composition-root loop that drives the reconcile use-case to
// convergence on two fast/slow paths:
//
//	FAST (event-driven, Q1=(c)) — drain resource_reconcile_outbox: every
//	  RegisterResource/UnregisterResource enqueued a "this object's mirror state
//	  changed" event; the worker re-evaluates the bindings that reference it
//	  (ReconcileObject). A binding upsert also reconciles the binding's own grant
//	  (ReconcileBinding). The worker marks the event sent after all required passes
//	  succeed (at-least-once; the passes are idempotent). Дренаж пробуждается по
//	  LISTEN/NOTIFY (NotifyWatcher, паритет с fga_outbox drainer): событие в очереди
//	  шлет pg_notify, worker просыпается и дренажит в пределах одного прохода. Poll
//	  по DrainInterval остается fallback'ом на случай пропущенного NOTIFY.
//	SLOW (periodic sweep, D12) — every interval, re-reconcile every selector
//	  binding (defense-in-depth against a lost event / restart before drain).
//	TERM (own goroutine, own ticker, D9) — end the terms of TTL-elapsed bindings.
//	  Separate on purpose: it is the ONLY thing that ends a grant, so it must not
//	  queue behind either of the two paths above. See runExpiry.
//
// Clean Architecture: the loop owns no SQL — it depends on the reconcile
// use-case (ReconcileObject/ReconcileBinding/ExpireBinding) + the narrow drain
// ports below (implemented by the pg ReconcileAdapter). Non-fatal by contract:
// a transient error is logged and retried on the next tick; the worker never
// crashes the server.

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/reconcile_outbox"
)

// ReconcileEngine — the reconcile use-case surface the worker drives.
type ReconcileEngine interface {
	ReconcileObject(ctx context.Context, objectType, objectID string) error
	ReconcileBinding(ctx context.Context, bindingID domain.AccessBindingID) error
	ExpireBinding(ctx context.Context, bindingID domain.AccessBindingID) error
}

// ReconcileQueue — the drain + sweep-source ports (pg ReconcileAdapter).
type ReconcileQueue interface {
	ClaimReconcileEvents(ctx context.Context, limit int) ([]reconcile_outbox.Event, error)
	MarkReconcileEventSent(ctx context.Context, id int64) error
	DeferReconcileEvent(ctx context.Context, id int64) error
	// RecordReconcileEventFailure учитывает ОДИН отказ сверки по строке:
	// увеличивает счётчик попыток, записывает причину и возвращает число попыток
	// ПОСЛЕ учёта.
	//
	// Порт заведён kacho#2050. До него отказ оставлял строку неотправленной и
	// повторялся ВЕЧНО, не двигая ни счётчика, ни причины: столбцы были
	// объявлены схемой и не писались никем — то есть создавали вид учёта
	// попыток, которого не было. Постоянно падающее событие повторялось без
	// видимости и без отсечки.
	RecordReconcileEventFailure(ctx context.Context, id int64, cause string) (int, error)
	ListSelectorBindingIDs(ctx context.Context) ([]domain.AccessBindingID, error)
	ListExpiredBindingIDs(ctx context.Context) ([]domain.AccessBindingID, error)
}

// NotifyWatcher — источник пробуждений по LISTEN/NOTIFY для fast-path дренажа
// (паритет с fga_outbox drainer). Реализуется pg-адаптером: LISTEN на канал
// resource_reconcile_outbox. Watch блокируется до отмены ctx и шлет в wakeup
// (неблокирующе) на каждый NOTIFY и один раз на каждый успешный (пере)коннект —
// чтобы worker не пропустил событие, пришедшее в окно реконнекта. Опционален:
// при nil worker работает poll-only (прежнее поведение).
type NotifyWatcher interface {
	Watch(ctx context.Context, wakeup chan<- struct{})
}

// ReconcileWorkerConfig — tunables.
type ReconcileWorkerConfig struct {
	Work           BindingWork
	BindingTimeout time.Duration
	// SweepInterval between periodic selector re-reconciles, AND the period of the
	// independent term-expiry loop (runExpiry) — one knob, two schedules that do not
	// wait on each other. Defaults to 30s when zero.
	SweepInterval time.Duration
	// DrainInterval between event-queue drain polls. With a Notify watcher set this
	// is the missed-NOTIFY poll-fallback (the NOTIFY carries the materialization
	// latency); poll-only без него. Defaults to 2s when zero.
	DrainInterval time.Duration
	// BatchSize for each drain claim. Defaults to 64 when zero.
	BatchSize int
	// InitialSweepViaConvergence delegates the extra boot selector sweep to a
	// startup pass over all active bindings. The periodic sweep still starts on
	// its first scheduled tick, with event processing and expiry active at boot.
	InitialSweepViaConvergence bool
	// Notify — опциональный LISTEN/NOTIFY-источник пробуждений. Когда задан, worker
	// дренажит очередь по NOTIFY, а DrainInterval вырождается в poll-fallback. nil →
	// poll-only.
	Notify NotifyWatcher
	Logger *slog.Logger
}

// ReconcileWorker — the γ reconciler loop.
type ReconcileWorker struct {
	work                       BindingWork
	distributed                DistributedBindingEngine
	bindingTimeout             time.Duration
	engine                     ReconcileEngine
	queue                      ReconcileQueue
	notify                     NotifyWatcher
	sweepIvl                   time.Duration
	drainIvl                   time.Duration
	batchSize                  int
	initialSweepViaConvergence bool
	logger                     *slog.Logger
}

// NewReconcileWorker constructs the worker.
func NewReconcileWorker(engine ReconcileEngine, queue ReconcileQueue, cfg ReconcileWorkerConfig) *ReconcileWorker {
	sweep := cfg.SweepInterval
	if sweep <= 0 {
		sweep = 30 * time.Second
	}
	drain := cfg.DrainInterval
	if drain <= 0 {
		drain = 2 * time.Second
	}
	batch := cfg.BatchSize
	if batch <= 0 {
		batch = 64
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	if cfg.BindingTimeout <= 0 {
		cfg.BindingTimeout = DefaultBindingConvergeTimeout
	}
	return &ReconcileWorker{work: cfg.Work, bindingTimeout: cfg.BindingTimeout,
		engine: engine, queue: queue, notify: cfg.Notify,
		sweepIvl: sweep, drainIvl: drain, batchSize: batch, logger: logger,
		initialSweepViaConvergence: cfg.InitialSweepViaConvergence,
	}
}

// BindingConsumerSlots bounds both the leases held on this replica and
// independent background snapshots. An expensive binding must not stall the
// rest of the queue. Each consumer claims only when its previous turn is over.
const BindingConsumerSlots = 2

// Run drives the worker until ctx is cancelled. Returns nil on clean shutdown.
//
// Term enforcement runs on its OWN goroutine (runExpiry), not in this loop. See
// runExpiry for why that is a correctness property and not a scheduling nicety.
//
// In distributed mode, polling, expiry and binding work progress independently.
// The database arbitrates the claim again in each effect transaction.
func (w *ReconcileWorker) Run(ctx context.Context) error {
	var wg sync.WaitGroup
	if w.work != nil {
		engine, ok := w.engine.(DistributedBindingEngine)
		if !ok {
			return errors.New("binding queue requires a full convergence engine")
		}
		w.distributed = engine
		wg.Add(BindingConsumerSlots + 1)
		for range BindingConsumerSlots {
			go func() { defer wg.Done(); w.consumeBindings(ctx) }()
		}
		go func() {
			defer wg.Done()
			ticker := time.NewTicker(w.sweepIvl)
			defer ticker.Stop()
			if !w.initialSweepViaConvergence {
				w.sweep(ctx, nil)
			}
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					w.sweep(ctx, nil)
				}
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		w.runExpiry(ctx)
	}()
	defer wg.Wait()

	drainTick := time.NewTicker(w.drainIvl)
	sweepTick := time.NewTicker(w.sweepIvl)
	defer drainTick.Stop()
	defer sweepTick.Stop()

	// wakeup — сигнал «в очереди есть событие» от NotifyWatcher (LISTEN/NOTIFY).
	// Буфер 1: один сигнал не теряется, даже если worker сейчас занят дренажем (он
	// перепроверит очередь следующим claim). При notify=nil канал остается пустым,
	// и worker дренажит только по drainTick (poll-only). При заданном watcher'е
	// drainTick деградирует до poll-fallback на пропущенный NOTIFY.
	wakeup := make(chan struct{}, 1)
	if w.notify != nil {
		wg.Add(1)
		go func() { defer wg.Done(); w.notify.Watch(ctx, wakeup) }()
	}
	drainBetweenBindings := func() {
		select {
		case <-ctx.Done():
		case <-wakeup:
			w.drain(ctx)
		case <-drainTick.C:
			w.drain(ctx)
		default:
		}
	}

	// Where startup has its own convergence pass, avoid a second signed scan
	// while the catalog projections and first binding pass are getting ready.
	if w.work == nil && !w.initialSweepViaConvergence {
		w.sweep(ctx, drainBetweenBindings)
	}

	for {
		select {
		case <-ctx.Done():
			return nil
		case <-wakeup:
			w.drain(ctx)
		case <-drainTick.C:
			w.drain(ctx)
		case <-sweepTick.C:
			if w.work == nil {
				w.sweep(ctx, drainBetweenBindings)
			}
		}
	}
}

// drain claims a batch of reconcile events and processes each: reconcile the
// affected bindings, then mark the event sent only on success (at-least-once).
func (w *ReconcileWorker) drain(ctx context.Context) {
	if w.work != nil {
		w.drainAttempts(ctx, false)
		return
	}
	events, err := w.queue.ClaimReconcileEvents(ctx, w.batchSize)
	if err != nil {
		w.logger.WarnContext(ctx, "reconcile drain claim failed", slog.Any("err", err))
		return
	}
	for _, e := range events {
		if err, deferEvent := w.reconcileEvent(ctx, e); err != nil {
			if deferEvent {
				if deferErr := w.queue.DeferReconcileEvent(ctx, e.ID); deferErr != nil {
					w.logger.WarnContext(ctx, "reconcile event deferral failed", slog.Int64("event_id", e.ID), slog.Any("err", deferErr))
				}
				continue
			}
			w.recordFailure(ctx, e, err)
			continue // leave event unsent → re-delivered next drain (idempotent)
		}
		if err := w.ackSynchronousEvent(ctx, e); err != nil {
			w.logger.WarnContext(ctx, "reconcile mark-sent failed",
				slog.Int64("event_id", e.ID), slog.Any("err", err))
		}
	}
}

// Only this path has just completed both operations synchronously. A plain
// sent_at from an earlier distributed worker proves only the object pass.
func (w *ReconcileWorker) ackSynchronousEvent(ctx context.Context, e reconcile_outbox.Event) error {
	if e.ObjectType == "iam.accessBinding" && e.EventType == reconcile_outbox.EventUpsert {
		if queue, ok := w.queue.(interface {
			MarkBindingAndObjectReconciled(context.Context, int64, string) error
		}); ok {
			return queue.MarkBindingAndObjectReconciled(ctx, e.ID, e.ObjectID)
		}
	}
	return w.queue.MarkReconcileEventSent(ctx, e.ID)
}

func (w *ReconcileWorker) reconcileEvent(ctx context.Context, e reconcile_outbox.Event) (err error, deferEvent bool) {
	var bindingErr error
	if e.EventType == reconcile_outbox.EventUpsert && e.ObjectType == "iam.accessBinding" {
		// Create commits this event with the binding, giving the detached forward
		// pass a durable fallback. ReconcileBinding reads live state and treats
		// a deleted or revoked binding as a no-op.
		id := domain.AccessBindingID(e.ObjectID)
		if w.work != nil {
			bindingErr = w.work.RequestBinding(ctx, id, e.ID)
		} else if err := w.engine.ReconcileBinding(ctx, id); err != nil {
			bindingErr = fmt.Errorf("reconcile own binding membership: %w", err)
		}
	}
	if bindingCleanupFailed(bindingErr) {
		return bindingErr, false
	}
	// Reconcile the binding as an object even if its own membership failed:
	// other grants can refer to this object independently of its own grant.
	if a, ok := ReconcileAttemptFromContext(ctx); ok && a.ObjectApplied {
		return bindingErr, errors.Is(bindingErr, kaname.ErrBindingStageEpochChanged) || errors.Is(bindingErr, kaname.ErrAccountReconcileSuspended)
	}
	var objectErr error
	if e.EventType == reconcile_outbox.EventDelete && shared.IsRegistryRemovalType(e.ObjectType) {
		removal, ok := w.engine.(shared.RegistryRemovalReconciler)
		if !ok {
			objectErr = shared.ErrRegistryRemovalReconcilerAbsent
		} else {
			objectErr = removal.ReconcileRegistryRemoval(ctx, e.ObjectType, e.ObjectID)
		}
	} else if e.EventType == reconcile_outbox.EventDelete && shared.IsExternalRemovalType(e.ObjectType) {
		removal, ok := w.engine.(shared.ExternalRemovalReconciler)
		if !ok {
			objectErr = shared.ErrExternalRemovalReconcilerAbsent
		} else {
			objectErr = removal.ReconcileExternalRemoval(ctx, e.ObjectType, e.ObjectID)
		}
	} else {
		objectErr = w.engine.ReconcileObject(ctx, e.ObjectType, e.ObjectID)
	}
	bindingCanWait := bindingErr == nil || errors.Is(bindingErr, kaname.ErrBindingStageEpochChanged) || errors.Is(bindingErr, kaname.ErrAccountReconcileSuspended)
	objectCanWait := objectErr == nil || errors.Is(objectErr, kaname.ErrAccessLabelReconcilePending) || errors.Is(objectErr, kaname.ErrAccountReconcileSuspended)
	return errors.Join(bindingErr, objectErr), bindingCanWait && objectCanWait
}

// recordFailure учитывает один отказ сверки по строке очереди и говорит вслух,
// когда строка пересекла порог отсечки.
//
// ПОЧЕМУ УЧЁТ, А НЕ ТОЛЬКО ЖУРНАЛ (kacho#2050). До него отказ оставлял строку
// неотправленной и повторялся ВЕЧНО, не двигая ни `attempt_count`, ни
// `last_error`: столбцы схема объявляла, а писателя у них не было ни одного.
// Постоянно падающее событие повторялось без видимости и без отсечки, а
// объявленные и никем не записываемые столбцы создавали ВИД учёта попыток.
//
// ПЕРЕХОД ЧЕРЕЗ ПОРОГ ГОВОРИТСЯ ОДИН РАЗ, а не на каждом проходе: строка,
// пересёкшая порог, из клейма выпадает, поэтому второго прохода по ней не
// будет вовсе. Жалоба уровня ошибки — потому что отсечка означает, что чинить
// надо не повторами.
//
// ОТКАЗ САМОГО УЧЁТА не роняет проход и не зачитывается в успех: строка
// остаётся неотправленной и вернётся следующим клеймом. Молчать о нём нельзя —
// неучтённая попытка есть отсечка, до которой очередь не доедет.
func (w *ReconcileWorker) recordFailure(ctx context.Context, e reconcile_outbox.Event, cause error) {
	attempts, rerr := w.queue.RecordReconcileEventFailure(ctx, e.ID, cause.Error())
	if rerr != nil {
		w.logger.WarnContext(ctx, "reconcile failure accounting failed",
			slog.Int64("event_id", e.ID), slog.Any("err", rerr))
		return
	}
	w.logEventFailure(ctx, e, cause, attempts)
}

func (w *ReconcileWorker) logEventFailure(ctx context.Context, e reconcile_outbox.Event, cause error, attempts int) {
	if attempts >= reconcile_outbox.MaxAttempts {
		w.logger.ErrorContext(ctx, "reconcile event poisoned, cut off from the claim",
			slog.Int64("event_id", e.ID),
			slog.String("object_type", e.ObjectType), slog.String("object_id", e.ObjectID),
			slog.Int("attempts", attempts), slog.Int("max_attempts", reconcile_outbox.MaxAttempts),
			slog.Any("err", cause))
		return
	}
	w.logger.WarnContext(ctx, "reconcile event failed, will retry",
		slog.String("object_type", e.ObjectType), slog.String("object_id", e.ObjectID),
		slog.Int("attempts", attempts), slog.Any("err", cause))
}

// sweep re-reconciles every selector binding (D12 defense-in-depth).
//
// Term expiry is NOT here any more — it is its own loop (runExpiry). It used to be
// the last step of this pass, which meant the end of a grant waited on a
// re-reconcile of every selector binding in the cluster.
func (w *ReconcileWorker) sweep(ctx context.Context, drainBetweenBindings func()) {
	if w.work != nil {
		if err := w.work.ScheduleSelectors(ctx, w.sweepIvl); err != nil {
			w.logger.WarnContext(ctx, "binding queue schedule failed", slog.Any("err", err))
		}
		return
	}
	sweepBinding := w.engine.ReconcileBinding
	if engine, ok := w.engine.(interface {
		SweepBinding(context.Context, domain.AccessBindingID) error
	}); ok {
		sweepBinding = engine.SweepBinding
	}
	selectorIDs, err := w.queue.ListSelectorBindingIDs(ctx)
	if err != nil {
		w.logger.WarnContext(ctx, "reconcile sweep: list selector bindings failed", slog.Any("err", err))
	}
	// A burst of registrations may invalidate several snapshots in a row.
	// Revisit just those bindings once after the rest of the sweep, keeping
	// the notification drain live even between consecutive retries.
	var stale []domain.AccessBindingID
	for pass := 0; pass < 2; pass++ {
		for _, id := range selectorIDs {
			drainBetweenBindings()
			if ctx.Err() != nil {
				return
			}
			err := sweepBinding(ctx, id)
			cleanupFailed := bindingCleanupFailed(err)
			if !cleanupFailed && (err == nil || errors.Is(err, kaname.ErrAccountReconcileSuspended)) {
				continue
			}
			if !cleanupFailed && pass == 0 && errors.Is(err, kaname.ErrBindingStageEpochChanged) {
				stale = append(stale, id)
				continue
			}
			w.logger.WarnContext(ctx, "reconcile sweep: reconcile binding failed",
				slog.String("binding_id", string(id)), slog.Any("err", err))
		}
		selectorIDs = stale
	}
}

// runExpiry ends the terms of TTL-elapsed bindings, on its own goroutine and its own
// ticker, until ctx is cancelled.
//
// This is separate work because of what it enforces. A binding's term is enforced in
// exactly ONE way — deleting the binding's tuples — because the tuples carry no
// expiry condition and the store therefore has no idea a term exists. Until that
// deletion lands, an expired grant is indistinguishable from a live one and answers
// "allowed".
//
// While it was the tail of the periodic sweep, that deletion queued behind a
// re-reconcile of every selector binding in the cluster (each taking a per-binding
// exclusive advisory lock, and by the reconciler's own measurement reading tens of
// thousands of rows) AND shared its goroutine with the event drain. So the delay
// between the end of a term and the end of the access was not the interval; it was
// the interval plus a full pass over the installation plus whatever the drain was
// doing, and it grew as the installation grew. On its own schedule the delay is
// bounded by the interval.
//
// Concurrency is safe by construction rather than by convention: ExpireBinding takes
// the same per-binding EXCLUSIVE advisory lock the reconcile passes take, so a
// concurrent pass over the same binding serialises in the database in either order.
//
// This bounds the window; it does not remove it. Removing it means putting the term
// ON the tuple, as a condition evaluated per request — the model already declares
// `condition non_expired(current_time, valid_until)` and no relation references it,
// so that is a model change (a new model id and a rollout) plus a predicate in the
// form's condition set, and is deliberately not made here.
//
// РЕПЛИКИ: одиночка — снятие берёт на каждую выдачу её собственный исключающий замок
// (pg_advisory_xact_lock), поэтому две реплики над одной выдачей
// сериализуются в базе в любом порядке, а само снятие идемпотентно.
func (w *ReconcileWorker) runExpiry(ctx context.Context) {
	tick := time.NewTicker(w.sweepIvl)
	defer tick.Stop()
	// Immediate pass on boot: a term that elapsed while the process was down must
	// not wait a full interval to be enforced.
	w.expireElapsed(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			w.expireElapsed(ctx)
		}
	}
}

// expireElapsed runs one pass of term enforcement (D9 eager-revoke, γ-16).
func (w *ReconcileWorker) expireElapsed(ctx context.Context) {
	if w.work != nil {
		w.drainAttempts(ctx, true)
		return
	}
	expiredIDs, err := w.queue.ListExpiredBindingIDs(ctx)
	if err != nil {
		w.logger.WarnContext(ctx, "reconcile expiry: list expired bindings failed", slog.Any("err", err))
		return
	}
	for _, id := range expiredIDs {
		if err := w.engine.ExpireBinding(ctx, id); err != nil {
			w.logger.WarnContext(ctx, "reconcile expiry: expire binding failed",
				slog.String("binding_id", string(id)), slog.Any("err", err))
		}
	}
}
