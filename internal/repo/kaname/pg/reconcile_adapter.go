// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

// reconcile_adapter.go — pgx adapter implementing the
// reconcile.TxRunner + reconcile.ReconcileStore ports (Clean Architecture: the
// reconcile use-case depends only on these ports; this is the only place that
// touches pgx for the reconciler).
//
// WithTx opens ONE writer-tx for a whole reconcile pass: the membership UPSERTs/
// DELETEs + the per-object fga_outbox emits + the containment audit all commit
// together or roll back together (ban #10). On any error the tx rolls back, so a
// partially-applied diff is impossible. The reconcile commits its OWN tx; the
// resource_reconcile_outbox event is marked sent in a SEPARATE short tx
// (MarkReconcileEventSent) after this commit — at-least-once, redelivery safe
// (the reconcile diff is idempotent), NOT co-committed here.
//
// The store delegates to the existing pg helper packages (target_members,
// resource_mirror, reconcile_outbox) + the fga_outbox/audit_outbox emit
// helpers, all on the caller-owned tx.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding/reconcile"
	"github.com/PRO-Robotech/kaname/internal/catalog"
	"github.com/PRO-Robotech/kaname/internal/clients"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/access_binding"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/fga_outbox"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/reconcile_outbox"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/resource_mirror"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/target_members"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// ReconcileAdapter — composition-root adapter for the reconciler. Holds the
// pool; each reconcile pass opens its own writer-tx.
type ReconcileAdapter struct {
	pool *pgxpool.Pool
	// cat — источник КАТАЛОЖНОГО ФАКТА (kacho#1816). Нужен здесь, потому что
	// набор глаголов якоря выводится при чтении выдачи (`bindingScopeFrom`), а
	// не при её материализации.
	cat catalog.Source
}

// NewReconcileAdapter constructs the adapter over a pool.
//
// `cat` — источник каталожного факта; параметр ОБЯЗАТЕЛЬНЫЙ: без него набор
// глаголов якоря пуст, и роль-суперпользователь молча понизилась бы с
// администратора до наблюдателя.
func NewReconcileAdapter(pool *pgxpool.Pool, cat catalog.Source) *ReconcileAdapter {
	return &ReconcileAdapter{pool: pool, cat: cat}
}

// WithTx runs fn inside a single writer-tx (reconcile.TxRunner). Commit on
// success, rollback on error/panic.
func (a *ReconcileAdapter) WithTx(ctx context.Context, fn func(ctx context.Context, s reconcile.ReconcileStore) error) (err error) {
	timing := newBindingTimer(ctx, "legacy")
	defer func() { timing.finish(err) }()
	tx, err := a.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("reconcile: begin tx: %w", err)
	}
	committed := false
	defer func() {
		if !committed {
			// Отмена запроса не должна отменить освобождение самой транзакции.
			cleanup, stop := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			rollbackErr := tx.Rollback(cleanup)
			stop()
			if rollbackErr != nil && !errors.Is(rollbackErr, pgx.ErrTxClosed) {
				err = errors.Join(err, fmt.Errorf("reconcile: rollback: %w", rollbackErr))
			}
		}
	}()
	// Свежий unsigned entry получает shared root до protocol row и D, затем
	// выдаёт owner-квитанцию аудита до callback и его row/advisory locks.
	// Отсутствие ABI/EXECUTE и strict завершают вход без вызова callback.
	timing.waitForFence(false)
	_, err = tx.Exec(ctx, `SELECT kaname.authority_reconcile_enter_v3()`)
	timing.fenceAcquired(err)
	if err != nil {
		return fmt.Errorf("reconcile: admit writer transaction: %w", err)
	}
	store := &legacyForwardStore{liveMemberStore: liveMemberStore{&reconcileStore{tx: tx, cat: a.cat.Facts()}}}
	timing.applying()
	if err := fn(ctx, store); err != nil {
		return err
	}
	if err := recordBindingApplication(ctx, tx, store.lockedBinding, store.deferred); err != nil {
		return err
	}
	if err := guardLegacyAttempt(ctx, tx, store.lockedBinding, store.deferred); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("reconcile: commit: %w", err)
	}
	committed = true
	timing.released()
	if store.deferred {
		return kaname.ErrAccountReconcileSuspended
	}
	return nil
}

// liveMemberStore обновляет участника после ожидания блокировки. Время начала
// транзакции может быть старше уже опубликованной строки. Подготовленные
// команды с подписанным образом используют reconcileStore напрямую.
type liveMemberStore struct{ *reconcileStore }

// Только WithTx добавляет совместимость с прежним источником фактов и outbox.
type legacyForwardStore struct {
	liveMemberStore
	coverage      *catalog.Facts
	deferred      bool
	lockedBinding domain.AccessBindingID
}

func (s *legacyForwardStore) AcquireBindingLock(ctx context.Context, id domain.AccessBindingID) error {
	if err := s.liveMemberStore.AcquireBindingLock(ctx, id); err != nil {
		return err
	}
	s.lockedBinding = id
	return nil
}

// Query the same primary as the diff, under the compatibility barrier.
// The retry signal is returned only after eligible changes have committed.
func (s *legacyForwardStore) DeferredTargets(ctx context.Context, targets []reconcile.MemberCoord) (map[reconcile.MemberCoord]bool, error) {
	payload, err := json.Marshal(targets)
	if err != nil {
		return nil, err
	}
	rows, err := s.tx.Query(ctx, `SELECT kind,target FROM kaname.account_reconcile_scopes($1::jsonb) WHERE held`, payload)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var held map[reconcile.MemberCoord]bool
	for rows.Next() {
		var member reconcile.MemberCoord
		if err := rows.Scan(&member.ObjectType, &member.ObjectID); err != nil {
			return nil, err
		}
		if held == nil {
			held = make(map[reconcile.MemberCoord]bool)
		}
		held[member] = true
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	s.deferred = s.deferred || len(held) > 0
	return held, nil
}

// LocalCatalog is the exact snapshot used to expand the binding selectors.
// A background refresh between LoadBinding and the diff cannot change it.
func (s *legacyForwardStore) LocalCatalog() *catalog.Facts { return s.cat }

// CurrentCoverage is restricted to WithTx above. Its compatibility admission
// holds the global writer barrier shared with catalog publication until commit.
// The catalog reads therefore use the same connection and stable catalog, with
// no new row locks. Never use these facts to emit new access on this replica.
func (s *legacyForwardStore) CurrentCoverage(ctx context.Context, bs reconcile.BindingScope) (*catalog.Facts, reconcile.BindingScope, error) {
	role, ok := s.roleCache[domain.RoleID(bs.RoleID)]
	if !ok || role.Lifecycle.State != domain.RoleLifecycleDeclared {
		return nil, reconcile.BindingScope{}, nil
	}
	if s.coverage == nil {
		halves, err := authorityCatalogSnapshot(ctx, s.tx)
		if err != nil {
			return nil, reconcile.BindingScope{}, err
		}
		facts, err := catalog.NewFacts(halves)
		if err != nil {
			return nil, reconcile.BindingScope{}, err
		}
		s.coverage = facts
	}
	bs.Selectors = s.coverage.MaterializingSelectorsInScope(role.Rules, domain.DeriveFromResourceType(bs.Scope.Type))
	bs.ScopeSelfVerbs = role.Rules.ScopeSelfVerbs(bs.Scope.Type, scopeTypeVerbs(s.coverage, bs.Scope.Type))
	return s.coverage, bs, nil
}

// ReadOnlyRuleMemberStore выдаёт новый function-scoped view, а не меняет обычный
// MatchSelector. Его Labels нельзя изменять или удерживать после расчёта правил.
func (s *legacyForwardStore) ReadOnlyRuleMemberStore() reconcile.ReconcileStore {
	return &readOnlyRuleMemberView{ReconcileStore: s, protected: s.reconcileStore, tx: s.tx, decode: resource_mirror.NewReadOnlyLabelDecoder()}
}

type readOnlyRuleMemberView struct {
	reconcile.ReconcileStore
	protected *reconcileStore
	tx        pgx.Tx
	decode    func([]byte) (map[string]string, error)
}

func (s *readOnlyRuleMemberView) MatchSelector(ctx context.Context, types []string, matchLabels map[string]string) ([]domain.MirrorObject, error) {
	rows, err := resource_mirror.MatchByLabelsReadOnly(ctx, s.tx, types, matchLabels, s.decode)
	if err != nil {
		return nil, err
	}
	out := make([]domain.MirrorObject, 0, len(rows))
	for _, row := range rows {
		out = append(out, mirrorRowToDomain(row))
	}
	return out, nil
}

func (s *readOnlyRuleMemberView) MatchAccessLabelObjects(ctx context.Context, types []string, labels map[string]string, iamDirect bool) ([]domain.MirrorObject, error) {
	return s.protected.MatchAccessLabelObjects(ctx, types, labels, iamDirect)
}

func (s *readOnlyRuleMemberView) MatchMirrorLabelSelectorUnion(ctx context.Context, selectors []domain.RuleSelector) ([]domain.MirrorObject, bool, error) {
	filters := make([]resource_mirror.LabelSelector, 0, len(selectors))
	for _, selector := range selectors {
		filters = append(filters, resource_mirror.LabelSelector{
			ObjectTypes: selector.ObjectTypes,
			Labels:      selector.MatchLabels,
		})
	}
	rows, complete, err := resource_mirror.MatchLabelSelectorUnionReadOnly(ctx, s.tx, filters, s.decode)
	if err != nil || !complete {
		return nil, complete, err
	}
	objects := make([]domain.MirrorObject, 0, len(rows))
	for _, row := range rows {
		objects = append(objects, mirrorRowToDomain(row))
	}
	return objects, true, nil
}

func (s *legacyForwardStore) EmitForwardTupleWrite(ctx context.Context, tuples []domain.MembershipTuple) error {
	return fga_outbox.EmitForwardWriteTx(ctx, s.tx, membershipTuplesToClients(tuples))
}

func (s *legacyForwardStore) EmitColdForwardTupleWrite(ctx context.Context, tuples []domain.MembershipTuple) error {
	return fga_outbox.EmitColdForwardWriteTx(ctx, s.tx, membershipTuplesToClients(tuples))
}

func (s *legacyForwardStore) EmitNativeTupleDelete(ctx context.Context, tuples []domain.MembershipTuple) error {
	return fga_outbox.EmitNativeDeleteTx(ctx, s.tx, membershipTuplesToClients(tuples))
}

// reconcileStore — tx-scoped reconcile.ReconcileStore implementation.
//
// roleCache — памятка ролей на ЖИЗНЬ ОДНОГО прохода (одна транзакция). Веер прохода
// адресуется числом выдач, а роли у них повторяются, поэтому без памятки полный проход
// перечитывал одну и ту же строку роли по разу на выдачу. Внутри одной транзакции ответ
// измениться не может; роль, изменённая в середине прохода, доводится своим собственным
// веером Role.Update — как и до памятки.
type reconcileStore struct {
	decisionAt time.Time
	tx         pgx.Tx
	roleCache  map[domain.RoleID]domain.Role
	// cat — каталожный факт, взятый ОДИН раз на весь проход. Брать его заново
	// на каждой выдаче значило бы допустить проход, собранный из разных
	// моментов времени.
	cat *catalog.Facts
}

// LoadBinding reads the minimal scope/selector/role facts for a binding inside
// the tx. ok=false when the binding row is gone (deleted).
//
// It takes a `SELECT … FOR NO KEY UPDATE` lock on the binding row
// (GetForNoKeyUpdate) as the FIRST statement of the reconcile writer-tx, so two
// concurrent reconcile passes of the same binding serialize on the row-lock
// (system-design ВЗ-1): the second pass blocks here until the first commits its
// diff, then sees the already-materialized member (no status change → idempotent
// skip) and emits no duplicate fga_outbox tuples. The expiry path (ExpireBinding)
// keeps its CAS guard (RevokeExpiredBinding) and ALSO benefits from the lock taken
// here. Почему режим именно NO KEY (и что это не ослабляет) — в godoc
// GetForNoKeyUpdate: он не конфликтует с `FOR KEY SHARE` дочерних вставок, поэтому
// аддитивный форвард пути создания больше не стоит в очереди за фоновым проходом.
func (s *reconcileStore) LoadBinding(ctx context.Context, bindingID domain.AccessBindingID) (reconcile.BindingScope, bool, error) {
	return s.loadBinding(ctx, bindingID, lockNoKeyUpdate)
}

// LoadBindingForForward — те же факты выдачи, что LoadBinding, под замком строки
// `FOR KEY SHARE`, — чтение аддитивного форварда (reconcile.ReconcileBindingForward).
//
// ЗАЧЕМ ЗАМОК (kaname#919). Форвард решает «выдача жива» этим чтением и пишет
// члена, реестр и строку журнала позже, в той же транзакции. Снятие выдачи —
// истечение срока — читает набор членов, чтобы снять их кортежи; члены форварда,
// легшие после этого чтения, снимать было бы некому. Замок делает решение «жива»
// верным до коммита: снятие берёт строку `FOR UPDATE`
// (LockBindingForDeactivation), а это единственный режим, конфликтующий с
// `FOR KEY SHARE`. Поэтому снятие ждёт коммита форварда и видит его членов, а
// форвард, пришедший после снятия, дождётся его коммита и прочитает REVOKED. Тем же
// режимом `FOR UPDATE` выдачи запирает отзыв по снятию регистрации объекта
// (`UnregisteredKeyStore.ActiveBindingsNamingKey`, kaname#963, F1): член, реестр
// выпущенного и факт не пишутся для выдачи, отзыв которой уже прочитал реестр.
//
// ПОЧЕМУ ИМЕННО `FOR KEY SHARE`. Полный проход держит строку `FOR NO KEY UPDATE`
// (GetForNoKeyUpdate), и с `FOR KEY SHARE` этот режим совместим — форвард пути
// создания по-прежнему не встаёт в очередь за фоновым полным проходом
// (TestReconcileForward_07_DoesNotQueueBehindInFlightFullPass). Тот же режим
// дочерние вставки форварда и так брали на этой строке проверкой внешнего ключа;
// новым здесь стал только МОМЕНТ — до решения, а не после него.
func (s *reconcileStore) LoadBindingForForward(ctx context.Context, bindingID domain.AccessBindingID) (reconcile.BindingScope, bool, error) {
	return s.loadBinding(ctx, bindingID, lockKeyShare)
}

// LoadBindingsForForward — те же факты BindingScope, что LoadBindingForForward, для
// ЦЕЛОГО НАБОРА выдач — за ТРИ обращения к базе всего (строки выдач, их субъекты,
// их РАЗЛИЧНЫЕ роли), а не по три на выдачу.
//
// ЗАЧЕМ. Веер материализации адресуется числом ВЫДАЧ, совпавших с одним объектом, а не
// числом объектов: меняется ровно один объект, но кандидатов у него столько, сколько
// выдач покрывает его область. Перепись по дереву выдач стенда (8267 объектов зеркала,
// предикат — та же SQL-форма, что у SelectorBindingsMatchingObject) дала p50 = 9
// кандидатов, p95 = 19, p99 = 226, максимум 227. Поштучное чтение превращало хвост в 454
// последовательных обращения внутри ОДНОЙ транзакции пост-коммитного прохода, то есть
// стоимость видимости своего свежего ресурса росла линейно с числом выдач соседей.
// Замер (testcontainers PG16, 15 проходов на размер): 9 выдач — p50 14.6 мс, 227 выдач —
// p50 349.1 мс, то есть ~1.5 мс на выдачу.
//
// ЗАМОК. Строки выдач берутся `FOR KEY SHARE` одним оператором в порядке `id` — тот
// же режим и то же основание, что у одиночного LoadBindingForForward (kaname#919):
// снятие выдачи (истечение срока, LockBindingForDeactivation; отзыв по снятию
// регистрации, kaname#963, F1) не может прочитать набор членов и реестр, пока
// форвард, решивший «выдача жива», не зафиксировал своих. С полным проходом
// (`FOR NO KEY UPDATE`) режим совместим, advisory-замка путь не берёт (см.
// reconcile/forward.go «LOCK CHOICE»). Порядок `id` — общий для всех выдач веера и
// тот же, что у отзыва по снятию регистрации: подмножества одного порядка инверсии
// не дают, кольца ожидания нет. Проекция BindingScope собирается тем
// же bindingScopeFrom, что и у поштучного чтения, поэтому пакетный и одиночный пути
// выводят ПОБАЙТОВО те же факты.
// Отсутствующая выдача (удалена) просто не попадает в карту — ровно как ok=false у
// одиночного чтения; отсутствующая роль трактуется как «нет покрытия», а не как ошибка.
func (s *reconcileStore) LoadBindingsForForward(ctx context.Context, ids []domain.AccessBindingID) (map[domain.AccessBindingID]reconcile.BindingScope, error) {
	out := make(map[domain.AccessBindingID]reconcile.BindingScope, len(ids))
	if len(ids) == 0 {
		return out, nil
	}
	raw := make([]string, 0, len(ids))
	seen := make(map[domain.AccessBindingID]struct{}, len(ids))
	for _, id := range ids {
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		raw = append(raw, string(id))
	}
	rows, err := s.tx.Query(ctx,
		fmt.Sprintf(`SELECT %s FROM access_bindings WHERE id = ANY($1) ORDER BY id ASC %s`, abCols, lockKeyShare), raw)
	if err != nil {
		return nil, fmt.Errorf("reconcile: load bindings batch: %w", err)
	}
	bindings := make([]domain.AccessBinding, 0, len(raw))
	roleIDs := make([]string, 0, len(raw))
	roleSeen := make(map[domain.RoleID]struct{}, len(raw))
	for rows.Next() {
		b, serr := scanAB(rows)
		if serr != nil {
			rows.Close()
			return nil, fmt.Errorf("reconcile: scan binding batch row: %w", serr)
		}
		bindings = append(bindings, b)
		if _, dup := roleSeen[b.RoleID]; !dup {
			roleSeen[b.RoleID] = struct{}{}
			roleIDs = append(roleIDs, string(b.RoleID))
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("reconcile: load bindings batch: %w", err)
	}

	// Субъекты — ОДНИМ обращением на весь набор: разворачивание судит каждого
	// субъекта выдачи, а не проекцию первого (kaname#880).
	bindingIDs := make([]domain.AccessBindingID, 0, len(bindings))
	for _, b := range bindings {
		bindingIDs = append(bindingIDs, b.ID)
	}
	subjects, err := (&abReader{tx: s.tx}).ListSubjectsForBindings(ctx, bindingIDs)
	if err != nil {
		return nil, fmt.Errorf("reconcile: load binding subjects batch: %w", err)
	}
	for i := range bindings {
		bindings[i].Subjects = subjects[bindings[i].ID]
	}

	// Роли — ОДНИМ обращением по различным идентификаторам. Их у веера заметно меньше,
	// чем выдач (на стенде при 227 кандидатах различных ролей 194, при медианных 9 —
	// четыре), но главное здесь не сжатие, а то, что число обращений перестаёт зависеть
	// от размера веера.
	roles := make(map[domain.RoleID]domain.Role, len(roleIDs))
	if len(roleIDs) > 0 {
		loaded, rerr := loadRolesWithLifecycle(ctx, s.tx, roleIDs)
		if rerr != nil {
			return nil, rerr
		}
		roles = loaded
	}

	for _, b := range bindings {
		// Роль, удалённая из-под выдачи, — «нет покрытия» (пустая доменная роль), тот же
		// исход, что у одиночного чтения: реконсайлер не эмитит кортежей, а не падает.
		out[b.ID] = s.bindingScope(b, roles[b.RoleID])
	}
	return out, nil
}

// loadBinding — общий читатель LoadBinding (lockNoKeyUpdate) и
// LoadBindingForForward (lockKeyShare); режим — закрытый набор rowLock
// (access_binding_repo.go). Проекция BindingScope ОДИНАКОВА в обоих режимах —
// различается лишь замок строки, — поэтому полный проход и форвард выводят одни и
// те же факты области, селекторов и субъектов.
func (s *reconcileStore) loadBinding(ctx context.Context, bindingID domain.AccessBindingID, lock rowLock) (reconcile.BindingScope, bool, error) {
	r := &abReader{tx: s.tx}
	var (
		b   domain.AccessBinding
		err error
	)
	switch lock {
	case lockNoKeyUpdate:
		b, err = r.GetForNoKeyUpdate(ctx, bindingID)
	case lockKeyShare:
		b, err = r.GetForKeyShare(ctx, bindingID)
	default:
		return reconcile.BindingScope{}, false, fmt.Errorf("reconcile: unknown binding row-lock mode %q", lock)
	}
	if err != nil {
		if errors.Is(err, iamerr.ErrNotFound) {
			return reconcile.BindingScope{}, false, nil
		}
		return reconcile.BindingScope{}, false, err
	}
	// Субъекты — весь перечень (kaname#880): строка выдачи несёт лишь проекцию
	// первого. Чтение — в той же транзакции и после строчного замка полного пути.
	if b.Subjects, err = r.ListSubjects(ctx, bindingID); err != nil {
		return reconcile.BindingScope{}, false, fmt.Errorf("load binding subjects %s: %w", bindingID, err)
	}

	// Role permissions (verb-bundle) — read inside the tx so the tier derivation
	// is consistent with the binding row read. Memoized per-tx (roleCache): a fan-out
	// pass reads the SAME role once per pass instead of once per binding, and within one
	// tx the answer cannot differ. A role changed mid-pass is re-materialized by its own
	// Role.Update fan-out, exactly as before.
	role, err := s.role(ctx, b.RoleID)
	if err != nil {
		// A dangling role (deleted out from under the binding) leaves no perms —
		// the reconciler then emits no tuples (membership stays non-ACTIVE). Treat
		// a missing role as "no coverage" rather than a hard error so a stale
		// mirror event does not crash the worker.
		if !errors.Is(err, iamerr.ErrNotFound) {
			return reconcile.BindingScope{}, false, fmt.Errorf("load role %s: %w", b.RoleID, err)
		}
	}

	return s.bindingScope(b, role), true, nil
}

// role reads a role inside the tx, memoized for the lifetime of THIS pass. The per-binding
// full path (reconcileBindingForObject) fans out over the same candidate set as the
// forward path and re-read the SAME role row once per binding; the memo makes that read
// O(distinct roles) instead of O(bindings). A not-found role is memoized too (as "no
// coverage"), so a dangling role does not turn into a per-binding round-trip either.
func (s *reconcileStore) role(ctx context.Context, id domain.RoleID) (domain.Role, error) {
	if s.roleCache == nil {
		s.roleCache = make(map[domain.RoleID]domain.Role)
	}
	if ro, ok := s.roleCache[id]; ok {
		return ro, nil
	}
	// Читается ТЕМ ЖЕ загрузчиком, что пакетный путь: жизненное состояние роли
	// решает, даёт ли она покрытие (kacho#1913), и два оператора об одном предмете
	// разошлись бы молча — на живой роли они отвечают одинаково.
	loaded, err := loadRolesWithLifecycle(ctx, s.tx, []string{string(id)})
	if err != nil {
		return domain.Role{}, err
	}
	ro, ok := loaded[id]
	if !ok {
		s.roleCache[id] = domain.Role{}
		return domain.Role{}, iamerr.Wrapf(iamerr.ErrNotFound, "Role %s not found", id)
	}
	s.roleCache[id] = ro
	return ro, nil
}

// loadRolesWithLifecycle — роли ВМЕСТЕ с их жизненным состоянием.
//
// Единственный загрузчик роли на пути реконсиляции, и это решение: состояние
// решает, даёт ли роль покрытие вообще (`bindingScopeFrom`), поэтому загрузчик,
// его не читающий, отдал бы снятую роль неотличимой от объявленной.
//
// `roleCols` состояния не несёт НАМЕРЕННО: тот же перечень читают пути ответа
// операции, а ответ операции жизненного состояния не вычисляет (§2.6 приёмки).
// Поэтому живость дочитывается ОТДЕЛЬНОЙ колонкой здесь, а не добавляется туда.
//
// ЗАМОК. Строки ролей читаются под `FOR KEY SHARE` в порядке id до конца транзакции
// прохода (kaname#963, F4). Имя объекта в `resourceNames` правила — второй путь, по
// которому выдача получает ключ (первый — цель, его держит замок строки выдачи).
// Снятие регистрации вычёркивает имя под `FOR UPDATE` строки роли
// (`RolesNamingKeySQL`) — единственным режимом, с которым `FOR KEY SHARE` конфликтует.
// Поэтому одно ждёт другого: либо снятие ждёт фиксации прохода, и его пост-фиксационный
// проход по объекту снимает записанное; либо проход ждёт фиксации снятия и читает роль
// уже без имени (запирающее чтение отдаёт последнюю зафиксированную версию строки).
// С `FOR NO KEY UPDATE` правки роли и с `FOR KEY SHARE` вставок членов режим не
// конфликтует, так что проходы по-прежнему не встают в очередь за правкой роли.
func loadRolesWithLifecycle(ctx context.Context, tx pgx.Tx, ids []string) (
	map[domain.RoleID]domain.Role, error,
) {
	return loadRolesWithLifecycleMode(ctx, tx, ids, lockKeyShare)
}

// kaname#1034: snapshot staging читает без прежних row locks; apply защищён epochs.
func loadRolesWithLifecycleMode(ctx context.Context, tx pgx.Tx, ids []string, lock rowLock) (map[domain.RoleID]domain.Role, error) {
	out := make(map[domain.RoleID]domain.Role, len(ids))
	if len(ids) == 0 {
		return out, nil
	}
	rows, err := tx.Query(ctx,
		fmt.Sprintf(`SELECT %s, live, ARRAY(SELECT rule_fp FROM kaname.role_rule_selectors s WHERE s.role_id=roles.id LIMIT 4097) FROM roles WHERE id = ANY($1) ORDER BY id %s`, roleCols, lock), ids)
	if err != nil {
		return nil, fmt.Errorf("reconcile: load roles: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var live bool
		var storedFPs []string
		ro, serr := scanRoleWithTrailing(rows, &live, &storedFPs)
		if serr != nil {
			return nil, fmt.Errorf("reconcile: scan role row: %w", serr)
		}
		if len(storedFPs) > 4096 {
			return nil, fmt.Errorf("reconcile: selector read limit")
		}
		ro.Rules = domain.RulesForStoredSelectorLayout(ro.Rules, storedFPs)
		ro.Lifecycle.State = domain.RoleLifecycleDeclared
		if !live {
			ro.Lifecycle.State = domain.RoleLifecycleWithdrawn
		}
		out[ro.ID] = ro
	}
	if rerr := rows.Err(); rerr != nil {
		return nil, fmt.Errorf("reconcile: load roles: %w", rerr)
	}
	return out, nil
}

// bindingScopeFrom — ЕДИНСТВЕННАЯ точка вывода BindingScope из строки выдачи и её роли.
// Ею пользуются и поштучное чтение (loadBinding), и пакетное (LoadBindingsForForward),
// поэтому пакетный путь не может разойтись с одиночным ни в одном факте.
func bindingScopeFrom(cat *catalog.Facts, b domain.AccessBinding, role domain.Role) reconcile.BindingScope {
	// СНЯТАЯ роль даёт ровно то же, что РОЛЬ, УДАЛЁННАЯ из-под выдачи, — «нет
	// покрытия» (kacho#1913). Правила у неё целы: отзыв есть ПОМЕТКА, и `rules`
	// остаются прежними навсегда. Оставь их читаться — и реконсайлер вычислит
	// непустой желаемый состав, а вставку отвергнет
	// `access_binding_target_members_role_live_fk`; `23503` в этой полосе не
	// классифицируется нигде и унесёт проход целиком.
	//
	// Пропуск верен и ПО СУЩЕСТВУ: снятая роль не даёт НИЧЕГО, значит желаемый
	// состав у неё пуст. Выдача при этом ПЕРЕЖИВАЕТ снятие намеренно (§2.4
	// приёмки) — она факт прошлого, который платформа объясняет; и оживление
	// возвращает роль в множество само, поэтому своего восстановителя составу
	// цели заводить не нужно.
	//
	// Решение стоит ЗДЕСЬ, в единственной точке вывода, а не в двух операторах
	// чтения: разойдясь, они дали бы пакетному и поштучному пути разные ответы об
	// одной выдаче — и разошлись бы молча, потому что на живой роли отвечают
	// одинаково.
	// Признак — «состояние НЕ равно „объявлена"», а не «равно „снята"», и это
	// FAIL-CLOSED намеренно. Нулевое состояние означает «роль прочитана не тем
	// загрузчиком», и читать его как «объявлена» значило бы материализовать право
	// по молчанию. Сегодня оба пути идут через `loadRolesWithLifecycle`, поэтому
	// нулевого состояния здесь не бывает; но ошибка следующего вызывающего
	// обязана стоить потери покрытия, а не выдачи лишнего.
	if role.Lifecycle.State != domain.RoleLifecycleDeclared {
		role = domain.Role{ID: role.ID}
	}
	var selectors []domain.RuleSelector
	if cat == nil {
		selectors = role.Rules.MaterializingSelectorsInScope(b.Scope)
	} else {
		selectors = cat.MaterializingSelectorsInScope(role.Rules, b.Scope)
	}
	scopeSelf := role.Rules.ScopeSelfVerbs(string(b.ResourceType), scopeTypeVerbs(cat, string(b.ResourceType)))
	// Сужение СИСТЕМНОМУ КЛАССУ до чтения (Р4, SC-23) делает разворачивание —
	// по КАЖДОМУ субъекту выдачи (reconcile/subjects.go, kaname#880), той же
	// границей, что форма вердикта на строке субъекта
	// (`relverdict.classVerbFilterSQL`). Здесь сужать по выдаче целиком нельзя:
	// человек той же выдачи потерял бы глаголы правила, а признак «выдача
	// классу» по первому субъекту зависел бы от порядка перечня.
	return reconcile.BindingScope{
		BindingID: b.ID,
		Scope:     scopeAnchorFor(b),
		Subjects:  bindingSubjects(b),
		// RBAC explicit-model 2026 P4 (КФ-3): the dynamic membership source is the
		// role's UNIFIED materializing selectors — ARM_ANCHOR(all) + ARM_NAMES +
		// ARM_LABELS. Empty for a thin (legacy permissions-only) role → no
		// materialized members.
		//
		// SCOPE-AWARE (issue kacho-iam#224 / D-8a / D-9): a wildcard `*.*` rule expands to the
		// full materializable type set ONLY for a BOUNDED scope (ACCOUNT/PROJECT) so
		// the owner becomes an explicit per-object admin on the account's content; a
		// GLOBAL/CLUSTER `*.*` binding (cluster super-admin) yields no content
		// selectors — it is served by the D-9 flat short-circuit, never per-object.
		Selectors: selectors,
		// Scope-self verbs (D-7 / КФ-3 / C-01): the role's verbs that apply to the
		// binding's OWN scope resource-type, so the reconciler materializes the tier
		// (+ verb-bearing v_*) tuple on the scope object itself (the write-authz /
		// no-access-loss anchor the removed binding-time anchor emit produced).
		ScopeSelfVerbs: scopeSelf,
		// Target — the per-object least-privilege selection (F8, IAM-1-21). When
		// Target.Resources is non-empty the reconciler materializes ONLY the listed
		// objects (never the whole scope). Read from the persisted access_bindings.target
		// column by scanAB (relverdict.DecodeTarget). AllInScope/empty ⇒ whole-anchor grant.
		Target: b.Target,
		RoleID: string(b.RoleID),
		// Политика роли — из той же строки, тем же единственным выводом: от
		// владельца роли зависит, влечёт ли правка удаление (kaname#1006).
		Policy: domain.PolicyOfRole(role.IsSystem, role.OwnerModule),
		Active: b.Status == domain.AccessBindingStatusActive,
	}
}

// AcquireBindingLock takes pg_advisory_xact_lock(hashtext(binding_id)) on the
// reconcile writer-tx (КФ-1). xact-scoped → auto-released on commit/rollback (never
// pool-scoped). Concurrent reconcile passes of the same binding block here until the
// holder commits, then see the already-materialized member (idempotent skip).
func (s *reconcileStore) AcquireBindingLock(ctx context.Context, bindingID domain.AccessBindingID) error {
	if _, err := s.tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext($1))`, string(bindingID)); err != nil {
		return fmt.Errorf("reconcile: advisory-lock binding %s: %w", bindingID, err)
	}
	return nil
}

// AcquireBindingLocks берёт advisory-замки всего набора ОДНИМ обращением и В
// ПЕРЕДАННОМ ПОРЯДКЕ.
//
// Порядок держится формой запроса, а не надеждой на план: набор разворачивается с
// порядковым номером в MATERIALIZED-подзапросе, а функция вызывается уже над его
// строками. Без материализации планировщик вправе вычислить функцию до сортировки,
// и глобально согласованный порядок захвата — то единственное, ради чего этот метод
// существует, — исчез бы молча.
//
// Одним обращением, а не циклом: у веера объекта p99 = 226 выдач-кандидатов, и
// поштучный захват стоил бы столько же последовательных обращений внутри одной
// транзакции. Прежний путь платил ровно это.
func (s *reconcileStore) AcquireBindingLocks(ctx context.Context, bindingIDs []domain.AccessBindingID) error {
	if len(bindingIDs) == 0 {
		return nil
	}
	keys := make([]string, 0, len(bindingIDs))
	for _, id := range bindingIDs {
		keys = append(keys, string(id))
	}
	if _, err := s.tx.Exec(ctx, `
		WITH ordered AS MATERIALIZED (
		    SELECT u.id
		      FROM unnest($1::text[]) WITH ORDINALITY AS u(id, ord)
		     ORDER BY u.ord
		)
		SELECT pg_advisory_xact_lock(hashtext(id)) FROM ordered`, keys); err != nil {
		return fmt.Errorf("reconcile: advisory-lock %d bindings: %w", len(keys), err)
	}
	return nil
}

// LockBindingsSQL — замок строк выдач набора ($1 — их id), режим тот же, что
// у LoadBinding (`GetForNoKeyUpdate`). LockRolesOfBindingsSQL — замок строк их ролей,
// режим тот же, что у loadRolesWithLifecycle. Порядок захвата задаёт `ORDER BY id`:
// узел замка стоит над сортировкой, поэтому строки запираются в порядке id.
// Экспортированы ради пробы порядка (kaname#974): она судит этот самый текст.
const (
	LockBindingsSQL = `SELECT b.id FROM kaname.access_bindings b
		  WHERE b.id = ANY($1)
		  ORDER BY b.id
		    FOR NO KEY UPDATE`
	LockRolesOfBindingsSQL = `SELECT r.id FROM kaname.roles r
		  WHERE r.id IN (SELECT b.role_id FROM kaname.access_bindings b WHERE b.id = ANY($1))
		  ORDER BY r.id
		    FOR KEY SHARE OF r`
)

// LockBindingsAndRoles — строки выдач набора, затем строки их ролей, каждый род одним
// оператором в порядке id и до первой записи прохода (kaname#974, контракт — у порта).
// Выдача, которой нет, просто не запирается: её LoadBinding вернёт ok=false.
func (s *reconcileStore) LockBindingsAndRoles(ctx context.Context, bindingIDs []domain.AccessBindingID) error {
	if len(bindingIDs) == 0 {
		return nil
	}
	ids := make([]string, 0, len(bindingIDs))
	for _, id := range bindingIDs {
		ids = append(ids, string(id))
	}
	if _, err := s.tx.Exec(ctx, LockBindingsSQL, ids); err != nil {
		return fmt.Errorf("reconcile: lock %d binding rows: %w", len(ids), err)
	}
	if _, err := s.tx.Exec(ctx, LockRolesOfBindingsSQL, ids); err != nil {
		return fmt.Errorf("reconcile: lock roles of %d bindings: %w", len(ids), err)
	}
	return nil
}

// MatchAllInScope returns the mirror objects of the given types NARROWED to the binding's
// containment scope (ARM_ANCHOR/`all`, P4) — no label filter. The scope is pushed into the
// SQL (resource_mirror.AllByTypes) as a PROVEN SUPERSET of the use-case's IsContainedIn
// re-verify, so the reconciler receives O(scope) rows instead of O(cluster mirror). The Go
// IsContainedIn re-verify STAYS authoritative — this only PRE-filters (over-broad is safe).
func (s *reconcileStore) MatchAllInScope(ctx context.Context, types []string, scope domain.ScopeAnchor) ([]domain.MirrorObject, error) {
	if len(types) == 0 {
		return nil, nil
	}
	rows, err := resource_mirror.AllByTypes(ctx, s.tx, types, scope.Type, scope.ID)
	if err != nil {
		return nil, err
	}
	out := make([]domain.MirrorObject, 0, len(rows))
	for _, row := range rows {
		out = append(out, mirrorRowToDomain(row))
	}
	return out, nil
}

// MatchByIDs returns the mirror objects of the given types whose object_id ∈ ids
// (ARM_NAMES, P4). An id not yet in the mirror is absent (PENDING — the forward path
// picks it up on its RegisterResource).
func (s *reconcileStore) MatchByIDs(ctx context.Context, types, ids []string) ([]domain.MirrorObject, error) {
	if len(types) == 0 || len(ids) == 0 {
		return nil, nil
	}
	rows, err := resource_mirror.ByTypesAndIDs(ctx, s.tx, types, ids)
	if err != nil {
		return nil, err
	}
	out := make([]domain.MirrorObject, 0, len(rows))
	for _, row := range rows {
		out = append(out, mirrorRowToDomain(row))
	}
	return out, nil
}

// MatchAllInScopeIAMDirect returns the IAM-OWN objects of the given iam-direct types
// (iam.project/iam.account + content) read SAME-DB, NARROWED to the binding's containment
// scope (ARM_ANCHOR/`all`, P4). Like MatchAllInScope it pushes the scope into the per-type
// SQL as a PROVEN SUPERSET of the IsContainedIn re-verify (which still runs), so the anchor
// arm no longer scans EVERY iam-native row of the type cluster-wide.
func (s *reconcileStore) MatchAllInScopeIAMDirect(ctx context.Context, types []string, scope domain.ScopeAnchor) ([]domain.MirrorObject, error) {
	return s.iamDirectQuery(ctx, types, "", nil, scope)
}

// MatchCreatedByIAMDirect — объекты типов `types` в области `scope`, созданные
// учётками `creators` (kaname#1003, контракт — у порта). Предикат области — тот же
// `iamDirectScopePredicate`, что у ветви якоря; создатель — равенством вида и
// вхождением id, чтобы отбор шёл по частичному индексу
// `service_accounts_creator_idx (account_id, created_by_id) WHERE created_by_type =
// 'service_account'`. Все идентификаторы запроса — литералы закрытой карты.
func (s *reconcileStore) MatchCreatedByIAMDirect(ctx context.Context, types []string, scope domain.ScopeAnchor, creators []string) ([]domain.MirrorObject, error) {
	if len(types) == 0 || len(creators) == 0 {
		return nil, nil
	}
	var out []domain.MirrorObject
	for _, t := range types {
		spec, ok := iamDirectScanSpecs[t]
		if !ok || spec.creatorIDCol == "" {
			continue
		}
		q, args := matchCreatedBySQL(spec, scope, creators)
		rows, err := s.tx.Query(ctx, q, args...)
		if err != nil {
			return nil, fmt.Errorf("reconcile: iam-direct %s by creator: %w", spec.objectType, err)
		}
		objs, serr := scanIAMDirect(rows, spec.objectType, false)
		if serr != nil {
			return nil, serr
		}
		out = append(out, objs...)
	}
	return out, nil
}

// matchCreatedBySQL — текст и доводы отбора по создателю для одного вида.
// Отдельной функцией ради пробы плана (DoD S1 п.8 приёмки kaname#1003): `EXPLAIN`
// обязан судить ТОТ ЖЕ текст, которым отбирает проход, а не выписанную копию.
func matchCreatedBySQL(spec iamDirectScanSpec, scope domain.ScopeAnchor, creators []string) (string, []any) {
	q := "SELECT o.id, " + spec.accountsExpr() + ", " + spec.parentProjectExpr + ", " + spec.creator() +
		" FROM " + spec.table + " o"
	if spec.join != "" {
		q += " " + spec.join
	}
	where := "o.created_by_type = 'service_account' AND " + spec.creatorIDCol + " = ANY($1)"
	args := []any{creators}
	// Область — тем же надмножеством IsContainedIn, что у ветви якоря, но СКАЛЯРНЫМ
	// равенством колонки аккаунта, где вид его объявляет: так предикат ложится
	// на первую колонку индекса «аккаунт, создатель».
	switch scope.Type {
	case "account":
		if spec.parentAccountExpr != "" {
			where += " AND " + spec.parentAccountExpr + " = $2"
		} else {
			where += " AND $2 = ANY(" + spec.accountsExpr() + ")"
		}
		args = append(args, scope.ID)
	case "project":
		where += " AND " + spec.parentProjectExpr + " = $2"
		args = append(args, scope.ID)
	}
	return q + " WHERE " + where + " ORDER BY o.id ASC", args
}

// MatchByIDsIAMDirect returns the IAM-OWN objects of the given iam-direct types
// whose id ∈ ids (ARM_NAMES, P4). The names arm is already narrow (specific ids) AND a
// foreign-scope match is a WANTED REJECTED-containment signal (cross-scope injection audit),
// so it is LEFT UNSCOPED — the reconciler still re-verifies + audits it.
func (s *reconcileStore) MatchByIDsIAMDirect(ctx context.Context, types, ids []string) ([]domain.MirrorObject, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	return s.iamDirectQuery(ctx, types, "ids", ids, domain.ScopeAnchor{})
}

// iamDirectScanSpec describes how to read ONE iam-direct (D6) native table for the
// ARM_ANCHOR/ARM_NAMES arms and stamp its containment parents. The SELECT yields
// EXACTLY three columns in order: id, parent_account_id, parent_project_id — so the
// SAME IsContainedIn predicate decides account/project/cluster containment for every
// iam-native type. table/objectType/parentExpr are FIXED literals (never user input).
//
//   - iam.project  → parent_account = projects.account_id, parent_project = own id.
//   - iam.account  → parent_account = own id, parent_project = ” (account is contained
//     in account:<self> + cluster only).
//   - iam.role / iam.group / iam.serviceAccount — account-scoped content;
//     parent_account = account_id (COALESCED through the owning project for a
//     project-scoped role/SA so the account-scoped owner binding still contains it),
//     parent_project = project_id (NULL → ”).
//   - iam.user — аккаунты берутся из kaname.memberships, а НЕ из колонки строки
//     (kacho#1172); их бывает несколько, поэтому источник назван parentAccountsExpr.
//   - iam.accessBinding — scoped by (resource_type, resource_id): account-scoped →
//     parent_account; project-scoped → parent_project (+ its account via the projects
//     join); cluster-scoped → neither (contained only in cluster scope).
type iamDirectScanSpec struct {
	objectType string
	table      string
	// parentAccountExpr — СКАЛЯРНОЕ выражение над псевдонимом `o` (и `p`, если
	// задан join), дающее ЕДИНСТВЕННЫЙ аккаунт объекта из его СОБСТВЕННОЙ строки.
	// Пусто ровно тогда, когда принадлежность аккаунту не является свойством
	// строки (iam.user — она выражена связью, см. parentAccountsExpr).
	//
	// Поле остаётся отдельным от plural-формы, потому что у него есть свой
	// читатель: гейт согласия источников цепи областей сверяет ИМЕННО
	// колонку-указатель собственной строки (scopeedgesource_gate_test.go), и
	// каноническая форма ниже эту колонку в себе прячет.
	parentAccountExpr string
	// parentAccountsExpr — выражение, дающее ВЕСЬ набор аккаунтов объекта как
	// text[]. Задаётся там, где аккаунтов бывает больше одного и скалярная форма
	// их не выражает by construction. Ровно одно из двух полей непусто; инвариант
	// держит проба TestIAMDirectSpec_AccountSourceIsDeclaredExactlyOnce.
	parentAccountsExpr string
	parentProjectExpr  string
	// join is an optional LEFT JOIN clause (e.g. resolve a project's account_id).
	join string
	// creatorExpr — ссылка на субъекта-СОЗДАТЕЛЯ объекта в форме субъекта модели
	// (`service_account:<id>`, `user:<id>`), пустая строка — создатель не записан
	// (kaname#1003, Р4). Пусто у вида, факт создателя которого не хранится:
	// селектор создателя такой объект не выбирает никогда (сторона отказа).
	creatorExpr string
	// creatorIDCol — колонка идентификатора создателя-учётки для отбора по индексу
	// «аккаунт, создатель» (`service_accounts_creator_idx`); пусто — факт создателя
	// у вида не хранится.
	creatorIDCol string
}

// creator — выражение создателя вида либо пустая строка.
func (s iamDirectScanSpec) creator() string {
	if s.creatorExpr != "" {
		return s.creatorExpr
	}
	return "''"
}

// accountsExpr — КАНОНИЧЕСКАЯ форма источника аккаунтов: SQL-выражение типа
// text[] над псевдонимом `o` (+ `p`, если задан join).
//
// Проекция, сужение по области и обратный подбор по якорю обязаны читать
// один источник аккаунтов. Для iam.user и массив, и EXISTS в узком обходе
// используют userAccountRows. Расхождение источников нарушило бы полноту
// набора для IsContainedIn и могло бы остаться незаметным на одном аккаунте.
//
// Пустые строки из набора вычищаются здесь же: «аккаунта нет» обязано быть
// ОТСУТСТВИЕМ элемента, иначе область с пустым идентификатором совпала бы с
// объектом, у которого аккаунта нет вовсе.
func (s iamDirectScanSpec) accountsExpr() string {
	if s.parentAccountsExpr != "" {
		return s.parentAccountsExpr
	}
	return "ARRAY_REMOVE(ARRAY[COALESCE(" + s.parentAccountExpr + ", '')], '')"
}

// Список аккаунтов и проверка принадлежности при обходе привязки читают
// одни и те же строки. Фильтр по аккаунту можно применить до сборки массива.
const userAccountRows = "SELECT m.account_id FROM kaname.memberships m" +
	" WHERE m.user_id = o.id AND COALESCE(m.account_id, '') <> ''"

// iamDirectScanSpecs — the closed, per-type read plan. All identifiers are literals.
var iamDirectScanSpecs = map[string]iamDirectScanSpec{
	"iam.project": {
		objectType: "iam.project", table: "kaname.projects",
		parentAccountExpr: "o.account_id", parentProjectExpr: "o.id",
	},
	"iam.account": {
		objectType: "iam.account", table: "kaname.accounts",
		parentAccountExpr: "o.id", parentProjectExpr: "''",
	},
	// account-scoped content (a role may also be project-scoped; a service
	// account is account-scoped only — её проектная колонка снята вместе с
	// полем контракта, писателя у неё не было).
	"iam.role": {
		objectType: "iam.role", table: "kaname.roles",
		// A project-scoped role has account_id NULL → resolve it through its project.
		parentAccountExpr: "COALESCE(o.account_id, p.account_id, '')",
		parentProjectExpr: "COALESCE(o.project_id, '')",
		join:              "LEFT JOIN kaname.projects p ON p.id = o.project_id",
	},
	"iam.group": {
		objectType: "iam.group", table: "kaname.groups",
		parentAccountExpr: "o.account_id", parentProjectExpr: "''",
	},
	"iam.serviceAccount": {
		objectType: "iam.serviceAccount", table: "kaname.service_accounts",
		parentAccountExpr: "o.account_id", parentProjectExpr: "''",
		// Факт создателя (kaname#1003, Р4): вид и id создателя — в форме субъекта
		// модели, тем же написанием, что `domain.FGASubjectRef`.
		creatorExpr:  "COALESCE(o.created_by_type || ':' || o.created_by_id, '')",
		creatorIDCol: "o.created_by_id",
	},
	// ЛИЧНОСТЬ — аккаунты из СВЯЗИ, а не из колонки строки (kacho#1172).
	//
	// `kaname.users.account_id` называет ОДИН аккаунт человека из многих:
	// принадлежность стала отдельной связью (kacho#470/#471), и цепь областей читает
	// её из `kaname.memberships` с kacho#944. Колонка при этом осталась
	// легаси-полем перехода — её не правит ни исключение из аккаунта (kacho#1127), ни
	// приглашение во второй, — поэтому опора на неё давала выдаче ДВА неверных
	// исхода сразу: второй аккаунт не находил своего человека, а первый
	// продолжал накрывать исключённого.
	//
	// Полнота источника — та же, что у ветви (4a) цепи: строка И ЕСТЬ связь
	// (`memberships.id` первичный ключ, пара уникальна, 470001), поэтому обойти
	// строку и получить членство нельзя ни через API, ни через посев.
	//
	// Состояние членства НЕ ЧИТАЕТСЯ — дословно то же решение, что в ветви (4a):
	// звено есть указатель ВВЕРХ, а не выдача. Приглашённый обязан быть достижим
	// распорядителю аккаунта, куда его пригласили, иначе приглашение нельзя ни
	// прочитать, ни отозвать до первого входа приглашённого.
	"iam.user": {
		objectType: "iam.user", table: "kaname.users",
		parentAccountsExpr: "ARRAY(" + userAccountRows + " ORDER BY m.account_id)",
		parentProjectExpr:  "''",
	},
	// access_binding is scoped by (resource_type, resource_id): map the scope anchor
	// onto the containment parents so the owner binding contains the bindings of its
	// account/projects (a cluster-scoped binding stays cluster-only — both empty).
	"iam.accessBinding": {
		objectType: "iam.accessBinding", table: "kaname.access_bindings",
		parentAccountExpr: "CASE WHEN o.resource_type = 'account' THEN o.resource_id ELSE COALESCE(p.account_id, '') END",
		parentProjectExpr: "CASE WHEN o.resource_type = 'project' THEN o.resource_id ELSE '' END",
		join:              "LEFT JOIN kaname.projects p ON o.resource_type = 'project' AND p.id = o.resource_id",
	},
}

// iamDirectScopePredicate builds the ANCHOR-arm scope narrowing for one iam-direct type as a
// PROVEN SUPERSET of the domain IsContainedIn re-verify. It reuses the SAME per-type
// parent-scope expressions the SELECT projects into ParentAccountIDs/ParentProjectID, so the
// WHERE selects EXACTLY the rows IsContainedIn(scope) accepts — never fewer (no under-grant):
//
//   - project scope → parentProjectExpr = $1   (IsContainedIn: ParentProjectID == scope.ID)
//   - account scope → $1 = ANY(accountsExpr) (IsContainedIn: scope.ID ∈ ParentAccountIDs)
//   - cluster / unknown → "" (no narrowing; IsContainedIn cluster=true, unknown handled by
//     the Go re-verify — over-broad is safe, under-broad is not).
//
// Аккаунт спрашивается ВХОЖДЕНИЕМ В НАБОР, потому что набор и есть то, что
// проецирует SELECT: у личности аккаунтов столько, сколько членств (kacho#1172), и
// равенство скаляру отбросило бы человека, чьё членство в спрашиваемом аккаунте
// НЕ ПЕРВОЕ, — то есть дало бы недостачу, а не избыток.
//
// The expressions are fixed literals from the closed spec map (never user input) → the single
// bound $1 carries the caller-supplied scope id, so the interpolation is injection-safe.
func iamDirectScopePredicate(spec iamDirectScanSpec, scope domain.ScopeAnchor) (clause string, arg any) {
	switch scope.Type {
	case "project":
		return spec.parentProjectExpr + " = $1", scope.ID
	case "account":
		return "$1 = ANY(" + spec.accountsExpr() + ")", scope.ID
	default:
		return "", nil
	}
}

// iamDirectQuery is the shared iam-direct (D6) read for the ARM_ANCHOR/ARM_NAMES
// arms: it scans each requested iam-native table (per iamDirectScanSpecs) filtered by
// `mode` ("" → all-in-scope, "ids" → id = ANY(ids)), stamping the containment parents so the
// SAME IsContainedIn predicate decides containment. No peer-call (same-DB) — the
// graph stays acyclic. Extended from iam.project/iam.account to
// the full iam content set (role/group/serviceAccount/user/accessBinding) so a bounded
// owner `*.*` rule forward-materializes per-object admin on iam-native content.
//
// The ANCHOR mode ("") pushes the binding's containment `scope` into the SQL WHERE as a
// PROVEN SUPERSET of the IsContainedIn re-verify (SAME parent-scope expressions the SELECT
// projects), so the anchor arm receives O(scope) iam rows, not every row of the type. The
// NAMES mode ("ids") is LEFT UNSCOPED: it is already narrow (specific ids) and a foreign-scope
// id-match is a WANTED REJECTED-containment audit signal, so the reconciler must still see it.
func (s *reconcileStore) iamDirectQuery(ctx context.Context, types []string, mode string, ids []string, scope domain.ScopeAnchor) ([]domain.MirrorObject, error) {
	if len(types) == 0 {
		return nil, nil
	}
	var out []domain.MirrorObject
	for _, t := range types {
		spec, ok := iamDirectScanSpecs[t]
		if !ok {
			// Not an iam-direct materializable type — skip (the partitioner should
			// not have routed it here; defensive).
			continue
		}
		// All identifiers below are fixed literals from the closed spec map (never
		// user input), so the interpolation is injection-safe.
		q := "SELECT o.id, " + spec.accountsExpr() + ", " + spec.parentProjectExpr + ", " + spec.creator() +
			" FROM " + spec.table + " o"
		if spec.join != "" {
			q += " " + spec.join
		}
		var rows pgx.Rows
		var err error
		if mode == "ids" {
			rows, err = s.tx.Query(ctx, q+" WHERE o.id = ANY($1) ORDER BY o.id ASC", ids)
		} else {
			// ANCHOR: narrow to scope via the SAME parent-scope expression IsContainedIn is
			// fed (project → parentProjectExpr; account → parentAccountExpr; cluster/unknown →
			// no narrowing, Go re-verify stays authoritative). Guaranteed superset.
			scopeClause, scopeArg := iamDirectScopePredicate(spec, scope)
			if scopeClause != "" {
				rows, err = s.tx.Query(ctx, q+" WHERE "+scopeClause+" ORDER BY o.id ASC", scopeArg)
			} else {
				rows, err = s.tx.Query(ctx, q+" ORDER BY o.id ASC")
			}
		}
		if err != nil {
			return nil, fmt.Errorf("reconcile: iam-direct %s %s: %w", spec.objectType, mode, err)
		}
		objs, serr := scanIAMDirect(rows, spec.objectType, false)
		if serr != nil {
			return nil, serr
		}
		out = append(out, objs...)
	}
	return out, nil
}

// MatchSelector returns mirror objects matching types+matchLabels (labels @>).
func (s *reconcileStore) MatchSelector(ctx context.Context, types []string, matchLabels map[string]string) ([]domain.MirrorObject, error) {
	rows, err := resource_mirror.MatchByLabels(ctx, s.tx, types, matchLabels)
	if err != nil {
		return nil, err
	}
	out := make([]domain.MirrorObject, 0, len(rows))
	for _, row := range rows {
		out = append(out, mirrorRowToDomain(row))
	}
	return out, nil
}

// MatchAccessLabelObjects сохраняет раздельные источники IAM и зеркала.
func (s *reconcileStore) MatchAccessLabelObjects(ctx context.Context, types []string, labels map[string]string, iamDirect bool) ([]domain.MirrorObject, error) {
	if iamDirect {
		return s.matchIAMDirectLabels(ctx, types, labels, true)
	}
	rows, err := resource_mirror.MatchByAccessLabels(ctx, s.tx, types, labels)
	if err != nil {
		return nil, err
	}
	out := make([]domain.MirrorObject, 0, len(rows))
	for _, row := range rows {
		out = append(out, mirrorRowToDomain(row))
	}
	return out, nil
}

// MatchIAMDirect returns IAM's OWN objects matching the selector labels SAME-DB
// from the native tables (D6, FeedIAMDirect). Под единой моделью видимости —
// ВСЕ iam-native типы (project/account + content user/serviceAccount/group/role/
// accessBinding) label-selectable; их own-table несет колонку `labels` (migration
// 0041) с GIN(jsonb_path_ops) под `@>`. Containment-предикат тот же
// (parentAccountExpr/parentProjectExpr из iamDirectScanSpecs), что и для
// ARM_ANCHOR/ARM_NAMES, поэтому доменный IsContainedIn решает account/project/
// cluster containment единообразно.
//
// `types` содержит ТОЛЬКО iam-direct типы (reconciler партиционирует по feed). No
// peer-call (same-DB) — граф ацикличен, self-mirror отсутствует.
func (s *reconcileStore) MatchIAMDirect(ctx context.Context, types []string, matchLabels map[string]string) ([]domain.MirrorObject, error) {
	return s.matchIAMDirectLabels(ctx, types, matchLabels, false)
}

func (s *reconcileStore) matchIAMDirectLabels(ctx context.Context, types []string, matchLabels map[string]string, protected bool) ([]domain.MirrorObject, error) {
	if len(types) == 0 || len(matchLabels) == 0 {
		return nil, nil
	}
	labelsJSON, err := json.Marshal(matchLabels)
	if err != nil {
		return nil, fmt.Errorf("reconcile: marshal iam-direct match labels: %w", err)
	}
	var out []domain.MirrorObject
	for _, t := range types {
		spec, ok := iamDirectScanSpecs[t]
		if !ok {
			// Not an iam-direct type — the partitioner should not route it here.
			continue
		}
		// All identifiers below are fixed literals from the closed spec map (never
		// user input), so the interpolation is injection-safe. The own-table
		// `labels @> $1` probe is served by the per-table GIN index (migration 0041).
		column := "o.labels"
		projection := "SELECT o.id, " + spec.accountsExpr() + ", " + spec.parentProjectExpr + ", " + spec.creator()
		if protected {
			column = "o.access_labels"
			projection += ", " + column
		}
		q := projection + " FROM " + spec.table + " o"
		if spec.join != "" {
			q += " " + spec.join
		}
		q += " WHERE " + column + " @> $1::jsonb ORDER BY o.id ASC"
		rows, qerr := s.tx.Query(ctx, q, labelsJSON)
		if qerr != nil {
			return nil, fmt.Errorf("reconcile: iam-direct match labels %s: %w", spec.objectType, qerr)
		}
		objs, serr := scanIAMDirect(rows, spec.objectType, protected)
		if serr != nil {
			return nil, serr
		}
		out = append(out, objs...)
	}
	return out, nil
}

// scanIAMDirect scans (object_id, parent_account_ids, parent_project_id) rows into
// MirrorObjects for an iam-direct object type. The three columns are produced by
// iamDirectQuery's per-type SELECT (accountsExpr / parentProjectExpr), so the
// SAME IsContainedIn predicate decides account/project/cluster containment uniformly
// across every iam-native type (project/account/role/group/serviceAccount/user/
// accessBinding). An EMPTY account set (e.g. a cluster-scoped binding) leaves the
// object contained only in a cluster-scope binding (IsContainedIn cluster=true).
//
// Строка на объект остаётся ОДНА и при нескольких аккаунтах: набор приезжает
// массивом, а не соединением. Соединение размножило бы строки, и один объект дал
// бы ДВА желаемых участника с одним ключом — накрытый и отвергнутый, — из которых
// последний записанный отобрал бы кортеж у первого.
func scanIAMDirect(rows pgx.Rows, objectType string, protected bool) ([]domain.MirrorObject, error) {
	defer rows.Close()
	var out []domain.MirrorObject
	for rows.Next() {
		var id, parentProject, creator string
		var parentAccounts []string
		var labels map[string]string
		columns := []any{&id, &parentAccounts, &parentProject, &creator}
		if protected {
			columns = append(columns, &labels)
		}
		if err := rows.Scan(columns...); err != nil {
			return nil, fmt.Errorf("reconcile: scan iam-direct %s row: %w", objectType, err)
		}
		out = append(out, domain.MirrorObject{
			ObjectType:       objectType,
			ObjectID:         id,
			ParentAccountIDs: parentAccounts,
			ParentProjectID:  parentProject,
			CreatedBy:        creator,
			AccessLabels:     labels,
		})
	}
	return out, rows.Err()
}

// AncestorObjects — предки объекта из его зарегистрированной цепи, которые есть в
// зеркале (kaname#874): по ним материализатор решает вложенное правило на пути по
// объекту.
func (s *reconcileStore) AncestorObjects(ctx context.Context, objectType, objectID string) ([]domain.MirrorObject, error) {
	rows, err := resource_mirror.AncestorsOf(ctx, s.tx, objectType, objectID)
	if err != nil {
		return nil, err
	}
	out := make([]domain.MirrorObject, 0, len(rows))
	for _, row := range rows {
		out = append(out, mirrorRowToDomain(row))
	}
	return out, nil
}

// MatchDescendants — объекты типов `types`, лежащие под контейнерами
// `containerType` с идентификаторами `containerIDs` на любой глубине (kaname#874):
// кандидаты вложенного правила на полном проходе выдачи.
func (s *reconcileStore) MatchDescendants(ctx context.Context, types []string, containerType string, containerIDs []string, protected bool, containerAccessLabels map[string]string) ([]domain.MirrorObject, error) {
	rows, err := resource_mirror.DescendantsOf(ctx, s.tx, types, containerType, containerIDs, protected, containerAccessLabels)
	if err != nil {
		return nil, err
	}
	out := make([]domain.MirrorObject, 0, len(rows))
	for _, row := range rows {
		out = append(out, mirrorRowToDomain(row))
	}
	return out, nil
}

// LockMirrorObjectsSQL — замок строк зеркала набора объектов ($1 — типы, $2 — id,
// попарно). Режим `FOR KEY SHARE`: конфликтует с удалением строки (снятие
// регистрации) и не конфликтует с правкой меток. Порядок захвата задаёт
// `ORDER BY` — узел замка стоит над сортировкой. Экспортирован ради пробы
// (kaname#975): она судит этот самый текст.
//
// `SKIP LOCKED` — намеренно. Строку, которую снятие удаляет прямо сейчас, проход
// не ждёт, а пропускает как отсутствующую: с `FOR KEY SHARE` конфликтует только
// удаление (и смена ключа, которой у зеркала нет), а снятие после удаления строки
// добирает выдачи и роли, записанные писателями, пока оно ждало. Проход,
// ждущий строку под удалением и держащий такую выдачу, сходился бы со снятием в
// кольцо (40P01, URG-24). Цена пропуска — только при откате снятия: член по
// объекту появится со следующим проходом, а не этим; ошибка в сторону отказа.
const LockMirrorObjectsSQL = `SELECT m.object_type, m.object_id
		   FROM kaname.resource_mirror m
		   JOIN unnest($1::text[], $2::text[]) AS u(object_type, object_id)
		     ON m.object_type = u.object_type AND m.object_id = u.object_id
		  ORDER BY m.object_type, m.object_id
		    FOR KEY SHARE OF m SKIP LOCKED`

// LockMirrorObjects — строки зеркала объектов `objs` под `FOR KEY SHARE`, одним
// оператором в порядке (тип, id); возвращает объекты, строки которых есть
// (kaname#975, контракт — у порта).
func (s *reconcileStore) LockMirrorObjects(ctx context.Context, objs []reconcile.MemberCoord) (map[reconcile.MemberCoord]struct{}, error) {
	present := make(map[reconcile.MemberCoord]struct{}, len(objs))
	if len(objs) == 0 {
		return present, nil
	}
	types := make([]string, 0, len(objs))
	ids := make([]string, 0, len(objs))
	for _, o := range objs {
		types = append(types, o.ObjectType)
		ids = append(ids, o.ObjectID)
	}
	rows, err := s.tx.Query(ctx, LockMirrorObjectsSQL, types, ids)
	if err != nil {
		return nil, fmt.Errorf("reconcile: lock %d mirror objects: %w", len(objs), err)
	}
	defer rows.Close()
	for rows.Next() {
		var c reconcile.MemberCoord
		if err := rows.Scan(&c.ObjectType, &c.ObjectID); err != nil {
			return nil, fmt.Errorf("reconcile: scan locked mirror object: %w", err)
		}
		present[c] = struct{}{}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("reconcile: lock %d mirror objects: %w", len(objs), err)
	}
	return present, nil
}

// GetMirrorObject returns one mirror row (byName containment / PENDING verify).
func (s *reconcileStore) GetMirrorObject(ctx context.Context, objectType, objectID string) (domain.MirrorObject, bool, error) {
	row, ok, err := resource_mirror.GetByObject(ctx, s.tx, objectType, objectID)
	if err != nil {
		return domain.MirrorObject{}, false, err
	}
	if !ok {
		return domain.MirrorObject{}, false, nil
	}
	return mirrorRowToDomain(row), true, nil
}

// GetIAMDirectObject returns the same-DB own-table projection (containment parents +
// labels) of ONE iam-native object — the iam-direct analogue of GetMirrorObject used by
// the ADDITIVE forward fast-path (ReconcileObjectForward) for a brand-new iam.project /
// iam.account / iam content object, which lives in its OWN table (never the mirror).
//
// It reuses the SAME per-type read plan (iamDirectScanSpecs: table + parentAccountExpr /
// parentProjectExpr + optional join) the anchor/names/labels iam-direct match queries use,
// so the stamped containment parents are BYTE-IDENTICAL to what iamDirectQuery /
// MatchIAMDirect produce → the shared IsContainedIn / selectorMatchesObject verdict decides
// the same way the FULL path would. It ADDITIONALLY selects the own-table `labels` column
// (migration 0041 — every iam-native table carries it) so the forward path's ARM_LABELS
// re-check (selectorMatchesObject → MatchesLabels) is a faithful in-Go mirror of the SQL
// `labels @> match_labels` probe IAMDirectSelectorBindingsMatchingObject ran, with no drift.
//
// All identifiers below are fixed literals from the closed spec map (never user input); the
// single bound $1 carries the object id, so the interpolation is injection-safe. ok=false
// when the type is not iam-direct (spec absent) or the row does not exist (pgx.ErrNoRows).
func (s *reconcileStore) GetIAMDirectObject(ctx context.Context, objectType, objectID string) (domain.MirrorObject, bool, error) {
	spec, ok := iamDirectScanSpecs[objectType]
	if !ok {
		// Not an iam-direct materializable type — nothing to project (defensive; the
		// forward path only routes iam-direct types here).
		return domain.MirrorObject{}, false, nil
	}
	q := "SELECT o.id, " + spec.accountsExpr() + ", " + spec.parentProjectExpr + ", " + spec.creator() + ", o.labels, o.access_labels" +
		" FROM " + spec.table + " o"
	if spec.join != "" {
		q += " " + spec.join
	}
	q += " WHERE o.id = $1"
	var (
		id, parentProject, creator   string
		parentAccounts               []string
		labelsJSON, accessLabelsJSON []byte
	)
	if err := s.tx.QueryRow(ctx, q, objectID).Scan(&id, &parentAccounts, &parentProject, &creator, &labelsJSON, &accessLabelsJSON); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return domain.MirrorObject{}, false, nil
		}
		return domain.MirrorObject{}, false, fmt.Errorf("reconcile: get iam-direct object %s:%s: %w", spec.objectType, objectID, err)
	}
	obj := domain.MirrorObject{
		ObjectType:       spec.objectType,
		ObjectID:         id,
		ParentAccountIDs: parentAccounts,
		ParentProjectID:  parentProject,
		CreatedBy:        creator,
	}
	if len(labelsJSON) > 0 {
		if err := json.Unmarshal(labelsJSON, &obj.Labels); err != nil {
			return domain.MirrorObject{}, false, fmt.Errorf("reconcile: unmarshal iam-direct labels %s:%s: %w", spec.objectType, objectID, err)
		}
	}
	if len(accessLabelsJSON) > 0 && string(accessLabelsJSON) != "{}" {
		if err := json.Unmarshal(accessLabelsJSON, &obj.AccessLabels); err != nil {
			return domain.MirrorObject{}, false, fmt.Errorf("reconcile: unmarshal iam-direct access labels %s:%s: %w", spec.objectType, objectID, err)
		}
	}
	return obj, true, nil
}

// CurrentMembers returns the materialized members (diff base) inside the tx.
func (s *reconcileStore) CurrentMembers(ctx context.Context, bindingID domain.AccessBindingID) ([]domain.TargetMember, error) {
	rows, err := target_members.ListByBindingTx(ctx, s.tx, string(bindingID))
	if err != nil {
		return nil, err
	}
	out := make([]domain.TargetMember, 0, len(rows))
	for _, m := range rows {
		out = append(out, domain.TargetMember{
			BindingID:          domain.AccessBindingID(m.BindingID),
			RoleID:             domain.RoleID(m.RoleID),
			RuleFP:             m.RuleFP,
			ObjectType:         m.ObjectType,
			ObjectID:           m.ObjectID,
			VerificationStatus: m.VerificationStatus,
		})
	}
	return out, nil
}

// CurrentMembersForObject returns the materialized members of ONE binding on ONE object
// — the NARROW diff base of the object-triggered pass. See ListByBindingObjectTx for why
// the read is driven off the by-object index rather than the binding-leading PK.
func (s *reconcileStore) CurrentMembersForObject(ctx context.Context, bindingID domain.AccessBindingID, objectType, objectID string) ([]domain.TargetMember, error) {
	rows, err := target_members.ListByBindingObjectTx(ctx, s.tx, string(bindingID), objectType, objectID)
	if err != nil {
		return nil, err
	}
	out := make([]domain.TargetMember, 0, len(rows))
	for _, m := range rows {
		out = append(out, domain.TargetMember{
			BindingID:          domain.AccessBindingID(m.BindingID),
			RoleID:             domain.RoleID(m.RoleID),
			RuleFP:             m.RuleFP,
			ObjectType:         m.ObjectType,
			ObjectID:           m.ObjectID,
			VerificationStatus: m.VerificationStatus,
		})
	}
	return out, nil
}

// BindingsForObject returns binding ids with a member referencing the object.
func (s *reconcileStore) BindingsForObject(ctx context.Context, objectType, objectID string) ([]domain.AccessBindingID, error) {
	ids, err := target_members.BindingsForObjectTx(ctx, s.tx, objectType, objectID)
	if err != nil {
		return nil, err
	}
	out := make([]domain.AccessBindingID, 0, len(ids))
	for _, id := range ids {
		out = append(out, domain.AccessBindingID(id))
	}
	return out, nil
}

// registryRemovalStore is constructed by the GLOBAL resource participant for
// one Registry mirror coordinate.
type registryRemovalStore struct {
	store *reconcileStore
	coord reconcile.MemberCoord
}

func (s *registryRemovalStore) MirrorExists(ctx context.Context) (bool, error) {
	var exists bool
	err := s.store.tx.QueryRow(ctx, `SELECT EXISTS (
		SELECT 1 FROM kaname.resource_mirror WHERE object_type=$1 AND object_id=$2
	)`, s.coord.ObjectType, s.coord.ObjectID).Scan(&exists)
	return exists, err
}

func (s *registryRemovalStore) ActiveCarriers(ctx context.Context) ([]domain.AccessBindingID, error) {
	rows, err := s.store.tx.Query(ctx, `
		SELECT b.id
		FROM kaname.access_bindings b
		JOIN (
			SELECT binding_id FROM kaname.access_binding_target_members
			WHERE object_type=$1 AND object_id=$2 AND verification_status='ACTIVE'
			UNION
			SELECT binding_id FROM kaname.access_binding_emitted_tuples
			WHERE member_object_type=$1 AND member_object_id=$2 AND source='member'
		) carriers ON carriers.binding_id=b.id
		WHERE b.status='ACTIVE' AND b.revoked_at IS NULL`, s.coord.ObjectType, s.coord.ObjectID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[domain.AccessBindingID])
}

func (s *registryRemovalStore) AcquireBindingLocks(ctx context.Context, ids []domain.AccessBindingID) error {
	return s.store.AcquireBindingLocks(ctx, ids)
}

func (s *registryRemovalStore) LockBindingsAndRoles(ctx context.Context, ids []domain.AccessBindingID) error {
	return s.store.LockBindingsAndRoles(ctx, ids)
}

func (s *registryRemovalStore) DeleteActiveMembers(ctx context.Context, ids []domain.AccessBindingID) error {
	_, err := s.store.tx.Exec(ctx, `
		DELETE FROM kaname.access_binding_target_members m
		USING kaname.access_bindings b
		WHERE b.id=m.binding_id AND b.id=ANY($1) AND b.status='ACTIVE' AND b.revoked_at IS NULL
		  AND m.object_type=$2 AND m.object_id=$3 AND m.verification_status='ACTIVE'`, ids, s.coord.ObjectType, s.coord.ObjectID)
	return err
}

func (s *registryRemovalStore) ForgetMemberClaims(ctx context.Context, ids []domain.AccessBindingID) ([]domain.MembershipTuple, error) {
	rows, err := s.store.tx.Query(ctx, `
		WITH removed AS (
			DELETE FROM kaname.access_binding_emitted_tuples et
			USING kaname.access_bindings b
			WHERE b.id=et.binding_id AND b.id=ANY($1) AND b.status='ACTIVE' AND b.revoked_at IS NULL
			  AND et.member_object_type=$2 AND et.member_object_id=$3 AND et.source='member'
			RETURNING et.fga_user, et.relation, et.object
		)
		SELECT DISTINCT fga_user, relation, object FROM removed`, ids, s.coord.ObjectType, s.coord.ObjectID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[domain.MembershipTuple])
}

func (s *registryRemovalStore) EmitTupleDelete(ctx context.Context, tuples []domain.MembershipTuple) error {
	return s.store.EmitTupleDelete(ctx, tuples)
}

// SelectorBindingsMatchingObject returns ACTIVE selector-binding ids whose
// selector now matches the object (objectType ∈ types AND mirror.labels @>
// match_labels) — the fast-path source (system-design ВЗ-2). The object's labels
// are read from resource_mirror and probed against each selector's match_labels;
// the GIN index on resource_mirror.labels + the type filter keep it cheap. A
// binding with NO member row yet for the object is INCLUDED (that is the point —
// a brand-new match). Bindings that no longer match are simply not returned.
func (s *reconcileStore) SelectorBindingsMatchingObject(ctx context.Context, objectType, objectID string) ([]domain.AccessBindingID, error) {
	// RBAC rules-model 2026: the fast-path source is the
	// role.rules ARM_LABELS selectors (role_rule_selectors) carried by the binding's
	// ROLE — the legacy per-binding access_binding_selector arm is gone. A brand-new
	// matching object materializes membership for rules-role bindings on the
	// mirror-change event (≤2s), not only on the sweep.
	// RBAC explicit-model 2026 P4 (КФ-3): the fast-path matches ALL selector arms
	// carried by the binding's ROLE (role_rule_selectors now stores anchor/names/
	// labels). The arm decides the predicate: anchor → type only (every object of the
	// type); names → type + object_id ∈ resource_names; labels → type + labels @>
	// match_labels. This lets a freshly-registered object materialize membership for
	// anchor/names bindings on its mirror-change event (forward-mat, D-4), not only on
	// the periodic sweep.
	// SCOPE-NARROWING (bound fan-out): the ANCHOR arm matches every object of the type,
	// so a wildcard `*.*` anchor role (owner/admin/edit/view) bound at N account/project
	// scopes would fan out to ALL N bindings on every object-change event — then each
	// reconcileBinding re-verifies IsContainedIn and materializes only the contained
	// objects (correctness safe, but O(all bindings of the type) candidates). Push the
	// SAME IsContainedIn predicate into the JOIN for the anchor arm so only bindings whose
	// scope CONTAINS this object are candidates (O(containing bindings) — typically the
	// object's owner + its project-admin). cluster-scoped anchor bindings contain
	// everything (IsContainedIn cluster=true) and are kept. The names/labels arms are
	// already narrow (specific ids / labels) and their foreign-scope match is a wanted
	// REJECTED-containment signal, so they are LEFT UNFILTERED — the reconciler still
	// audits them.
	//
	// TRANSITIVE account containment: a mirror-fed object is registered with its owning
	// PROJECT (parent_project_id); an ACCOUNT-scoped binding contains it because the
	// project belongs to the account. The direct parent_account_id column may be empty
	// (legacy/unresolved register), so the account arm resolves the account through the
	// project→account hierarchy same-DB — COALESCE(NULLIF(m.parent_account_id,''),
	// pj.account_id) — mirroring the resource_mirror reader's projection so this fast-path
	// JOIN and the reconciler's IsContainedIn re-verify agree byte-for-byte. Bounded by
	// the account: the object's project resolves to exactly ONE account, so an owner of a
	// DIFFERENT account never matches (no cross-account over-grant). A cluster-scoped
	// anchor binding still matches everything.
	rows, err := s.tx.Query(ctx,
		`SELECT b.id
		   FROM kaname.role_rule_selectors rrs
		   JOIN kaname.access_bindings b ON b.role_id = rrs.role_id
		   JOIN kaname.resource_mirror m
		     ON m.object_type = $1 AND m.object_id = $2
		   LEFT JOIN kaname.projects pj ON pj.id = m.parent_project_id
		  WHERE b.status = 'ACTIVE'
		    -- Форма ЧЛЕНСТВА, а не "скаляр = ANY(массив)": под столбцом стоит
		    -- GIN, а он обслуживает @> / && / = и НЕ обслуживает вторую форму —
		    -- планировщик на ней индекс не берёт и читает столбец
		    -- последовательно. Семантика одна, путь доступа разный (kacho#2053).
		    AND rrs.object_types @> ARRAY[$1::text]
		    AND ( (rrs.arm = 'anchor' AND (
		                b.resource_type = 'cluster'
		             OR (b.resource_type = 'account'
		                 AND b.resource_id = COALESCE(NULLIF(m.parent_account_id, ''), pj.account_id))
		             OR (b.resource_type = 'project' AND m.parent_project_id = b.resource_id)))
		       OR (rrs.arm = 'names'  AND $2 = ANY(rrs.resource_names))
		       OR (rrs.arm = 'labels' AND m.labels @> rrs.match_labels)
		       OR (rrs.arm = 'access_labels' AND m.access_labels @> rrs.match_access_labels) )
		  ORDER BY b.id ASC`,
		objectType, objectID)
	if err != nil {
		return nil, fmt.Errorf("reconcile: selector bindings matching object %s:%s: %w", objectType, objectID, err)
	}
	defer rows.Close()
	var out []domain.AccessBindingID
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("reconcile: scan matching selector binding id: %w", err)
		}
		out = append(out, domain.AccessBindingID(id))
	}
	return out, rows.Err()
}

// IAMDirectSelectorBindingsMatchingObject is the iam-direct (D6) analogue of
// SelectorBindingsMatchingObject: ACTIVE selector-binding ids whose selector now
// matches the IAM-OWN object (objectType ∈ types AND the object's OWN-TABLE
// labels @> match_labels). The own table and the object's containment parents come
// from the SAME closed plan the projection uses (iamDirectScanSpecs), so this
// fast-path and the reconciler's IsContainedIn re-verify agree by construction; the
// labels @> probe is served by the per-table GIN index. Same-DB, no mirror. Used by
// the Q2 label-change trigger to pick up a freshly-matching iam-direct object.
//
// SCOPE-NARROWING OF THE ANCHOR ARM (parity with the mirror-fed sibling). The anchor
// arm matches every object of the type, so without a containment predicate a wildcard
// `*.*` anchor role bound at N account/project scopes fanned out to ALL N bindings on
// every object-change event — in EVERY account of the cluster, not just the object's
// own. Correctness never rested on this: each candidate then went through the
// per-binding IsContainedIn re-verify, which rejects the foreign-scope ones. The cost
// did: the fan-out was O(anchor bindings of the type ACROSS ALL ACCOUNTS) on the
// CREATE PATH of every iam-native object, and each surplus candidate is its own
// binding load. Measured on a populated stand before this narrowing, one
// iam.project / iam.accessBinding / iam.serviceAccount create produced ~1408
// candidates, while the already-narrowed mirror-fed arm returned 13 for a comparable
// object. It grew with every tenant the platform gained.
//
// The predicate below is the SAME one the mirror-fed branch pushes into its JOIN,
// written with the per-type parent-scope expressions of iamDirectScanSpecs — i.e. the
// expressions GetIAMDirectObject projects into ParentAccountIDs / ParentProjectID, the
// very fields IsContainedIn compares. It is therefore a PROVEN SUPERSET of the
// re-verify, never narrower:
//
//   - account scope → b.resource_id = ANY(accountsExpr) (IsContainedIn: scope.ID ∈ ParentAccountIDs)
//   - project scope → parentProjectExpr = b.resource_id  (IsContainedIn: ParentProjectID == scope.ID)
//   - cluster AND ANY UNKNOWN scope type → kept UNFILTERED. `cluster` contains
//     everything (IsContainedIn returns true), and an unrecognised scope type must
//     reach the Go re-verify rather than be silently dropped here: over-broad is a
//     cost, under-broad is an UNDER-GRANT. Hence `NOT IN ('account','project')`
//     rather than an explicit `= 'cluster'`.
//
// The names arm stays UNFILTERED for the same reason it does on the mirror-fed side:
// it is already narrow (specific ids) and a foreign-scope id-match is a WANTED
// REJECTED-containment audit signal the reconciler must still see. The labels arm is
// likewise left as it was.
func (s *reconcileStore) IAMDirectSelectorBindingsMatchingObject(ctx context.Context, objectType, objectID string) ([]domain.AccessBindingID, error) {
	// The read plan — own table, optional join, and the containment parent
	// expressions — comes from the closed per-type spec map rather than a second,
	// local copy of the same switch. Two tables of one fact drift; this one is the
	// same source GetIAMDirectObject reads, so the WHERE below cannot disagree with
	// the projection the re-verify consumes.
	spec, ok := iamDirectScanSpecs[objectType]
	if !ok {
		// Not an iam-direct selectable type — no fast-path candidates.
		return nil, nil
	}
	// Все iam-native типы под единой моделью видимости label-selectable и несут
	// колонку labels, поэтому arm='labels'-ветка всегда активна.
	hasLabels := true
	// Every interpolated fragment is a fixed literal from the closed spec map (never
	// user input), so the interpolation is injection-safe; the two bound parameters
	// carry the object type and id.
	//
	// Источник fast-path — селекторы role.rules (role_rule_selectors), несомые ROLE
	// биндинга. Match по IAM-OWN-таблице arm-aware: anchor / names / labels
	// (labels @> match_labels через GIN).
	labelsBranch := ""
	if hasLabels {
		labelsBranch = " OR (rrs.arm = 'labels' AND o.labels @> rrs.match_labels) OR (rrs.arm = 'access_labels' AND o.access_labels @> rrs.match_access_labels)"
	}
	anchorBranch := `(rrs.arm = 'anchor' AND (
	                       b.resource_type NOT IN ('account','project')
	                    OR (b.resource_type = 'account' AND b.resource_id = ANY(` + spec.accountsExpr() + `))
	                    OR (b.resource_type = 'project' AND b.resource_id = ` + spec.parentProjectExpr + `)))`
	q := `SELECT b.id
	        FROM kaname.role_rule_selectors rrs
	        JOIN kaname.access_bindings b ON b.role_id = rrs.role_id
	        JOIN ` + spec.table + ` o ON o.id = $2 ` + spec.join + `
	       WHERE b.status = 'ACTIVE'
	         -- Форма ЧЛЕНСТВА — см. соседний отбор выше: GIN не обслуживает
	         -- "скаляр = ANY(массив)" (kacho#2053).
	         AND rrs.object_types @> ARRAY[$1::text]
	         AND ( ` + anchorBranch + `
	            OR (rrs.arm = 'names'  AND $2 = ANY(rrs.resource_names))` + labelsBranch + ` )
	       ORDER BY b.id ASC`
	rows, err := s.tx.Query(ctx, q, objectType, objectID)
	if err != nil {
		return nil, fmt.Errorf("reconcile: iam-direct selector bindings matching %s:%s: %w", objectType, objectID, err)
	}
	defer rows.Close()
	var out []domain.AccessBindingID
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("reconcile: scan iam-direct matching binding id: %w", err)
		}
		out = append(out, domain.AccessBindingID(id))
	}
	return out, rows.Err()
}

// Обычный reconcile обновляет часы после возможного ожидания записи. Подписанные
// исполнители используют базовый store и время из точного подготовленного плана.
func (s liveMemberStore) UpsertMember(ctx context.Context, m domain.TargetMember) error {
	return target_members.UpsertLegacyTx(ctx, s.tx, targetMemberRow(m))
}

func (s liveMemberStore) UpsertMembers(ctx context.Context, members []domain.TargetMember) error {
	return target_members.UpsertManyLegacyTx(ctx, s.tx, targetMemberRows(members))
}

func (s *reconcileStore) UpsertMember(ctx context.Context, m domain.TargetMember) error {
	return target_members.UpsertTx(ctx, s.tx, targetMemberRow(m))
}

// UpsertMembers пишет тот же ключ и статус набором, сохраняя подписанные часы.
func (s *reconcileStore) UpsertMembers(ctx context.Context, members []domain.TargetMember) error {
	return target_members.UpsertManyTx(ctx, s.tx, targetMemberRows(members))
}

func targetMemberRow(m domain.TargetMember) target_members.Member {
	return target_members.Member{
		BindingID:          string(m.BindingID),
		RoleID:             string(m.RoleID),
		RuleFP:             m.RuleFP,
		ObjectType:         m.ObjectType,
		ObjectID:           m.ObjectID,
		VerificationStatus: m.VerificationStatus,
	}
}

func targetMemberRows(members []domain.TargetMember) []target_members.Member {
	rows := make([]target_members.Member, 0, len(members))
	for _, m := range members {
		rows = append(rows, targetMemberRow(m))
	}
	return rows
}

// RecordEmittedTuplesBatch — тот же реестр, что RecordEmittedTuples, но набором,
// охватывающим НЕСКОЛЬКО выдач и членов сразу: выдача и координата члена едут вместе с
// кортежем, потому что ключ реестра — (выдача, координата члена, субъект, отношение,
// объект).
func (s *reconcileStore) RecordEmittedTuplesBatch(ctx context.Context, refs []reconcile.EmittedTupleRef) error {
	if len(refs) == 0 {
		return nil
	}
	cols := newLedgerColumns(len(refs))
	for _, ref := range refs {
		if err := cols.add(ref.BindingID, ref.Member, ref.Tuple); err != nil {
			return err
		}
	}
	if _, err := s.tx.Exec(ctx,
		`INSERT INTO kaname.access_binding_emitted_tuples
		        (binding_id, member_object_type, member_object_id, fga_user, relation, object, source)
		 SELECT b, mt, mi, u, r, o, 'member'
		   FROM unnest($1::text[], $2::text[], $3::text[], $4::text[], $5::text[], $6::text[])
		        AS t(b, mt, mi, u, r, o)
		 ON CONFLICT (binding_id, member_object_type, member_object_id, fga_user, relation, object) DO NOTHING`,
		cols.binds, cols.types, cols.ids, cols.users, cols.rels, cols.objs,
	); err != nil {
		return fmt.Errorf("reconcile: record emitted tuples batch: %w", err)
	}
	return nil
}

// ledgerColumns — столбцы набора строк реестра для unnest. Дубль по полному ключу
// схлопывается здесь: повтор строки в одном наборе ничего не добавляет.
type ledgerColumns struct {
	seen                                 map[[6]string]struct{}
	binds, types, ids, users, rels, objs []string
}

func newLedgerColumns(n int) *ledgerColumns {
	return &ledgerColumns{
		seen:  make(map[[6]string]struct{}, n),
		binds: make([]string, 0, n), types: make([]string, 0, n), ids: make([]string, 0, n),
		users: make([]string, 0, n), rels: make([]string, 0, n), objs: make([]string, 0, n),
	}
}

func (c *ledgerColumns) add(bindingID domain.AccessBindingID, member reconcile.MemberCoord, t domain.MembershipTuple) error {
	if t.User == "" || t.Relation == "" || t.Object == "" {
		return fmt.Errorf("reconcile: record emitted tuple: incomplete (user=%q relation=%q object=%q)",
			t.User, t.Relation, t.Object)
	}
	k := [6]string{string(bindingID), member.ObjectType, member.ObjectID, t.User, t.Relation, t.Object}
	if _, dup := c.seen[k]; dup {
		return nil
	}
	c.seen[k] = struct{}{}
	c.binds = append(c.binds, k[0])
	c.types = append(c.types, k[1])
	c.ids = append(c.ids, k[2])
	c.users = append(c.users, k[3])
	c.rels = append(c.rels, k[4])
	c.objs = append(c.objs, k[5])
	return nil
}

// DeleteMember removes a membership row scoped by rule_fp (so removing one rule's
// member never drops another rule's member of the same object, C-21).
func (s *reconcileStore) DeleteMember(ctx context.Context, bindingID domain.AccessBindingID, ruleFP, objectType, objectID string) error {
	return target_members.DeleteTx(ctx, s.tx, string(bindingID), ruleFP, objectType, objectID)
}

// LedgerTuplesForMember читает строки реестра, выпущенные одним членом выдачи, — по
// префиксу первичного ключа (выдача, координата члена). Источник снятия члена
// (C-20/C-21): глаголы снятого правила ушли, и снимается сохранённый набор. Строки
// члена ДРУГОГО типа с тем же идентификатором сюда не попадают (kaname#933).
func (s *reconcileStore) LedgerTuplesForMember(ctx context.Context, bindingID domain.AccessBindingID, member reconcile.MemberCoord) ([]domain.MembershipTuple, error) {
	rows, err := s.tx.Query(ctx,
		`SELECT fga_user, relation, object
		   FROM kaname.access_binding_emitted_tuples
		  WHERE binding_id = $1 AND member_object_type = $2 AND member_object_id = $3`,
		string(bindingID), member.ObjectType, member.ObjectID)
	if err != nil {
		return nil, fmt.Errorf("reconcile: ledger tuples for member %s:%s: %w", member.ObjectType, member.ObjectID, err)
	}
	defer rows.Close()
	var out []domain.MembershipTuple
	for rows.Next() {
		var t domain.MembershipTuple
		if err := rows.Scan(&t.User, &t.Relation, &t.Object); err != nil {
			return nil, fmt.Errorf("reconcile: scan ledger tuple: %w", err)
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// LedgerTuples — весь реестр выпущенного одной выдачей с координатами строк, одним
// обращением по префиксу первичного ключа (binding_id). Читают его полный проход
// выдачи нескольким субъектам, чтобы дописать неизменному члену кортежи, которых в
// реестре нет (reconcile/emitted_completion.go, kaname#880), и истечение выдачи.
func (s *reconcileStore) LedgerTuples(ctx context.Context, bindingID domain.AccessBindingID) ([]reconcile.LedgerRow, error) {
	rows, err := s.tx.Query(ctx,
		`SELECT member_object_type, member_object_id, fga_user, relation, object
		   FROM kaname.access_binding_emitted_tuples
		  WHERE binding_id = $1`,
		string(bindingID))
	if err != nil {
		return nil, fmt.Errorf("reconcile: ledger tuples of binding %s: %w", bindingID, err)
	}
	defer rows.Close()
	var out []reconcile.LedgerRow
	for rows.Next() {
		var r reconcile.LedgerRow
		if err := rows.Scan(&r.Member.ObjectType, &r.Member.ObjectID, &r.Tuple.User, &r.Tuple.Relation, &r.Tuple.Object); err != nil {
			return nil, fmt.Errorf("reconcile: scan binding ledger tuple: %w", err)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// EmitTupleWrite / EmitTupleDelete enqueue per-object FGA tuples on the tx.
func (s *reconcileStore) EmitTupleWrite(ctx context.Context, tuples []domain.MembershipTuple) error {
	return fga_outbox.EmitWriteTx(ctx, s.tx, membershipTuplesToClients(tuples))
}

func (s *reconcileStore) EmitTupleDelete(ctx context.Context, tuples []domain.MembershipTuple) error {
	return fga_outbox.EmitDeleteTx(ctx, s.tx, membershipTuplesToClients(tuples))
}

// RecordEmittedTuples co-commits the per-member FGA tuples into the persisted
// emitted-tuple ledger (kaname.access_binding_emitted_tuples — F3/#178) on the
// транзакции записи сведения вместе с соответствующим EmitTupleWrite (ban #10), под координатой
// члена, который их выпустил (kaname#933). INSERT использует `ON CONFLICT (<полный ключ>)
// DO NOTHING`, поэтому повторное сведение того же участника ACTIVE — либо прямой проход и
// наложение полного асинхронного прохода — идемпотентное пустое действие. Строка уровня выдачи
// (`source='binding'`) с тем же кортежем несёт пустую координату и остаётся отдельной
// строкой: у неё свой владелец (Create, RoleTupleReconciler). len==0 is a no-op.
func (s *reconcileStore) RecordEmittedTuples(ctx context.Context, bindingID domain.AccessBindingID, member reconcile.MemberCoord, tuples []domain.MembershipTuple) error {
	if len(tuples) == 0 {
		return nil
	}
	refs := make([]reconcile.EmittedTupleRef, 0, len(tuples))
	for _, t := range tuples {
		refs = append(refs, reconcile.EmittedTupleRef{BindingID: bindingID, Member: member, Tuple: t})
	}
	return s.RecordEmittedTuplesBatch(ctx, refs)
}

const forgetEmittedTuplesSQL = `DELETE FROM kaname.access_binding_emitted_tuples et
		  USING unnest($2::text[], $3::text[], $4::text[], $5::text[], $6::text[]) AS k(mt, mi, u, r, o)
		  WHERE et.binding_id = $1
		    AND et.member_object_type = k.mt AND et.member_object_id = k.mi
		    AND et.fga_user = k.u AND et.relation = k.r AND et.object = k.o`

// ForgetEmittedTuples снимает ровно названные строки реестра — по ПОЛНОМУ ключу
// (выдача, координата члена, кортеж) — на пишущей транзакции (eager-revoke /
// выпадение / истечение), сохраняя журнал в соответствии с живым набором кортежей FGA, чтобы
// последующий симметричный отзыв не выдавал заново уже отозванный кортеж. Строка
// другой координаты с тем же кортежем остаётся: она отвечает за своего члена
// (kaname#933). Строки удалённой ПРИВЯЗКИ снимает FK ON DELETE CASCADE
// (delete.go). len==0 is a no-op.
func (s *reconcileStore) ForgetEmittedTuples(ctx context.Context, bindingID domain.AccessBindingID, rows []reconcile.LedgerRow) error {
	if len(rows) == 0 {
		return nil
	}
	cols := newLedgerColumns(len(rows))
	for _, r := range rows {
		if err := cols.add(bindingID, r.Member, r.Tuple); err != nil {
			return err
		}
	}
	if _, err := s.tx.Exec(ctx,
		forgetEmittedTuplesSQL,
		string(bindingID), cols.types, cols.ids, cols.users, cols.rels, cols.objs,
	); err != nil {
		return fmt.Errorf("reconcile: forget emitted tuple: %w", err)
	}
	return nil
}

// EmitContainmentAudit writes the "rejected: not contained in scope" audit event
// (D1/D8 — not silent). Reuses the durable audit_outbox table.
//
// #2: tenant_account_id is the account-keyed compliance-scoping column, so it MUST
// carry the OWNING ACCOUNT id — never the binding's scope id verbatim. For an
// account-scope the scope id IS the account; for a PROJECT-scope the scope id is a
// `prj…` id, so the owning account is resolved on the tx; cluster / cross-service
// scopes write NULL (mirroring the use-case's auditTenantAccountID convention). The
// full scope_id remains in event_payload for tracing — only the account-keyed column
// changes.
func (s *reconcileStore) EmitContainmentAudit(ctx context.Context, bindingID domain.AccessBindingID, objectType, objectID string, scope domain.ScopeAnchor) error {
	payload, err := json.Marshal(map[string]string{
		"binding_id":  string(bindingID),
		"object_type": objectType,
		"object_id":   objectID,
		"scope_type":  scope.Type,
		"scope_id":    scope.ID,
		"reason":      "not contained in scope",
	})
	if err != nil {
		return fmt.Errorf("reconcile: marshal containment audit: %w", err)
	}
	tenantAccountID, err := s.scopeTenantAccountID(ctx, scope)
	if err != nil {
		return err
	}
	if _, err := s.tx.Exec(ctx,
		`INSERT INTO kaname.audit_outbox
			(id, event_type, tenant_account_id, event_payload, status, attempts, created_at, next_attempt_at)
		 VALUES ($1, $2, $3, $4::jsonb, 'pending', 0, now(), now())`,
		newAuditEventID(), "iam.access_binding.containment_rejected", tenantAccountID, payload,
	); err != nil {
		return fmt.Errorf("reconcile: emit containment audit: %w", err)
	}
	return nil
}

// scopeTenantAccountID resolves the account-keyed tenant_account_id value for a
// containment-audit row from the binding's scope anchor (#2):
//
//   - account scope → scope.ID IS the account.
//   - project scope → resolve the project's owning account_id on the tx.
//   - cluster / cross-service / unknown → NULL (no single owning account).
//
// A project that has vanished from under the binding yields NULL rather than an
// error (the audit must still be emitted — the event_payload already carries the
// scope_id for tracing).
func (s *reconcileStore) scopeTenantAccountID(ctx context.Context, scope domain.ScopeAnchor) (any, error) {
	switch scope.Type {
	case "account":
		return nullableString(scope.ID), nil
	case "project":
		var accountID string
		err := s.tx.QueryRow(ctx,
			`SELECT account_id FROM kaname.projects WHERE id = $1`, scope.ID).Scan(&accountID)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return nil, nil // project gone → no resolvable account; emit with NULL.
			}
			return nil, fmt.Errorf("reconcile: resolve project owning account: %w", err)
		}
		return nullableString(accountID), nil
	default:
		// cluster / cross-service / unknown — no single owning account.
		return nil, nil
	}
}

// LockBindingForDeactivation берёт строку выдачи `FOR UPDATE` — замок СНЯТИЯ.
//
// Это единственный режим строки, конфликтующий с `FOR KEY SHARE`, под которым
// аддитивный форвард решает «выдача жива» (LoadBinding(s)ForForward, kaname#919).
// Снятие, взявшее его, не прочитает набор членов, пока форвард не зафиксировал
// своих, а форвард, пришедший после, дождётся коммита снятия и прочитает REVOKED.
// Полному проходу этот режим не нужен: тот лишь пересчитывает членов живой выдачи,
// и `FOR NO KEY UPDATE` держит его взаимное исключение без очереди форвардов.
//
// Строки нет (выдачу удалили) — не ошибка: следующее чтение вернёт ok=false.
func (s *reconcileStore) LockBindingForDeactivation(ctx context.Context, bindingID domain.AccessBindingID) error {
	if _, err := (&abReader{tx: s.tx}).getForUpdate(ctx, bindingID); err != nil && !errors.Is(err, iamerr.ErrNotFound) {
		return fmt.Errorf("reconcile: lock binding for deactivation %s: %w", bindingID, err)
	}
	return nil
}

// EmitSubjectChangeEvent пишет строку журнала смены субъекта в транзакции прохода —
// тем же писателем, что отзыв и удаление (abWriter.EmitSubjectChangeEvent). Вид
// события и `op` выбирает use-case (reconcile.emitSubjectChangeOfExpiry), адаптер
// только пишет.
func (s *reconcileStore) EmitSubjectChangeEvent(ctx context.Context, evt access_binding.SubjectChangeEvent) error {
	w := &abWriter{abReader{tx: s.tx}}
	if err := w.EmitSubjectChangeEvent(ctx, evt); err != nil {
		return fmt.Errorf("reconcile: subject change %s:%s: %w", evt.SubjectType, evt.SubjectID, err)
	}
	return nil
}

// EmitAuditEvent пишет строку журнала аудита в транзакции прохода — тем же
// писателем, что отзыв и удаление (abWriter.EmitAuditEvent). Содержимое строки
// выбирает use-case (reconcile.emitRevokedAuditOfExpiry).
func (s *reconcileStore) EmitAuditEvent(ctx context.Context, ev access_binding.AuditEvent) error {
	w := &abWriter{abReader{tx: s.tx}}
	if err := w.EmitAuditEvent(ctx, ev); err != nil {
		return fmt.Errorf("reconcile: audit %s binding %s: %w", ev.EventType, ev.BindingID, err)
	}
	return nil
}

// RevokeExpiredBinding CAS-transitions an ACTIVE binding to REVOKED on the tx
// after LockBindingForDeactivation. Recheck the deadline with the timestamp
// of this statement. The sweep and even the transaction may predate a renewal.
func (s *reconcileStore) RevokeExpiredBinding(ctx context.Context, bindingID domain.AccessBindingID) (bool, error) {
	tag, err := s.tx.Exec(ctx,
		`UPDATE kaname.access_bindings
		    SET status = 'REVOKED', revoked_at = statement_timestamp(), revocation_reason = 'EXPIRED'
		  WHERE id = $1 AND status = 'ACTIVE' AND expires_at <= statement_timestamp()`,
		string(bindingID),
	)
	if err != nil {
		return false, fmt.Errorf("reconcile: cas revoke expired %s: %w", bindingID, err)
	}
	return tag.RowsAffected() == 1, nil
}

// ListExpiredBindingIDs scans ACTIVE bindings whose TTL has elapsed (D9 expiry,
// index (status, expires_at)). Pool-scoped read.
func (a *ReconcileAdapter) ListExpiredBindingIDs(ctx context.Context) ([]domain.AccessBindingID, error) {
	rows, err := a.pool.Query(ctx,
		`SELECT id FROM kaname.access_bindings
		  WHERE status = 'ACTIVE' AND expires_at IS NOT NULL AND expires_at < now()`)
	if err != nil {
		return nil, fmt.Errorf("reconcile: list expired bindings: %w", err)
	}
	defer rows.Close()
	var out []domain.AccessBindingID
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("reconcile: scan expired binding id: %w", err)
		}
		out = append(out, domain.AccessBindingID(id))
	}
	return out, rows.Err()
}

// membershipTuplesToClients maps the domain tuple to the fga_outbox INSERT shape.
func membershipTuplesToClients(tuples []domain.MembershipTuple) []clients.RelationTuple {
	out := make([]clients.RelationTuple, len(tuples))
	for i, t := range tuples {
		out[i] = clients.RelationTuple{User: t.User, Relation: t.Relation, Object: t.Object}
	}
	return out
}

func mirrorRowToDomain(r resource_mirror.MirrorRow) domain.MirrorObject {
	return domain.MirrorObject{
		ObjectType:       r.ObjectType,
		ObjectID:         r.ObjectID,
		ParentProjectID:  r.ParentProjectID,
		ParentAccountIDs: singletonAccount(r.ParentAccountID),
		Labels:           r.Labels,
		AccessLabels:     r.AccessLabels,
	}
}

// singletonAccount — вырожденный набор аккаунтов зеркального объекта: у него
// аккаунт ровно один (его разрешает читатель зеркала через иерархию
// проект→аккаунт), а «аккаунта нет» выражается ПУСТЫМ набором, а не
// элементом-пустышкой.
func singletonAccount(accountID string) []string {
	if accountID == "" {
		return nil
	}
	return []string{accountID}
}

// scopeAnchorFor maps a binding's (resource_type, resource_id) onto the
// containment scope-anchor. The binding's resource_type is "project" | "account"
// | "cluster"; the anchor id is the resource_id.
func scopeAnchorFor(b domain.AccessBinding) domain.ScopeAnchor {
	return domain.ScopeAnchor{Type: string(b.ResourceType), ID: b.ResourceID}
}

// ── reconcile_outbox drain surface (pool-scoped; the worker claims then the
//    reconciler consumes inside its own tx) ────────────────────────────────────

// ClaimReconcileEvents reads the next unsent reconcile events (pool-scoped read).
func (a *ReconcileAdapter) ClaimReconcileEvents(ctx context.Context, limit int) ([]reconcile_outbox.Event, error) {
	return reconcile_outbox.ClaimBatch(ctx, a.pool, limit)
}

// MarkReconcileEventSent marks an event drained on its own short tx (called after
// the reconcile pass for that object committed).
func (a *ReconcileAdapter) MarkReconcileEventSent(ctx context.Context, id int64) error {
	tx, err := a.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("reconcile: begin mark-sent tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := reconcile_outbox.MarkSentTx(ctx, tx, id); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// MarkBindingAndObjectReconciled is the synchronous consumer's positive
// proof. Never infer it from a missing event row during a mixed rollout.
func (a *ReconcileAdapter) MarkBindingAndObjectReconciled(ctx context.Context, id int64, binding string) error {
	return pgx.BeginFunc(ctx, a.pool, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE kaname.resource_reconcile_outbox SET sent_at=clock_timestamp()
			WHERE id=$1 AND object_id=$2 AND object_type='iam.accessBinding' AND event_type='mirror.upsert'
			  AND sent_at IS NULL`, id, binding)
		if err != nil || tag.RowsAffected() == 0 {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO kaname.binding_reconcile_event(binding_id,event_id,reconciled)
			VALUES ($1,$2,true) ON CONFLICT (binding_id,event_id) DO UPDATE SET reconciled=true`, binding, id)
		return err
	})
}

// DeferReconcileEvent сохраняет событие для следующей проверки текущего поколения.
func (a *ReconcileAdapter) DeferReconcileEvent(ctx context.Context, id int64) error {
	return reconcile_outbox.DeferPending(ctx, a.pool, id)
}

// RecordReconcileEventFailure учитывает один отказ сверки по строке очереди:
// увеличивает счётчик попыток и записывает причину.
//
// Пулом, а не транзакцией сверки: та откатывается целиком при отказе, и учёт
// попытки откатился бы вместе с ней — счётчик не двигался бы никогда, а отсечка
// была бы недостижима by construction (kacho#2050).
func (a *ReconcileAdapter) RecordReconcileEventFailure(ctx context.Context, id int64, cause string) (int, error) {
	return reconcile_outbox.RecordFailure(ctx, a.pool, id, cause)
}

func (a *ReconcileAdapter) BindingRootEpoch(ctx context.Context) (string, error) {
	return bindingRootEpoch(ctx, a.pool)
}

// ListSelectorBindingIDs returns the ids of all bindings whose ROLE carries an
// ARM_LABELS selector (the periodic sweep target). RBAC rules-model 2026:
// the legacy per-binding access_binding_selector arm is gone
// — the sweep targets are exactly the role.rules ARM_LABELS bindings. Pool-scoped
// read; the sweep keeps the per-rule materialization defense-in-depth (a lost
// mirror-change event still re-converges).
func (a *ReconcileAdapter) ListSelectorBindingIDs(ctx context.Context) ([]domain.AccessBindingID, error) {
	rows, err := a.pool.Query(ctx,
		`SELECT DISTINCT b.id
		   FROM kaname.role_rule_selectors rrs
		   JOIN kaname.access_bindings b ON b.role_id = rrs.role_id
		  WHERE b.status = 'ACTIVE'`)
	if err != nil {
		return nil, fmt.Errorf("reconcile: list selector bindings: %w", err)
	}
	defer rows.Close()
	var out []domain.AccessBindingID
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("reconcile: scan selector binding id: %w", err)
		}
		out = append(out, domain.AccessBindingID(id))
	}
	return out, rows.Err()
}

// ЗДЕСЬ БЫЛ ПРЯМОЙ ПИСАТЕЛЬ В ЧУЖОЕ ХРАНИЛИЩЕ ОТНОШЕНИЙ — предмета нет.
//
// Реконсайлер применял свой набор кортежей ДВАЖДЫ: строкой намерения в журнал (та
// же транзакция, доставка «хотя бы один раз») и сразу после коммита — напрямую в
// движок, чтобы закрыть окно между коммитом и дренажом. Второй писатель нёс всю
// механику этого окна: упаковку по объектам, разбор конфликта записи, сильное
// чтение уже существующего, раунды с отступом.
//
// Окна нет: прямой факт складывается из строки журнала триггером, в той же
// транзакции. Материализация «после коммита» стала тождеством коммита, и всё, что
// её догоняло, снято вместе с ней.

// scopeTypeVerbs — набор глаголов, объявленный ТИПОМ якоря привязки
// (account/project); для якоря без собственного набора (cluster) — ВСЕ глаголы
// платформы.
//
// Запасной вариант нужен ради ЯРУСА, а не ради `v_*`: ярус выводится из
// развёрнутых глаголов правила, поэтому подстановка `*` на якоре без набора обязана
// по-прежнему давать полный набор — иначе роль-суперпользователь молча понизилась
// бы с администратора до наблюдателя. Отношения `v_*` на таком якоре не эмитятся
// всё равно (кластер обслуживается плоским коротким замыканием, не пообъектной
// материализацией).
//
// ЗДЕСЬ СТОЯЛО ПЕРЕСЕЧЕНИЕ наборов всех типов (`CommonVerbVocabulary`), и это была
// подмена по совпадению: пока наборы типов совпадали, пересечение равнялось «всем
// глаголам». Пересечение объявлено СУЖАЮЩИМСЯ, поэтому сужение набора у ЧУЖОГО
// типа отнимало глагол здесь — а понижение яруса на кластере ровно то, чего этот
// комментарий и обещал не допустить. Наблюдалось при kacho#1189: пересечение стало
// `[get list]`, ярус подстановки — `viewer`. Держит `scope_anchor_tier_test.go`.
// Каталог приходит ПАРАМЕТРОМ, а не спрашивается у литерала (kacho#1816):
// «какие глаголы объявлены» может измениться в РАБОТАЮЩЕМ процессе снятием
// строки, и читатель на литерале продолжил бы считать снятый тип живым до
// следующего перезапуска.
func scopeTypeVerbs(cat *catalog.Facts, scopeType string) []string {
	if set := cat.VerbsOfType(scopeType); len(set) > 0 {
		return set
	}
	return cat.AllVerbVocabulary()
}

// bindingSubjects — весь перечень субъектов выдачи. Пустой перечень — выдача,
// заведённая до дочерней таблицы субъектов: её субъект — одиночная пара строки
// (та же замена, что у чтения и у веера отзыва, `revoke_subject_fanout.go`).
func bindingSubjects(b domain.AccessBinding) []domain.Subject {
	if len(b.Subjects) > 0 {
		return b.Subjects
	}
	return []domain.Subject{{Type: b.SubjectType, ID: b.SubjectID}}
}

// MatchCreatedByQuery — текст и доводы отбора по создателю для вида `objectType`
// (kaname#1003) — ТОТ ЖЕ, которым отбирает `MatchCreatedByIAMDirect`. Экспортирован
// ради пробы плана (DoD S1 п.8 приёмки): `EXPLAIN` обязан судить исполняемый
// текст, а не выписанную копию, — копия разошлась бы с ним молча. ok=false — у
// вида факт создателя не хранится, и отбирать нечего.
func MatchCreatedByQuery(objectType string, scope domain.ScopeAnchor, creators []string) (string, []any, bool) {
	spec, ok := iamDirectScanSpecs[objectType]
	if !ok || spec.creatorIDCol == "" {
		return "", nil, false
	}
	q, args := matchCreatedBySQL(spec, scope, creators)
	return q, args, true
}
