// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package seed

// orphan_scope_sweep.go — разовая идемпотентная уборка выдач, чья область УЖЕ
// УДАЛЕНА (задача kacho#810, продолжение kacho#792).
//
// ─────────────────────────────────────────────────────────────────────────────
// ПРЕДМЕТ
//
// kacho#792 закрыл ИСТОЧНИК: `Project.Delete` дренирует выдачи своей области в той же
// транзакции, что и снятие строки. Правка действует ВПЕРЁД и накопленного не
// убирает: у `access_bindings` нет внешнего ключа на `projects` (ссылка мягкая,
// межресурсная), поэтому каждое снятие проекта до kacho#792 оставляло свои выдачи
// живыми в состоянии ACTIVE, их кортежи — в движке, а реконсайлер продолжал их
// материализовать. Доступ живёт на объект, которого нет, и штатным путём не
// снимается: область, через которую привязку нашли бы, удалена.
//
// ─────────────────────────────────────────────────────────────────────────────
// ПОЧЕМУ ЭТО НЕ МИГРАЦИЯ — установлено, а не предпочтено
//
// Строка очереди в движок группируется по паре (субъект, объект) и несёт ВЕСЬ
// набор отношений субъекта на этом объекте, причём отзыв — намеренно БЕЗ
// совместимостного эха, которое несёт выдача (`fga_outbox/emitter.go`, emitTx).
// Ключ партиции дренажа выводится триггером и писателем не рендерится никогда.
// SQL, воспроизводящий эту форму, стал бы ВТОРЫМ КОДЕКОМ рядом с эмиттером и
// разошёлся бы с ним молча — именно там, где расхождение не видно, потому что на
// валидном входе оба отвечают одинаково.
//
// Плюс общая норма: применённую миграцию не правят (запрет #5), а ошибка в
// разовом ремонте данных становится неисправимой на месте.
//
// Поэтому уборка живёт на стороне Go и зовёт ТОТ ЖЕ путь, что и `Project.Delete`:
// `shared.RevokeBindingsInScope` → `Writer.EmitFGARelationDelete`.
//
// ─────────────────────────────────────────────────────────────────────────────
// ЧТО УБОРКА СУДИТ, А ЧТО НЕ БЕРЁТСЯ СУДИТЬ
//
// Только те области, чья строка лежит в СОБСТВЕННОЙ базе iam: `project` и
// `account`. Всё остальное (`cluster` — у него таблицы-владельца нет вовсе; любой
// межсервисный вид) уборка не трогает: она не вправе объявить отсутствующим то,
// чего не умеет прочитать. Отсутствие строки у чужого владельца — не её вопрос.
//
// `account` включён не «на всякий случай»: предикат для него тот же и решается
// так же локально, а замер на стенде даёт по нему НОЛЬ висячих выдач из 239 —
// потому что `Account.Delete` свои выдачи дренирует давно. То есть включение
// аккаунта превращает измеренный контроль в живое утверждение вместо допущения,
// которое держится чужим кодом и молча протухнет, если тот регрессирует.

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/outboxtypes"
	kanamerepo "github.com/PRO-Robotech/kaname/internal/repo/kaname"
)

// AuditEventOrphanScopeRevoked — тип события аудита разовой уборки. Словарь
// `audit_outbox.event_type` — регулярное выражение `iam.<часть>.<часть>`, а не
// закрытый перечень, поэтому новый литерал миграции НЕ требует (проверено по
// `audit_outbox_event_type_check`, миграция 0001).
const AuditEventOrphanScopeRevoked = "iam.access_binding.orphan_scope_revoked"

// OrphanScopeDefaultMaxScopes — сколько областей уборка берёт за один прогон.
// Прогон ОГРАНИЧЕН намеренно: он идёт на старте процесса и не вправе занимать его
// неограниченно. Остаток берёт следующий прогон, и о нём говорится вслух.
const OrphanScopeDefaultMaxScopes = 1000

// OrphanScope — область, чьей строки-владельца в базе iam больше нет.
type OrphanScope struct {
	ResourceType domain.ResourceType
	ResourceID   string
}

// OrphanScopeClaim identifies one attempt at one missing account or project.
type OrphanScopeClaim struct {
	OrphanScope
	Generation string
	Token      string
}

var ErrOrphanScopeClaimLost = errors.New("orphan-scope sweep: claim no longer current")

type OrphanScopeStore interface {
	PlanOrphanScopes(context.Context, int) (bool, int, error)
	ClaimOrphanScope(context.Context) (*OrphanScopeClaim, error)
	DeferOrphanScope(context.Context, OrphanScopeClaim) error
}

// OrphanScopeConfig — настройки уборки.
type OrphanScopeConfig struct {
	// MaxScopesPerRun ограничивает прогон. ≤0 → OrphanScopeDefaultMaxScopes.
	MaxScopesPerRun int
	// Logger — необязателен; nil → slog.Default().
	Logger *slog.Logger
}

// OrphanScopeResult — исход прогона.
//
// ScopesInspected печатается ВСЕГДА и отдельно от ScopesRevoked: без него «ноль
// убранного» неотличимо от «ноль осмотренного», а это разные ответы.
type OrphanScopeResult struct {
	// Executed — выполнила ли эта реплика перепись или обработку.
	Executed bool
	// ScopesInspected — сколько областей прогон рассмотрел.
	ScopesInspected int
	// ScopesRevoked — по скольким областям выдачи сняты.
	ScopesRevoked int
	// ScopesSkipped — сколько областей на момент транзакции ОКАЗАЛИСЬ ЖИВЫ и
	// потому не тронуты (перепроверка внутри транзакции).
	ScopesSkipped int
	// BindingsRevoked / TuplesRetracted — снятые строки выдач и эмитированные
	// снятия кортежей.
	BindingsRevoked int
	TuplesRetracted int
	// Truncated — упёрлись в потолок прогона, остаток берёт следующий.
	Truncated bool
}

// OrphanScopeSweeper — разовая уборка висячих областей.
type OrphanScopeSweeper struct {
	repo      kanamerepo.Repository
	store     OrphanScopeStore
	maxScopes int
	logger    *slog.Logger
}

// NewOrphanScopeSweeper собирает уборщик.
func NewOrphanScopeSweeper(repo kanamerepo.Repository, store OrphanScopeStore, cfg OrphanScopeConfig) *OrphanScopeSweeper {
	maxScopes := cfg.MaxScopesPerRun
	if maxScopes <= 0 {
		maxScopes = OrphanScopeDefaultMaxScopes
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	return &OrphanScopeSweeper{repo: repo, store: store, maxScopes: maxScopes, logger: logger}
}

// RunOnce publishes a bounded census and drains available scopes. A replica
// joining an existing pass can immediately process work from that pass.
func (s *OrphanScopeSweeper) RunOnce(ctx context.Context) (OrphanScopeResult, error) {
	planned, count, planErr := s.store.PlanOrphanScopes(ctx, s.maxScopes)
	res, drainErr := s.drain(ctx)
	res.Executed = planned || res.ScopesInspected > 0
	res.Truncated = count >= s.maxScopes
	if res.Executed {
		s.logger.InfoContext(ctx, "orphan-scope sweep complete",
			slog.Int("scopes_scheduled", count), slog.Int("scopes_inspected", res.ScopesInspected),
			slog.Int("scopes_revoked", res.ScopesRevoked), slog.Int("scopes_skipped", res.ScopesSkipped),
			slog.Int("bindings_revoked", res.BindingsRevoked), slog.Int("tuples_retracted", res.TuplesRetracted),
			slog.Bool("truncated", res.Truncated))
	}
	return res, errors.Join(planErr, drainErr)
}

// RunPending resumes interrupted work without enumerating bindings again.
func (s *OrphanScopeSweeper) RunPending(ctx context.Context) {
	tick := time.NewTicker(5 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			if _, err := s.drain(ctx); err != nil && ctx.Err() == nil {
				s.logger.WarnContext(ctx, "orphan-scope retry failed", slog.Any("err", err))
			}
		}
	}
}

func (s *OrphanScopeSweeper) drain(ctx context.Context) (OrphanScopeResult, error) {
	var res OrphanScopeResult
	var failures int
	var firstErr error
	for res.ScopesInspected < s.maxScopes {
		claim, err := s.store.ClaimOrphanScope(ctx)
		if err != nil {
			return res, errors.Join(firstErr, err)
		}
		if claim == nil {
			break
		}
		res.ScopesInspected++
		sc := claim.OrphanScope
		bindings, tuples, skipped, rerr := s.revokeScope(ctx, *claim)
		switch {
		case rerr != nil:
			if ctx.Err() != nil {
				return res, errors.Join(firstErr, rerr)
			}
			rerr = errors.Join(rerr, s.store.DeferOrphanScope(ctx, *claim))
			failures++
			if firstErr == nil {
				firstErr = rerr
			}
			s.logger.ErrorContext(ctx, "orphan-scope sweep: scope revoke failed",
				slog.String("resource_type", string(sc.ResourceType)),
				slog.String("resource_id", sc.ResourceID),
				slog.Any("err", rerr))
		case skipped:
			res.ScopesSkipped++
		default:
			res.ScopesRevoked++
			res.BindingsRevoked += bindings
			res.TuplesRetracted += tuples
		}
	}

	if failures > 0 {
		return res, fmt.Errorf("orphan-scope sweep: %d scope(s) failed, first: %w", failures, firstErr)
	}
	return res, nil
}

// revokeScope снимает выдачи ОДНОЙ висячей области в одной транзакции.
//
// Перепроверка отсутствия строки-владельца идёт ВНУТРИ той же транзакции, что и
// дренаж, а не по результату переписи снаружи: перепись читает другой снимок, и
// решение, принятое по нему, было бы проверкой-до-действия. Сегодня разойтись им
// нечем (идентификаторы не переиспользуются, поэтому «была висячей» — свойство
// монотонное), но правильность здесь держится оператором базы, а не рассуждением
// о том, чего не бывает.
func (s *OrphanScopeSweeper) revokeScope(ctx context.Context, claim OrphanScopeClaim) (bindings, tuples int, skipped bool, err error) {
	sc := claim.OrphanScope
	noun, ok := orphanScopeNoun(sc.ResourceType)
	if !ok {
		// Вид, чьего владельца iam не читает, до переписи дойти не может; если
		// дошёл — это расхождение переписи с уборкой, и молчать о нём нельзя.
		return 0, 0, false, fmt.Errorf("orphan-scope sweep: refusing to judge scope type %q — iam does not own its rows",
			sc.ResourceType)
	}
	terr := shared.DoWithInstallationWriteTxVoid(ctx, s.repo, kanamerepo.AuthorityBinding, func(ctx context.Context, w kanamerepo.Writer) error {
		finisher, ok := w.(interface {
			CompleteOrphanScope(context.Context, OrphanScopeClaim) error
		})
		if !ok {
			return errors.New("orphan-scope sweep: missing transaction claim check")
		}
		alive, aerr := orphanScopeStillAlive(ctx, w, sc)
		if aerr != nil {
			return aerr
		}
		if alive {
			skipped = true
			return finisher.CompleteOrphanScope(ctx, claim)
		}
		fgaDeletes, revoked, rerr := shared.RevokeBindingsInScope(ctx, w, sc.ResourceType, sc.ResourceID, noun)
		if rerr != nil {
			return rerr
		}
		// Признак «нечего было убирать» — НОЛЬ СНЯТЫХ СТРОК, а не пустой набор
		// кортежей. Выдача вправе не иметь ни одного материализованного кортежа
		// (реконсайлер до неё не дошёл, роль ничего не материализует), и судить о
		// проделанной работе по ведомости значило бы объявить такую уборку
		// несостоявшейся — ровно там, где она и нужна.
		if revoked == 0 {
			skipped = true
			return finisher.CompleteOrphanScope(ctx, claim)
		}
		bindings, tuples = revoked, len(fgaDeletes)
		if ferr := w.EmitFGARelationDelete(ctx, fgaDeletes); ferr != nil {
			return ferr
		}
		if err := w.EmitAuditEvent(ctx, outboxtypes.AuditEvent{
			EventType: AuditEventOrphanScopeRevoked,
			Payload: map[string]any{
				// Учётки-инициатора у уборки нет by construction: она идёт на старте
				// процесса, а не по чьему-то запросу. Пустая строка тут — факт, а не
				// потерянное значение; выдумывать актора нельзя.
				"actor":         "",
				"reason":        "scope row absent in iam database (orphan access bindings, issue #810)",
				"resource_type": string(sc.ResourceType),
				"resource_id":   sc.ResourceID,
				"tuples":        tuples,
			},
		}); err != nil {
			return err
		}
		return finisher.CompleteOrphanScope(ctx, claim)
	})
	if terr != nil {
		return 0, 0, false, terr
	}
	if skipped {
		return 0, 0, true, nil
	}
	return bindings, tuples, false, nil
}

// orphanScopeNoun — отображаемое существительное области для контрактного текста
// отказа дренажа. Оно же — перечень видов, которые уборка вправе судить.
func orphanScopeNoun(rt domain.ResourceType) (string, bool) {
	switch rt {
	case domain.ResourceType("project"):
		return "Project", true
	case domain.ResourceType("account"):
		return "Account", true
	default:
		return "", false
	}
}

// orphanScopeStillAlive — жива ли строка-владелец области в ЭТОЙ транзакции.
func orphanScopeStillAlive(ctx context.Context, w kanamerepo.Writer, sc OrphanScope) (bool, error) {
	// Публичное чтение скрывает приостановленный аккаунт. Снимать выдачи
	// можно только после проверки самой строки под замком установки.
	probe, ok := w.(interface {
		BindingScopeExists(context.Context, domain.ResourceType, string) (bool, error)
	})
	if !ok {
		return false, errors.New("orphan-scope sweep: physical scope check unavailable")
	}
	return probe.BindingScopeExists(ctx, sc.ResourceType, sc.ResourceID)
}
