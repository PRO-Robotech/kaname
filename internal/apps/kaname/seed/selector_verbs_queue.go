// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package seed

// selector_verbs_queue.go — пересчёт ОЧЕРЕДИ глаголов правил (kaname#878).
//
// # Окно, которое очередь закрывает
//
// Роль в очереди `kaname.role_selector_verbs_pending` несёт на строках
// селекторов ВЕРХНЮЮ ГРАНИЦУ глаголов правил — объединение по роли (заполнение
// миграцией 20261018030000) либо живые глаголы типа (досев селекторов
// системной роли, переходный страж схемы для писателя прежней версии). Решение о
// доступе по такой роли — прежнее, «по роли»: глагол одного правила сочетается с
// охватом другого. Окно закрыто ровно тогда, когда очередь пуста.
//
// # Почему разбор живёт, а не кончается на пустой очереди
//
// Один проход оставлял роль, чей пересчёт сорвался, с верхней границей до
// следующего рестарта, и длина очереди не была видна ниоткуда. Кончаться на
// первой пустой очереди тоже нельзя: очередь пополняется и после — писатель
// прежней версии во время перекатки (переходный страж схемы) и системная роль,
// чей пересчёт на старте сорвался. Поэтому разбор идёт, пока жив процесс:
// пауза `every` после прохода, оставившего очередь непустой, и десять таких
// пауз после пустого. Каждый проход сообщает перепись — сколько осмотрено,
// пересчитано, отказало и сколько осталось, — В ТОМ ЧИСЛЕ на пустой очереди:
// иначе «ноль» неотличим от «не мерили».
//
// # Зернистость — роль
//
// Правила читаются и карты вычисляются до входа в транзакцию писателя.
// В короткой транзакции снимок перепроверяется под замком строки роли
// (`RulesForRegrain`), карты пишутся по отпечатку правила, затем подтверждается
// работа и снимается роль (`RegrainSelectorVerbs`). Отказ одной роли
// — в том числе неразбираемые правила — считается по этой роли и не прерывает
// проход: остальные пересчитываются.
//
// # Реплики
//
// Реплики выбирают доступные роли по одной через SKIP LOCKED. Аренда не
// занимает соединение. Каждая постановка создаёт новое поколение, в том числе
// при уже существующей pending-строке. Последний замок писателя защищает
// завершение: поколение, UUID и время БД проверяются в транзакции, которая
// пишет точные карты и удаляет pending-строку. Прерванная попытка становится
// доступна по истечении аренды.
//
// # Предикат снятия
//
// Цикл — переходный механизм перекатки на эту версию: он нужен, пока на
// установке есть роли, заполненные миграцией, и писатели прежней версии.
// Снимается вместе с переходным стражем схемы
// (`role_rule_selectors_verbs_uncomputed`), когда
//
//	SELECT count(*) FROM kaname.role_selector_verbs_pending  →  0
//
// на всех установках после выкатки этой версии. Сама очередь остаётся: в неё
// кладёт «не вычисленные» строки досев селекторов системной роли, и снимает их
// пересчёт проекции системных ролей на старте (ReseedSystemRoleVerbs).

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"reflect"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/catalog"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kanamerepo "github.com/PRO-Robotech/kaname/internal/repo/kaname"
)

// SelectorVerbsCensus — перепись одного прохода пересчёта очереди.
type SelectorVerbsCensus struct {
	// Examined — ролей, которые эта реплика получила в обработку.
	Examined int
	// Regrained — ролей, чья транзакция закоммичена (карты точные, роль снята).
	Regrained int
	// Failed — ролей, чья транзакция откачена; они остаются в очереди.
	Failed int
	// Pending — длина очереди ПОСЛЕ прохода, прочитанная заново: в неё входят и
	// роли, поставленные за время прохода.
	Pending int
}

// RoleProjectionSource связывает факты каталога и писателя одной редакции
// перед началом транзакции отдельной роли.
type RoleProjectionSource func(context.Context) (context.Context, kanamerepo.Repository, *catalog.Facts, error)

// RegrainQueuedSelectorVerbs — один проход по очереди: каждая роль своей
// транзакцией писателя.
//
// Выбор доступной работы и измерение длины идут через пишущий PostgreSQL.
// Точные карты и подтверждение записывает одна транзакция писателя.
//
// Ошибка — объединение отказов ролей; перепись возвращается всегда.
func RegrainQueuedSelectorVerbs(
	ctx context.Context,
	repo kanamerepo.Repository,
	pool *pgxpool.Pool,
	cat *catalog.Facts,
) (SelectorVerbsCensus, error) {
	return regrainQueuedSelectorVerbs(ctx, pool, 30*time.Second, staticRoleProjection(repo, cat))
}

func staticRoleProjection(repo kanamerepo.Repository, cat *catalog.Facts) RoleProjectionSource {
	return func(ctx context.Context) (context.Context, kanamerepo.Repository, *catalog.Facts, error) {
		return ctx, repo, cat, nil
	}
}

func regrainQueuedSelectorVerbs(ctx context.Context, pool *pgxpool.Pool, retry time.Duration, source RoleProjectionSource) (SelectorVerbsCensus, error) {
	var census SelectorVerbsCensus
	var cutoff time.Time
	if err := pool.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&cutoff); err != nil {
		census.Pending = -1
		return census, fmt.Errorf("пересчёт очереди глаголов правил: часы PostgreSQL: %w", err)
	}

	var failures []error
	for {
		claim, err := claimSelectorVerbs(ctx, pool, cutoff)
		if err != nil {
			failures = append(failures, fmt.Errorf("выбрать роль из очереди глаголов: %w", err))
			break
		}
		if claim.RoleID == "" {
			break
		}
		census.Examined++
		applied, err := applySelectorVerbsClaim(ctx, pool, source, claim, retry)
		if err != nil {
			census.Failed++
			failures = append(failures, err)
		}
		if applied {
			census.Regrained++
		}
	}
	if ctx.Err() != nil {
		census.Pending = -1
	} else if err := pool.QueryRow(ctx,
		`SELECT count(*) FROM kaname.role_selector_verbs_pending`).Scan(&census.Pending); err != nil {
		failures = append(failures, fmt.Errorf("пересчёт очереди глаголов правил: длина очереди: %w", err))
		census.Pending = -1
	} else if err := pruneSelectorVerbsWork(ctx, pool); err != nil {
		failures = append(failures, fmt.Errorf("очистить завершённую работу очереди глаголов: %w", err))
	}
	if len(failures) == 0 {
		return census, nil
	}
	return census, fmt.Errorf("пересчёт очереди глаголов правил: осмотрено %d, пересчитано %d, отказало %d: %w",
		census.Examined, census.Regrained, census.Failed, errors.Join(failures...))
}

const (
	selectorVerbsLease          = time.Minute
	selectorVerbsAttemptTimeout = 30 * time.Second
)

func claimSelectorVerbs(ctx context.Context, pool *pgxpool.Pool, cutoff time.Time) (kanamerepo.SelectorVerbsClaim, error) {
	var claim kanamerepo.SelectorVerbsClaim
	err := pool.QueryRow(ctx, `WITH candidate AS (
	    SELECT w.role_id FROM kaname.role_selector_verbs_work w
	    JOIN kaname.role_selector_verbs_pending p ON p.role_id = w.role_id
	    WHERE w.completed IS DISTINCT FROM w.requested AND w.available_at <= $1
	    ORDER BY w.available_at, w.role_id
	    LIMIT 1 FOR UPDATE OF w SKIP LOCKED
	)
	UPDATE kaname.role_selector_verbs_work w
	SET lease_token = gen_random_uuid(), available_at = clock_timestamp() + $2::interval
	FROM candidate WHERE candidate.role_id = w.role_id
	RETURNING w.role_id, w.requested::text, w.lease_token::text`, cutoff, selectorVerbsLease).
		Scan(&claim.RoleID, &claim.Generation, &claim.Token)
	if errors.Is(err, pgx.ErrNoRows) {
		return claim, nil
	}
	return claim, err
}

func applySelectorVerbsClaim(ctx context.Context, pool *pgxpool.Pool, source RoleProjectionSource,
	claim kanamerepo.SelectorVerbsClaim, retry time.Duration) (bool, error) {
	attemptCtx, cancel := context.WithTimeout(ctx, selectorVerbsAttemptTimeout)
	defer cancel()
	roleCtx, repo, cat, err := source(attemptCtx)
	if err == nil {
		roleCtx = kanamerepo.WithSelectorVerbsClaim(roleCtx, claim)
		err = regrainOneRole(roleCtx, repo, pool, cat, claim.RoleID)
	} else {
		err = fmt.Errorf("выбрать редакцию для пересчёта глаголов роли %s: %w", claim.RoleID, err)
	}
	if err == nil {
		return true, nil
	}
	if ctx.Err() != nil {
		return false, errors.Join(err, ctx.Err())
	}

	// A failed Commit can have applied the receipt. Check it before releasing
	// an owned attempt. A newer generation or a different token never matches.
	cleanup, stop := context.WithTimeout(ctx, 5*time.Second)
	defer stop()
	completed, resolveErr := resolveSelectorVerbsAttempt(cleanup, pool, claim, retry)
	if resolveErr != nil {
		return false, errors.Join(err, resolveErr)
	}
	if completed {
		return true, nil
	}
	if errors.Is(err, kanamerepo.ErrSelectorVerbsClaimLost) {
		return false, nil
	}
	return false, err
}

func resolveSelectorVerbsAttempt(ctx context.Context, pool *pgxpool.Pool, claim kanamerepo.SelectorVerbsClaim, retry time.Duration) (bool, error) {
	var completed bool
	err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		// Wait for a possibly still committing application, then read its
		// receipt with a fresh READ COMMITTED snapshot. Later generations
		// have their own receipts and cannot overwrite this one.
		if _, err := tx.Exec(ctx, `SELECT 1 FROM kaname.role_selector_verbs_work
		    WHERE role_id = $1 FOR UPDATE`, string(claim.RoleID)); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `SELECT EXISTS (
		    SELECT FROM kaname.role_selector_verbs_completion
		    WHERE role_id = $1 AND generation = $2::uuid AND token = $3::uuid
		)`, string(claim.RoleID), claim.Generation, claim.Token).Scan(&completed); err != nil {
			return err
		}
		if completed {
			return nil
		}
		_, err := tx.Exec(ctx, `UPDATE kaname.role_selector_verbs_work
		    SET lease_token = NULL, available_at = clock_timestamp() + $4::interval
		    WHERE role_id = $1 AND requested = $2::uuid AND lease_token = $3::uuid`,
			string(claim.RoleID), claim.Generation, claim.Token, retry)
		return err
	})
	return completed, err
}

func pruneSelectorVerbsWork(ctx context.Context, pool *pgxpool.Pool) error {
	// Adjacent versions and ordinary role edits may remove pending work
	// themselves. Skip rows owned by concurrent enqueues and applications.
	_, err := pool.Exec(ctx, `WITH unused AS (
	    DELETE FROM kaname.role_selector_verbs_work WHERE role_id IN (
	        SELECT w.role_id FROM kaname.role_selector_verbs_work w
	        WHERE w.available_at < statement_timestamp() - interval '1 day'
	          AND NOT EXISTS (SELECT FROM kaname.role_selector_verbs_pending p WHERE p.role_id = w.role_id)
	        ORDER BY w.available_at, w.role_id LIMIT 64 FOR UPDATE OF w SKIP LOCKED
	    )
	)
	DELETE FROM kaname.role_selector_verbs_completion WHERE ctid IN (
	    SELECT ctid FROM kaname.role_selector_verbs_completion
	    WHERE finished_at < statement_timestamp() - interval '1 day'
	    ORDER BY finished_at LIMIT 64 FOR UPDATE SKIP LOCKED
	)`)
	return err
}

// DrainSelectorVerbsQueue разбирает очередь, пока жив контекст: после прохода,
// оставившего очередь непустой, — пауза `every`, после пустого — десять таких
// пауз (`idleFactor`). Возвращается только отменой контекста: окно миграции
// закрывается пустой очередью, но пополнить её вправе и после — переходный
// страж схемы, досев системной роли, — и разобрать пополненное некому, если
// разбор кончился.
//
// `report` получает перепись и отказ КАЖДОГО прохода, включая пустые (nil — не
// сообщать): длина очереди видна на каждом шаге, и «ноль» — измеренный ноль.
//
// Каталожный факт берётся у источника на КАЖДОМ проходе: применение манифеста в
// работающем процессе меняет набор глаголов, и пересчёт по старому снимку
// записал бы карту, которой каталог уже не отвечает.
func DrainSelectorVerbsQueue(
	ctx context.Context,
	repo kanamerepo.Repository,
	pool *pgxpool.Pool,
	src catalog.Source,
	every time.Duration,
	report func(SelectorVerbsCensus, error),
) error {
	return drainSelectorVerbsQueue(ctx, every, report, func(ctx context.Context) (SelectorVerbsCensus, error) {
		return regrainQueuedSelectorVerbs(ctx, pool, every, staticRoleProjection(repo, src.Facts()))
	})
}

// DrainPublishedSelectorVerbsQueue выбирает подтверждённую редакцию для каждой роли.
func DrainPublishedSelectorVerbsQueue(ctx context.Context, pool *pgxpool.Pool, source RoleProjectionSource,
	every time.Duration, report func(SelectorVerbsCensus, error),
) error {
	if source == nil {
		return fmt.Errorf("не настроен источник редакции для пересчёта глаголов правил")
	}
	return drainSelectorVerbsQueue(ctx, every, report, func(ctx context.Context) (SelectorVerbsCensus, error) {
		return regrainQueuedSelectorVerbs(ctx, pool, every, source)
	})
}

func drainSelectorVerbsQueue(ctx context.Context, every time.Duration, report func(SelectorVerbsCensus, error),
	pass func(context.Context) (SelectorVerbsCensus, error),
) error {
	for {
		census, err := pass(ctx)
		if cerr := ctx.Err(); cerr != nil {
			return fmt.Errorf("разбор очереди глаголов правил остановлен: %w", cerr)
		}
		if report != nil {
			report(census, err)
		}
		pause := every
		if err == nil && census.Pending == 0 {
			pause = every * idleFactor
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("разбор очереди глаголов правил остановлен при длине очереди %d: %w",
				census.Pending, ctx.Err())
		case <-time.After(pause):
		}
	}
}

// idleFactor — во сколько раз пауза после пустого прохода длиннее паузы после
// непустого. Пустая очередь пополняется редко (перекатка, сорванный пересчёт
// на старте), и чтение её длины — одно обращение по пустому индексу.
const idleFactor = 10

// readSelectorVerbsRole читает только входы расчёта на пишущем PostgreSQL.
func readSelectorVerbsRole(ctx context.Context, pool *pgxpool.Pool, id domain.RoleID) (domain.Rules, domain.RulePolicy, bool, error) {
	var raw []byte
	var isSystem, live bool
	var ownerModule sql.NullString
	err := pool.QueryRow(ctx, `SELECT CASE WHEN jsonb_typeof(rules) = 'array' THEN rules ELSE '[]'::jsonb END,
	    is_system, owner_module, live FROM kaname.roles WHERE id = $1`, string(id)).
		Scan(&raw, &isSystem, &ownerModule, &live)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, domain.RulePolicy{}, false, nil
	}
	if err != nil {
		return nil, domain.RulePolicy{}, false, err
	}
	rules, err := domain.DecodeRules(raw)
	return rules, domain.PolicyOfRole(isSystem, ownerModule.String), live, err
}

func regrainOneRole(ctx context.Context, repo kanamerepo.Repository, pool *pgxpool.Pool, cat *catalog.Facts, id domain.RoleID) error {
	rules, policy, live, err := readSelectorVerbsRole(ctx, pool, id)
	if err != nil {
		return fmt.Errorf("прочитать правила для пересчёта глаголов роли %s: %w", id, err)
	}
	var sels []domain.RuleSelector
	if live {
		sels = cat.GrantSelectors(cat.RegrainSelectors(rules), policy)
	}
	var primaryErr error
	if err := shared.DoWithObservedInstallationWriteTxVoid(ctx, repo, kanamerepo.AuthorityRole,
		func(ctx context.Context, w kanamerepo.Writer) error {
			currentRules, currentPolicy, currentLive, err := w.RolesW().RulesForRegrain(ctx, id)
			if err != nil {
				return err
			}
			if currentLive != live || currentPolicy != policy || !reflect.DeepEqual(currentRules, rules) {
				return kanamerepo.ErrSelectorVerbsClaimLost
			}
			return w.RolesW().RegrainSelectorVerbs(ctx, id, sels)
		}, func(err error) { primaryErr = err }); err != nil {
		if errors.Is(primaryErr, kanamerepo.ErrSelectorVerbsClaimLost) {
			return kanamerepo.ErrSelectorVerbsClaimLost
		}
		return fmt.Errorf("пересчёт глаголов правил роли %s: %w", id, err)
	}
	return nil
}
