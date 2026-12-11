// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package seed

// role_verb_reseed.go — досев проекции «роль → тип объекта × глагол» для
// системных ролей.
//
// # Зачем досев вообще
//
// Правило роли читают с ДВУХ сторон: селекторы отвечают «подходит ли объект»,
// проекция глаголов — «разрешено ли действие». Обе стороны пишет путь
// ПОЛЬЗОВАТЕЛЬСКОЙ роли (`Role.Create`/`Role.Update`), а системная роль
// заводится сырым SQL миграции и этим путём не проходит НИКОГДА. Роль с одной
// стороной адресует объект и не разрешает на нём ничего: вердикт по её выдаче —
// отказ, причём МОЛЧАЛИВЫЙ (пустое соединение не отличается от честного «права
// нет»).
//
// # Зернистость — ОДНА ТРАНЗАКЦИЯ НА РОЛЬ
//
// Прежде пересчёт шёл по всем ролям в одной транзакции, общей с досевом
// владельческих выдач. Отсюда два следствия, оба наблюдаемых: отказ на одной
// паре откатывал работу, к проекции отношения не имеющую, и откатывал пересчёт
// ВСЕХ прочих ролей — то есть оставлял проекцию неизвестной целиком, при том что
// самолечение обещано по ролям.
//
// Цена размена названа прямо: пересчёт перестаёт быть атомарным МЕЖДУ ролями,
// и состояние «часть ролей пересчитана, часть нет» становится наблюдаемым. Это
// законно и не ново — то же состояние наблюдается между двумя стартами и между
// правками двух разных ролей: проекция роли самодостаточна, и вердикт по роли A
// не читает строк роли B. Инвариант, который обязан удержаться, — ВНУТРИ роли,
// и его держит транзакция вокруг замены (снять всё, положить текущее).
//
// # Полос отказа ДВЕ, и смешивать их нельзя
//
// Транзиентная — база не ответила, часть ролей пересеяна: следующий старт
// пересчитает, и старт ронять не за что. Структурная — системные роли есть, а
// пересеяно НОЛЬ: механизм не работает, и повтор даст то же; «повтори позже»
// здесь есть ложь. Отличает их ПЕРЕПИСЬ, поэтому она возвращается вызывающему
// и попадает в текст отказа: без обеих величин «пересеяно ноль» неотличимо от
// «пересеяно не всё».
//
// # Своего SQL ЗАПИСИ здесь НЕТ — писателя зовут ЧЕРЕЗ ПОРТ
//
// Писатель проекции в дереве один — метод `RolesW().ReplaceRoleVerbs` порта
// записи, реализованный слоем репозитория. Досев решает лишь КОГДА и ДЛЯ КАКИХ
// ролей пересчитывать; решение «как писать» — форма строки, отображение отказов,
// транзакционность — ему не принадлежит и берётся у порта. Прямой импорт
// пакета-адаптера был бы тем же решением, принятым в чужом слое: писатель при нём
// остаётся один, а раскладка уже нарушена — это держит гейт дерева
// `internal/repohygiene/roleverbreseedwiring_test.go`.
//
// # Почему пул остаётся рядом с портом — и это НЕ вторая дверь к записи
//
// Приёмка (§2.1.6) называет у этого досева один вход — `kanamerepo.Repository`.
// Пул остаётся вторым, и только для ЧТЕНИЯ перечня системных ролей: читающая
// сторона порта (`Repository.Reader`) предпочитает РЕПЛИКУ, а досев исполняется
// на старте, когда отставание реплики наиболее вероятно. Прочитанный оттуда
// пустой перечень дал бы «осмотрено 0, пересеяно 0» — старт прошёл бы, проекция
// не пересеялась бы вовсе, и сказать об этом было бы некому. Запись при этом
// идёт ТОЛЬКО через порт: ни одного оператора записи в этом пакете нет.

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/catalog"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kanamerepo "github.com/PRO-Robotech/kaname/internal/repo/kaname"
)

// Исходы пересчёта одной роли — закрытый набор, приходит из констант этого
// пакета и никогда из запроса, поэтому кардинальность метки не растёт с
// трафиком.
const (
	// RoleVerbReseedOutcomeReseeded — транзакция роли закоммичена.
	RoleVerbReseedOutcomeReseeded = "reseeded"
	// RoleVerbReseedOutcomeFailed — транзакция роли откачена.
	RoleVerbReseedOutcomeFailed = "failed"
)

// RoleVerbReseedObserver — куда досев сообщает исход по каждой роли.
//
// Успехи считаются наравне с отказами: счётчик одних отказов не отличает
// «отказов не было» от «пересчёта не было вовсе», и путь, умерший целиком,
// выглядел бы здоровее всех.
type RoleVerbReseedObserver interface {
	IncRoleVerbReseed(outcome string)
}

// RoleVerbReseedCensus — перепись одного прогона досева.
//
// «Пересеяно» считает ЗАКОММИЧЕННЫЕ роли, а не начатые: при зернистости по роли
// транзакция роли либо закоммичена, либо нет, и называть надо первое. Иначе
// после отката печаталось бы число, которого в базе нет, — ровно тот класс, ради
// которого перепись и заводится.
type RoleVerbReseedCensus struct {
	// Completed — обход завершён; отменённая или непрочитанная перепись неполна.
	Completed bool
	// Examined — системных ролей с непустыми правилами прочитано.
	Examined int
	// Reseeded — ролей, чья транзакция закоммичена.
	Reseeded int
	// Pairs — пар, объявленных правилами закоммиченных ролей.
	Pairs int
	// Failed — ролей, чей окончательный пересчёт завершился отказом.
	Failed int
	// Только первый окончательный отказ роли. Подробности отмены есть лишь при SQLSTATE 57014.
	FirstFailureStage string
	FirstFailureClass string
	FirstQueryCancel  kanamerepo.InstallationQueryCancel
}

// Structural — полоса, на которой повтор даст то же самое: роли есть, пересеяна
// ни одна. Пустое множество ролей структурной полосой НЕ является — это свежая
// база, и роняя на ней старт, проверка краснела бы на достижении цели.
// Незавершённый обход не доказывает структурный отказ даже при нуле успехов.
func (c RoleVerbReseedCensus) Structural() bool {
	return c.Completed && c.Examined > 0 && c.Reseeded == 0 && c.Failed == c.Examined
}

// ReseedSystemRoleVerbs пересчитывает проекцию глаголов КАЖДОЙ живой системной
// роли с правилами, каждую роль — в собственной транзакции, и в той же
// транзакции — глаголы её правил на строках селекторов (kaname#878), снимая
// роль из очереди пересчёта. Роли арендатора и снятые роли перечень не
// содержит: очередь глаголов правил пересчитывает своя полоса
// (DrainSelectorVerbsQueue), проекцию роли арендатора — правка роли.
//
// Отказ на одной роли не прерывает обход: остальные обязаны быть пересеяны, и
// именно это отличает «база моргнула на одной строке» от «механизм не работает».
// Возвращается перепись (всегда, в том числе при отказе) и объединённая ошибка,
// чей текст несёт ОБЕ величины переписи.
//
// Наблюдатель необязателен: `nil` означает «исходы никуда не считать» — так его
// зовут операционные точки входа, у которых реестра метрик нет.
// Каталожный факт приходит ПАРАМЕТРОМ, а не спрашивается у литерала
// (kacho#1816): именно этот пересчёт пишет пары, чей тип обязан иметь ЖИВУЮ
// строку каталога (внешний ключ `role_verb_type_fk`). Оставь его на литерале — и
// снятый тип доедет до ключа и будет отвергнут им, то есть отказ придёт ЧУЖОЙ
// полосой.
func ReseedSystemRoleVerbs(
	ctx context.Context,
	repo kanamerepo.Repository,
	pool *pgxpool.Pool,
	cat *catalog.Facts,
	obs RoleVerbReseedObserver,
) (RoleVerbReseedCensus, error) {
	var census RoleVerbReseedCensus
	if err := ctx.Err(); err != nil {
		return census, err
	}

	roles, err := listMaterializingSystemRoles(ctx, pool)
	if err != nil {
		return census, errors.Join(err, ctx.Err())
	}
	return reseedListedRoleVerbs(ctx, repo, cat, obs, roles)
}

func reseedListedRoleVerbs(ctx context.Context, repo kanamerepo.Repository, cat *catalog.Facts, obs RoleVerbReseedObserver, roles []systemRoleRules) (RoleVerbReseedCensus, error) {
	census := RoleVerbReseedCensus{Examined: len(roles)}
	var failures []error
	for i := 0; i < len(roles); i++ {
		rr := roles[i]
		if err := ctx.Err(); err != nil {
			return census, errors.Join(append(failures, err)...)
		}
		pairs, failure, rerr := replaceRoleVerbsInOwnTx(ctx, repo, cat, rr.id)
		if rerr != nil {
			if i < census.Examined && failure.retryAdmission && ctx.Err() == nil {
				// Роль не дошла до записи. Одна новая транзакция после первого
				// прохода заново проверит допуск и прочитает правила под блокировкой.
				roles = append(roles, rr)
				continue
			}
			// Фиксируем исход работы до вызова наблюдателя: отмена после
			// последней законченной роли уже не прерывает обход.
			interrupted := ctx.Err()
			census.Completed = i == len(roles)-1 && interrupted == nil
			if census.Failed == 0 {
				census.FirstFailureStage = failure.stage
				census.FirstFailureClass = failure.class
				census.FirstQueryCancel = failure.cancel
			}
			census.Failed++
			failures = append(failures, rerr)
			if obs != nil {
				obs.IncRoleVerbReseed(RoleVerbReseedOutcomeFailed)
			}
			// Ошибка транзакционного helper уже отображена для RPC. Отмену
			// сохраняет сама перепись, пока обход ещё не завершён.
			if interrupted != nil {
				return census, errors.Join(append(failures, interrupted)...)
			}
			continue
		}
		census.Completed = i == len(roles)-1
		census.Reseeded++
		census.Pairs += pairs
		if obs != nil {
			obs.IncRoleVerbReseed(RoleVerbReseedOutcomeReseeded)
		}
	}
	census.Completed = true
	if len(failures) == 0 {
		return census, nil
	}
	return census, fmt.Errorf(
		"пересчёт проекции глаголов роли: осмотрено %d, пересеяно %d, отказало %d: %w",
		census.Examined, census.Reseeded, census.Failed, errors.Join(failures...))
}

type roleVerbFailure struct {
	stage, class   string
	cancel         kanamerepo.InstallationQueryCancel
	retryAdmission bool
}

// Обёртка транзакции может превратить оба вида конфликта в один Aborted.
// До RPC-преобразования различаем их по типизированной первичной причине.
func roleVerbFailureClass(primaryErr, mappedErr error) string {
	var db interface{ SQLState() string }
	if errors.As(primaryErr, &db) {
		switch db.SQLState() {
		case "40P01":
			return "deadlock"
		case "40001":
			return "serialization"
		}
	}
	switch code := status.Code(mappedErr); code {
	case codes.Aborted, codes.FailedPrecondition, codes.InvalidArgument, codes.Internal,
		codes.Unavailable, codes.PermissionDenied, codes.Canceled, codes.DeadlineExceeded:
		return code.String()
	default:
		return "other"
	}
}

// replaceRoleVerbsInOwnTx — одна роль, одна транзакция порта записи. Замена
// «снять всё, положить текущее» обязана быть атомарной: читатель цепи вердикта не
// вправе увидеть пустой промежуток, потому что в этом окне всякий вердикт по роли
// отказывает, и отказывает молча.
//
// Транзакцию открывает и закрывает `shared.DoWithObservedInstallationWriteTxVoid` — та же форма, что
// у соседнего досева этого пакета: одна транзакция на вызов, значит «на роль» —
// это вызов в цикле по ролям, а не отдельный механизм.
//
// Цена формы названа, а не умолчана: обёртка отображает отказ хранилища в ответ
// сервиса, поэтому в журнал приезжает не текст драйвера, а фиксированный. Полосу
// это не размывает — транзиентную от структурной отличает ПЕРЕПИСЬ (сколько ролей
// осмотрено против скольких закоммичено), а не текст отказа.
//
// Правила читаются ВНУТРИ транзакции под замком строки роли (`RulesForRegrain`),
// а не из перечня: перечень прочитан до первой транзакции, и проекция, сосчитанная
// по нему, могла бы переписать свежую правку роли устаревшей.
//
// В той же транзакции пересчитываются глаголы ПРАВИЛ на строках селекторов
// (`RegrainSelectorVerbs`, kaname#878): строка, впервые положенная досевом
// селекторов, несёт верхнюю границу и роль в очереди, и пересчёт снимает её.
func replaceRoleVerbsInOwnTx(
	ctx context.Context,
	repo kanamerepo.Repository,
	cat *catalog.Facts,
	roleID string,
) (int, roleVerbFailure, error) {
	pairs := 0
	stage := "open"
	var primaryErr error
	var openFailure kanamerepo.InstallationOpenFailure
	ctx = kanamerepo.WithInstallationOpenObserver(ctx, func(failure kanamerepo.InstallationOpenFailure) {
		openFailure = failure
	})
	if err := shared.DoWithObservedInstallationWriteTxVoid(ctx, repo, kanamerepo.AuthorityRole,
		func(ctx context.Context, w kanamerepo.Writer) (err error) {
			// Если тело завершилось успешно, следующим шагом будет Commit.
			defer func() {
				if err == nil {
					stage = "commit"
				}
			}()
			role := w.RolesW()
			id := domain.RoleID(roleID)
			stage = "read-rules"
			rules, policy, live, err := role.RulesForRegrain(ctx, id)
			if err != nil || !live {
				return err
			}
			sels := cat.GrantSelectors(cat.RegrainSelectors(rules), policy)
			verbs := cat.RoleVerbsFromSelectors(sels, policy)
			stage = "read-verbs"
			matches, err := role.RoleVerbsMatch(ctx, id, verbs)
			if err != nil {
				return err
			}
			if !matches {
				stage = "replace-verbs"
				if err := role.ReplaceRoleVerbs(ctx, id, verbs); err != nil {
					return err
				}
			}
			pairs = len(verbs)
			stage = "regrain-selectors"
			return role.RegrainSelectorVerbs(ctx, id, sels)
		}, func(err error) { primaryErr = err }); err != nil {
		failure := roleVerbFailure{stage: stage, class: roleVerbFailureClass(primaryErr, err)}
		if stage == "open" && openFailure.Stage != "" {
			failure = roleVerbFailure{stage: openFailure.Stage, class: openFailure.Class, cancel: openFailure.Cancel}
			if openFailure.Stage == "open-enter-v2" && openFailure.Class == "sql-query-canceled" &&
				openFailure.Cancel == (kanamerepo.InstallationQueryCancel{Reason: "statement-timeout", Context: "active", Site: "consumer-admission"}) {
				var backend interface{ SQLState() string }
				var cleanup interface{ PreparedCleanupFailed() bool }
				failure.retryAdmission = errors.As(primaryErr, &backend) && backend.SQLState() == "57014" &&
					(!errors.As(primaryErr, &cleanup) || !cleanup.PreparedCleanupFailed())
			}
		}
		return 0, failure, fmt.Errorf("пересчёт проекции роли %s: %w", roleID, err)
	}
	return pairs, roleVerbFailure{}, nil
}

// listMaterializingSystemRoles читает системные роли с непустыми правилами —
// то же множество, по которому идёт досев селекторов. Обход полностью вычитан
// ДО первой транзакции: строки роли открываются по одной, и держать живой курсор
// на том же соединении, что и запись, нельзя.
func listMaterializingSystemRoles(ctx context.Context, pool *pgxpool.Pool) ([]systemRoleRules, error) {
	rows, err := pool.Query(ctx,
		// Снятая роль ПРОПУСКАЕТСЯ, а не отвергается ключом (kacho#1913).
		//
		// Отзыв есть ПОМЕТКА: `is_system` и `rules` у снятой роли остаются
		// прежними навсегда, поэтому предикат без живости достаёт её всякий раз.
		// Её проекцию отвергает ключ `role_verb_role_live_fk`, и пересчёт
		// записывает это ОТКАЗОМ — то есть считает находкой правильное поведение
		// ключа. Прибор, у которого находки ложны, перестают читать; сверх того
		// счётчик отказов двигает вердикт старта к структурному.
		//
		// Пропуск, а не обработка отказа: у снятой роли проекции быть НЕ ДОЛЖНО,
		// и ключ здесь работает как задуман. Неверен был отбор.
		`SELECT id, rules FROM kaname.roles
		  WHERE is_system = true
		    AND live
		    AND rules IS NOT NULL
		    AND jsonb_typeof(rules) = 'array'
		    AND jsonb_array_length(rules) > 0`)
	if err != nil {
		return nil, fmt.Errorf("пересчёт проекции глаголов роли: перечислить системные роли: %w", err)
	}
	defer rows.Close()
	var out []systemRoleRules
	for rows.Next() {
		var (
			id  string
			raw []byte
		)
		if serr := rows.Scan(&id, &raw); serr != nil {
			return nil, fmt.Errorf("пересчёт проекции глаголов роли: разобрать строку роли: %w", serr)
		}
		parsed, derr := domain.DecodeRules(raw)
		if derr != nil {
			return nil, fmt.Errorf("пересчёт проекции глаголов роли: разобрать правила %s: %w", id, derr)
		}
		out = append(out, systemRoleRules{id: id, rules: parsed})
	}
	if rerr := rows.Err(); rerr != nil {
		return nil, fmt.Errorf("пересчёт проекции глаголов роли: обойти системные роли: %w", rerr)
	}
	return out, nil
}
