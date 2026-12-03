// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package seed

// orphan_mirror_sweep.go — обнаружение и починка строк зеркала ресурса,
// оставшихся БЕЗ РОДИТЕЛЯ (задача `PRO-Robotech/kacho#2051`).
//
// ─────────────────────────────────────────────────────────────────────────────
// ПРЕДМЕТ
//
// Строка `kaname.resource_mirror` с пустым родителем не матчится НИ ОДНОЙ
// выдачей: реконсайлер разворачивает выдачи по родителю и по меткам, а при
// пустом родителе область не совпадает ни с проектной, ни с аккаунтной. Ресурс
// остаётся с одним иерархическим кортежем, который в плоской модели сам по себе
// доступа не даёт, — **владелец своего ресурса не видит**. Наблюдалось на живом
// стенде: владелец сети не видел таблиц маршрутизации, от которых зависят все
// его подсети.
//
// Класс шире исторических данных: приём регистрации непустого родителя НЕ
// ТРЕБУЕТ (колонки объявлены `DEFAULT ''::text NOT NULL`), поэтому производитель,
// приславший пустого родителя, заводит такую строку и сегодня.
//
// ─────────────────────────────────────────────────────────────────────────────
// ПОЧЕМУ ПРИЁМ НЕ НАЧИНАЕТ ОТВЕРГАТЬ ПУСТОГО РОДИТЕЛЯ
//
// Задача называла это первым исходом: отвергнуть — и класс невозможен by
// construction. Исход НЕ выбран, и причина не в цене: **контракт объявляет
// пустой родитель законным**, а кластерная область матчит такую строку
// безусловно. Отвергать значило бы сломать регистрацию ресурса, чей родитель —
// кластер. Поэтому берутся пункты 2–4 предиката: обнаружение, починка, проба.
//
// ─────────────────────────────────────────────────────────────────────────────
// СИРОТСТВО — ПО ТРЁМ НОСИТЕЛЯМ СРАЗУ, а не по одной колонке
//
// Родителя несут ТРИ разных места, и у каждого свой потребитель:
//
//	parent_project_id      колонка зеркала   → вложенность проектной выдачи
//	parent_account_id      колонка зеркала   → вложенность аккаунтной выдачи
//	                                            (с резолвом project→account)
//	resource_parent_edge   таблица цепи      → представление решения о доступе
//
// Пустой ОДИН из них законен: ресурс, лежащий прямо в аккаунте, проектного
// родителя не имеет, и это не дефект. Сиротой строка становится, когда пусты
// ВСЕ ТРИ: тогда её не видит ни путь материализации, ни путь решения.
//
// Предикат по одной колонке дал бы находки на законных строках — и был бы снят
// первым же читателем как ложно срабатывающий.
//
// ─────────────────────────────────────────────────────────────────────────────
// ЧТО ПОЧИНИМО ИЗНУТРИ СЛУЖБЫ, А ЧТО НЕТ — ГРАНИЦА НАЗВАНА, А НЕ ОБОЙДЕНА
//
// Зеркало держит ресурсы ЧУЖИХ владельцев (compute / vpc / loadbalancer): свои
// типы служба читает из собственных таблиц и в зеркало не кладёт. Значит
// родителя чужого ресурса знает ВЛАДЕЛЕЦ, а спросить его служба не может —
// она ЛИСТ графа вызовов: её зовут, она не зовёт никого из доменов, и обратный
// вызов замкнул бы граф. Ацикличность — несущее свойство, а не соглашение.
//
// Отсюда два РАЗНЫХ исхода, и смешивать их нельзя:
//
//	ПОЧИНИМО      цепь предков есть, колонки пусты → родитель выводится
//	              ТОЙ ЖЕ базой из `resource_parent_edge`. Это не догадка: цепь
//	              прислал сам владелец при регистрации;
//	НЕ ПОЧИНИМО   нет ни колонок, ни цепи → внутри службы родителя взять
//	              НЕОТКУДА. Такая строка НАЗЫВАЕТСЯ числом и координатой;
//	              приводит её к факту повторная регистрация владельцем.
//
// Проход, который «починил» бы вторую группу, выдумав родителя, был бы хуже
// отсутствующего: он раздал бы доступ по выдуманной вложенности.
//
// ─────────────────────────────────────────────────────────────────────────────
// ПЕРЕПИСЬ И ПУТЬ РЕМОНТА
//
// Стартовый проход считает строки, которые ждут ремонта владельцем БД,
// отдельно от строк без цепи, которым нужна повторная регистрация владельцем
// ресурса. При явном запуске migrator перепись также показывает итог починки.

import (
	"context"
	"fmt"
	"log/slog"
)

// OrphanMirrorDefaultMaxRows — потолок прогона по умолчанию.
const OrphanMirrorDefaultMaxRows = 1000

// OrphanMirrorRow — одна строка зеркала без родителя.
type OrphanMirrorRow struct {
	ObjectType string
	ObjectID   string
	// RepairableFromChain — цепь предков у строки ЕСТЬ, значит родителя можно
	// вывести той же базой. Ложь означает, что внутри службы его взять неоткуда.
	RepairableFromChain bool
}

// String — координата строки для текста находки.
func (r OrphanMirrorRow) String() string { return r.ObjectType + ":" + r.ObjectID }

// OrphanMirrorStore holds the singleton lock on the census connection.
type OrphanMirrorStore interface {
	TryAcquireSingletonOrphanMirrorLock(context.Context) (OrphanMirrorSession, func(context.Context), error)
}

type OrphanMirrorSession interface {
	CountMirrorRows(context.Context) (int, error)
	ListOrphanMirrorRows(context.Context, int) ([]OrphanMirrorRow, error)
}

type orphanMirrorRepairSession interface {
	RepairMirrorParentFromChain(context.Context, string, string) (bool, error)
}

// OrphanMirrorConfig — настройки прохода.
type OrphanMirrorConfig struct {
	// MaxRowsPerRun ограничивает прогон. ≤0 → OrphanMirrorDefaultMaxRows.
	MaxRowsPerRun int
	// Logger — необязателен; nil → slog.Default().
	Logger *slog.Logger
}

// OrphanMirrorResult — исход прогона.
//
// Перепись и исход ремонта печатаются по отдельности. «Ноль починенного»
// неотличимо от «ноль осмотренного» и от «чинить было нечем», а это три разных
// ответа, требующих трёх разных действий.
type OrphanMirrorResult struct {
	// Executed — этот ли прогон взял общий замок и вёл проход.
	Executed bool
	// MirrorRows — строк в зеркале ВСЕГО (знаменатель).
	MirrorRows int
	// Orphans — из них без родителя в колонках зеркала.
	Orphans int
	// Repaired — сколько починено выводом из цепи предков.
	Repaired int
	// NeedsOwnerRepair lists the mirrors with a stored parent that startup found.
	NeedsOwnerRepair []OrphanMirrorRow
	// LeftToOwner — сколько осталось владельцу: ни колонок, ни цепи, внутри
	// службы родителя взять неоткуда.
	LeftToOwner []OrphanMirrorRow
	// Truncated — выборка достигла предела прогона.
	Truncated bool
}

// Census — перепись одной строкой. Печатается всегда, включая чистый прогон.
func (r OrphanMirrorResult) Census() string {
	return fmt.Sprintf(
		"перепись зеркала: строк %d, из них без родителя %d, починено цепью предков %d, "+
			"осталось владельцу %d, ждёт починки владельцем БД %d",
		r.MirrorRows, r.Orphans, r.Repaired, len(r.LeftToOwner), len(r.NeedsOwnerRepair))
}

// OrphanMirrorSweeper — проход по зеркалу.
type OrphanMirrorSweeper struct {
	store   OrphanMirrorStore
	maxRows int
	logger  *slog.Logger
}

// NewOrphanMirrorSweeper собирает проход.
func NewOrphanMirrorSweeper(store OrphanMirrorStore, cfg OrphanMirrorConfig) *OrphanMirrorSweeper {
	maxRows := cfg.MaxRowsPerRun
	if maxRows <= 0 {
		maxRows = OrphanMirrorDefaultMaxRows
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	return &OrphanMirrorSweeper{store: store, maxRows: maxRows, logger: logger}
}

// RunOnce выполняет перепись под общим замком. Ремонт каждой строки
// сериализует собственная транзакция глобального писателя.
//
// Повтор безопасен: починенная строка в следующую перепись не попадает (у неё
// появился родитель), а непочинимая попадает снова и снова НАЗЫВАЕТСЯ — это не
// шум, а единственное место, где видно, что владелец ещё не перерегистрировал
// ресурс.
//
// Отказ починки ОДНОЙ строки не роняет остальные: он считается, называется и
// возвращается ошибкой в конце. Иначе одна неподатливая строка блокировала бы
// все последующие на каждом прогоне.
func (s *OrphanMirrorSweeper) RunOnce(ctx context.Context) (OrphanMirrorResult, error) {
	session, release, err := s.store.TryAcquireSingletonOrphanMirrorLock(ctx)
	if err != nil {
		return OrphanMirrorResult{}, fmt.Errorf("orphan-mirror sweep: acquire singleton lock: %w", err)
	}
	if session == nil {
		s.logger.InfoContext(ctx, "orphan-mirror sweep: singleton lock held by another process — skipping")
		return OrphanMirrorResult{Executed: false}, nil
	}
	defer func() {
		if release != nil {
			release(ctx)
		}
	}()

	res := OrphanMirrorResult{Executed: true}

	// Знаменатель берётся ПЕРВЫМ и печатается даже при нуле сирот: без него
	// «сирот ноль» не отличить от пустого зеркала.
	total, err := session.CountMirrorRows(ctx)
	if err != nil {
		return res, fmt.Errorf("orphan-mirror sweep: count mirror rows: %w", err)
	}
	res.MirrorRows = total

	rows, err := session.ListOrphanMirrorRows(ctx, s.maxRows)
	if err != nil {
		return res, fmt.Errorf("orphan-mirror sweep: list orphan rows: %w", err)
	}
	res.Orphans = len(rows)
	res.Truncated = len(rows) >= s.maxRows

	repair, canRepair := session.(orphanMirrorRepairSession)
	if canRepair {
		// The signed entry requires a session without advisory locks. Each
		// repair holds its own global authority fence and rechecks the row.
		release(ctx)
		release = nil
	}
	var failures []string
	for _, row := range rows {
		if !row.RepairableFromChain {
			// Внутри службы родителя взять неоткуда — она лист графа. Строка
			// НАЗЫВАЕТСЯ, а не чинится выдуманным родителем.
			res.LeftToOwner = append(res.LeftToOwner, row)
			continue
		}
		if !canRepair {
			res.NeedsOwnerRepair = append(res.NeedsOwnerRepair, row)
			continue
		}
		repaired, rerr := repair.RepairMirrorParentFromChain(ctx, row.ObjectType, row.ObjectID)
		if rerr != nil {
			failures = append(failures, fmt.Sprintf("%s: %v", row, rerr))
			continue
		}
		if !repaired {
			// Цепь была на момент переписи и исчезла к моменту починки — гонка
			// со снятием регистрации. Строка уходит владельцу, а не считается
			// починенной: засчитать её значило бы соврать переписи.
			res.LeftToOwner = append(res.LeftToOwner, row)
			continue
		}
		res.Repaired++
	}

	s.logger.InfoContext(ctx, "orphan-mirror sweep: "+res.Census())
	for _, row := range res.LeftToOwner {
		s.logger.WarnContext(ctx,
			"orphan-mirror sweep: строка зеркала без родителя и без цепи предков — "+
				"внутри службы родителя взять неоткуда (она лист графа); строку приводит "+
				"к факту повторная регистрация ВЛАДЕЛЬЦЕМ",
			slog.String("object_type", row.ObjectType),
			slog.String("object_id", row.ObjectID))
	}
	if len(res.NeedsOwnerRepair) > 0 {
		s.logger.WarnContext(ctx, "orphan-mirror sweep: owner repair available",
			slog.Int("rows", len(res.NeedsOwnerRepair)),
			slog.String("command", "kaname-migrator authority-bundle repair-orphan-mirrors"))
	}
	if res.Truncated {
		s.logger.InfoContext(ctx, "orphan-mirror sweep: достигнут предел выборки",
			slog.Int("max_rows", s.maxRows))
	}

	if len(failures) > 0 {
		return res, fmt.Errorf("orphan-mirror sweep: починка не удалась по %d строкам: %v",
			len(failures), failures)
	}
	return res, nil
}
