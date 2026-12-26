// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

// dangling_project_mirror_adapter.go — pgx-адаптер порта
// seed.DanglingProjectMirrorStore (стадия S2 приёмки
// `non-empty-project-is-not-deleted.md`).
//
// Норма, граница и довод «ничего не удаляет и родителя не выдумывает» — в шапке
// `internal/apps/kaname/seed/dangling_project_mirror_sweep.go`; здесь они не
// пересказываются, чтобы два места об одном предмете не разошлись.
//
// Число сирот считается ТЕМ ЖЕ предикатом в ТОМ ЖЕ снимке, что и выборка:
// `count(*) OVER ()` вычисляется до `LIMIT`, поэтому потолок отрезает
// названные строки, а не счёт. Знаменатель и выборка читаются в общей транзакции.

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
)

// danglingProjectMirrorSingletonLockKey — известный ключ общего замка прохода.
// Отличен от ключей обратного заполнения ("P8BF"), прохода по пустому родителю
// ("OMSW") и уборки висячих областей ("OSSW"): два разных прохода не вправе
// исключать друг друга. Мнемоника "OMPN" — orphan mirror, parent named.
// Различность держит `singleton_lock_keys_distinct_test.go`.
const danglingProjectMirrorSingletonLockKey int64 = 0x4F_4D_50_4E // "OMPN"

// DanglingProjectMirrorAdapter — адаптер прохода.
type DanglingProjectMirrorAdapter struct {
	pool     *pgxpool.Pool
	revision string
}

// NewDanglingProjectMirrorAdapter собирает адаптер над пулом.
func NewDanglingProjectMirrorAdapter(pool *pgxpool.Pool) *DanglingProjectMirrorAdapter {
	return &DanglingProjectMirrorAdapter{pool: pool}
}

var _ seed.DanglingProjectMirrorStore = (*DanglingProjectMirrorAdapter)(nil)

// ForRelease lets startup replicas share a recent census of the same release.
func (a *DanglingProjectMirrorAdapter) ForRelease(revision string) *DanglingProjectMirrorAdapter {
	return &DanglingProjectMirrorAdapter{pool: a.pool, revision: revision}
}

// ScanDanglingProjectMirrors reads both counts and the bounded list in one snapshot.
func (a *DanglingProjectMirrorAdapter) ScanDanglingProjectMirrors(ctx context.Context, limit int) (bool, int, []seed.DanglingProjectMirrorRow, int, error) {
	var total, orphans int
	var rows []seed.DanglingProjectMirrorRow
	executed, err := runStartupCensus(ctx, a.pool, danglingProjectMirrorSingletonLockKey, a.revision, func(tx pgx.Tx) error {
		var err error
		total, err = countStartupMirrorRows(ctx, tx)
		if err != nil {
			return err
		}
		rows, orphans, err = listDanglingProjectMirrorRows(ctx, tx, limit)
		return err
	})
	if err != nil {
		return false, 0, nil, 0, err
	}
	return executed, total, rows, orphans, nil
}

// listDanglingProjectMirrorRows — строки, у которых проект НАЗВАН и строки
// `kaname.projects` с таким id нет, плюс их точное число в том же снимке.
//
// Порядок детерминирован (вид, затем идентификатор), чтобы потолок прогона
// отрезал одно и то же место, а не случайное. Строки с пустым родителем сюда не
// попадают by construction — они предмет соседнего прохода.
func listDanglingProjectMirrorRows(ctx context.Context, tx pgx.Tx, limit int) ([]seed.DanglingProjectMirrorRow, int, error) {
	rows, err := tx.Query(ctx,
		`SELECT m.object_type, m.object_id, m.parent_project_id, count(*) OVER () AS total
		   FROM kaname.resource_mirror m
		  WHERE m.parent_project_id <> ''
		    AND NOT EXISTS (SELECT 1 FROM kaname.projects p WHERE p.id = m.parent_project_id)
		  ORDER BY m.object_type ASC, m.object_id ASC
		  LIMIT $1`,
		limit,
	)
	if err != nil {
		return nil, 0, fmt.Errorf("list dangling rows: %w", err)
	}
	defer rows.Close()

	var (
		out   []seed.DanglingProjectMirrorRow
		total int64
	)
	for rows.Next() {
		var r seed.DanglingProjectMirrorRow
		if err := rows.Scan(&r.ObjectType, &r.ObjectID, &r.ParentProjectID, &total); err != nil {
			return nil, 0, fmt.Errorf("scan dangling row: %w", err)
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, fmt.Errorf("iterate dangling rows: %w", err)
	}
	// Пустая выборка означает ноль сирот: оконный счёт вычисляется по тем же
	// строкам, и без строк ему не с чего быть ненулевым.
	return out, int(total), nil
}
