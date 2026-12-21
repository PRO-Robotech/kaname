// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

// orphan_mirror_adapter.go — pgx-адаптер порта seed.OrphanMirrorStore
// (задача `PRO-Robotech/kacho#2051`).
//
// Норма, граница починимого и довод за три носителя — в шапке
// `internal/apps/kaname/seed/orphan_mirror_sweep.go`; здесь они не
// пересказываются, чтобы два места об одном предмете не разошлись.
//
// ─────────────────────────────────────────────────────────────────────────────
// ПОЧЕМУ ЗДЕСЬ НЕТ РЕЗОЛВА АККАУНТА ЧЕРЕЗ ПРОЕКТ — И ЭТО РАЗБОР ОШИБКИ
//
// Читающая сторона зеркала резолвит аккаунт транзитивно —
// `COALESCE(NULLIF(m.parent_account_id, ''), pj.account_id, '')`
// (`resource_mirror/reader.go`). Первая редакция ЭТОГО предиката повторила ту же
// форму дословно, «чтобы два места об одном предмете не разошлись», и над ней
// стоял комментарий, объявлявший резолв действующим.
//
// Комментарий был ЛОЖЕН о собственном коде. Предикат сиротства требует
// `parent_project_id = ''`; при пустом проекте `LEFT JOIN projects ON pj.id = ''`
// не даёт строки, `pj.account_id` равен NULL, и всё выражение сводится к
// `parent_account_id = ''` — то есть к наивной форме. Резолв был НЕДОСТИЖИМ,
// а джойн — мёртвым.
//
// Обнаружено НЕ чтением: инъекция подменила выражение наивной формой, и ни одна
// проба не покраснела. Ноль находок от инъекции означал здесь не «предикат
// верен», а «обе формы дают одно и то же» — то есть инъекция, не меняющая
// исхода, доказательством способности упасть не является.
//
// Поэтому джойн снят, а не оставлен «на всякий случай»: мёртвая ветвь,
// объявленная комментарием живой, есть ровно тот класс, который корпус ловит.
// Транзитивность здесь не нужна by construction — при непустом проекте строка
// сиротой не является уже по первому условию.
//
// Обе полосы «не сирота» держат ОТДЕЛЬНЫЕ пробы, и каждая падает на снятии
// СВОЕГО условия: `..._03_RowWithProjectOnlyIsNotAnOrphan` (полоса проекта) и
// `..._04_RowWithAccountOnlyIsNotAnOrphan` (полоса аккаунта). Одна проба на обе
// полосы проходила бы по первому условию и вторую не проверяла бы вовсе.

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
)

// orphanMirrorSingletonLockKey — известный ключ общего замка прохода. Отличен от
// ключа уборки областей ("OSSW") и от ключа обратного заполнения ("P8BF"): два
// разных прохода не вправе исключать друг друга. Мнемоника "OMSW".
const orphanMirrorSingletonLockKey int64 = 0x4F_4D_53_57 // "OMSW"

// OrphanMirrorAdapter — адаптер прохода по зеркалу.
type OrphanMirrorAdapter struct {
	pool        *pgxpool.Pool
	logger      *slog.Logger
	ownerRepair bool
}

// NewOrphanMirrorAdapter собирает адаптер над пулом. Логгер nil-безопасен.
func NewOrphanMirrorAdapter(pool *pgxpool.Pool) *OrphanMirrorAdapter {
	return &OrphanMirrorAdapter{pool: pool, logger: slog.Default()}
}

var _ seed.OrphanMirrorStore = (*OrphanMirrorAdapter)(nil)

// TryAcquireSingletonOrphanMirrorLock берёт СЕССИОННЫЙ pg_try_advisory_lock по
// известному ключу. Выделяет ОДНО соединение пула на весь прогон, чтобы
// сессионный замок пережил отдельные стейтменты.
func (a *OrphanMirrorAdapter) TryAcquireSingletonOrphanMirrorLock(ctx context.Context) (seed.OrphanMirrorSession, func(context.Context), error) {
	conn, err := a.pool.Acquire(ctx)
	if err != nil {
		return nil, nil, fmt.Errorf("orphan-mirror sweep: acquire conn for singleton lock: %w", err)
	}
	var ok bool
	if err := conn.QueryRow(ctx, `SELECT pg_try_advisory_lock($1)`, orphanMirrorSingletonLockKey).Scan(&ok); err != nil {
		conn.Release()
		return nil, nil, fmt.Errorf("orphan-mirror sweep: pg_try_advisory_lock: %w", err)
	}
	if !ok {
		conn.Release()
		return nil, nil, nil
	}
	release := func(ctx context.Context) {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if _, err := conn.Exec(cleanup, `SELECT pg_advisory_unlock($1)`, orphanMirrorSingletonLockKey); err != nil {
			a.logger.WarnContext(cleanup, "orphan-mirror sweep: closing connection after singleton unlock failed", slog.Any("err", err))
			_ = conn.Hijack().Close(cleanup)
			return
		}
		conn.Release()
	}
	reader := orphanMirrorReader{conn: conn}
	if a.ownerRepair {
		return orphanMirrorOwnerSession{orphanMirrorReader: reader, pool: a.pool}, release, nil
	}
	return reader, release, nil
}

type orphanMirrorReader struct {
	conn *pgxpool.Conn
}

type orphanMirrorOwnerSession struct {
	orphanMirrorReader
	pool *pgxpool.Pool
}

// CountMirrorRows — знаменатель переписи.
func (r orphanMirrorReader) CountMirrorRows(ctx context.Context) (int, error) {
	var n int
	if err := r.conn.QueryRow(ctx,
		`SELECT count(*) FROM kaname.resource_mirror`).Scan(&n); err != nil {
		return 0, fmt.Errorf("orphan-mirror sweep: count mirror rows: %w", err)
	}
	return n, nil
}

// ListOrphanMirrorRows — строки, у которых пусты ВСЕ ТРИ носителя родителя.
func (r orphanMirrorReader) ListOrphanMirrorRows(ctx context.Context, limit int) ([]seed.OrphanMirrorRow, error) {
	return r.listOrphanMirrorRows(ctx, limit, false)
}

func (r orphanMirrorOwnerSession) ListOrphanMirrorRows(ctx context.Context, limit int) ([]seed.OrphanMirrorRow, error) {
	return r.orphanMirrorReader.listOrphanMirrorRows(ctx, limit, true)
}

func (r orphanMirrorReader) listOrphanMirrorRows(ctx context.Context, limit int, prioritizeRepair bool) ([]seed.OrphanMirrorRow, error) {
	order := "m.object_type, m.object_id"
	if prioritizeRepair {
		// Orphans without an ancestor survive the sweep. Let later invocations
		// advance to repairable rows even when the report has a small limit.
		// A suspended account at the front of a small page must not
		// prevent independent repairs for active accounts.
		order = `EXISTS (SELECT FROM (SELECT ` + orphanMirrorParentsSQL + `) chain
		          WHERE ` + orphanMirrorActiveChainSQL + `) DESC, repairable DESC, ` + order
	}
	rows, err := r.conn.Query(ctx,
		`SELECT m.object_type,
		        m.object_id,
		        EXISTS (SELECT 1 FROM kaname.resource_parent_edge e
		                 WHERE e.object_type = `+orphanMirrorEdgeTypeSQL+`
		                   AND e.object_id   = m.object_id
		                   AND e.parent_type IN ('project', 'account')) AS repairable
		   FROM kaname.resource_mirror m
		  WHERE m.parent_project_id = ''
		    -- Второй носитель. Джойна на projects здесь НЕТ намеренно: при пустом
		    -- проекте резолвить аккаунт не через что, и выражение с COALESCE
		    -- сводилось бы к этому же сравнению (см. разбор в шапке файла).
		    AND m.parent_account_id = ''
		    -- Третий носитель: цепь предков. Её наличие означает, что строка
		    -- видна пути решения о доступе и ПОЧИНИМА той же базой, — но пустые
		    -- колонки всё равно делают её невидимой материализации, поэтому она
		    -- возвращается с признаком, а не отсеивается.
		  ORDER BY `+order+`
		  LIMIT $1`,
		limit,
	)
	if err != nil {
		return nil, fmt.Errorf("orphan-mirror sweep: list orphan rows: %w", err)
	}
	defer rows.Close()

	var out []seed.OrphanMirrorRow
	for rows.Next() {
		var r seed.OrphanMirrorRow
		if err := rows.Scan(&r.ObjectType, &r.ObjectID, &r.RepairableFromChain); err != nil {
			return nil, fmt.Errorf("orphan-mirror sweep: scan orphan row: %w", err)
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("orphan-mirror sweep: iterate orphan rows: %w", err)
	}
	return out, nil
}

// A mirror stores the dotted catalog type. Its edges use the associated
// model type for a live catalog entry.
const orphanMirrorEdgeTypeSQL = `(SELECT c.object_type FROM ONLY kaname.catalog_resource c
 WHERE c.dotted=m.object_type AND c.live)`

// The same closest edges drive both repair priority and the final check
// under the global authority fence. A project fixes its canonical account.
// A contradictory, missing or suspended owner cannot authorize repair.
const orphanMirrorParentsSQL = `
  (SELECT e.parent_id FROM ONLY kaname.resource_parent_edge e
   WHERE e.object_type=` + orphanMirrorEdgeTypeSQL + ` AND e.object_id=m.object_id AND e.parent_type='project'
   ORDER BY e.depth LIMIT 1) AS project_id,
  (SELECT e.parent_id FROM ONLY kaname.resource_parent_edge e
   WHERE e.object_type=` + orphanMirrorEdgeTypeSQL + ` AND e.object_id=m.object_id AND e.parent_type='account'
   ORDER BY e.depth LIMIT 1) AS account_id`

const orphanMirrorActiveChainSQL = `(
 (chain.project_id IS NULL AND EXISTS (
    SELECT FROM kaname.active_account_ids s WHERE s.account_id=chain.account_id))
 OR EXISTS (
    SELECT FROM ONLY kaname.projects p JOIN kaname.active_account_ids s ON s.account_id=p.account_id
     WHERE p.id=chain.project_id AND (chain.account_id IS NULL OR p.account_id=chain.account_id))
)`

// ForOwnerRepair returns the same census with repair enabled for the genuine
// migration-owner login. Startup obtains neither this adapter nor its writer.
func (a *OrphanMirrorAdapter) ForOwnerRepair(ctx context.Context) (*OrphanMirrorAdapter, error) {
	if err := requireOrphanMirrorOwner(ctx, a.pool); err != nil {
		return nil, err
	}
	return &OrphanMirrorAdapter{pool: a.pool, logger: a.logger, ownerRepair: true}, nil
}

func requireOrphanMirrorOwner(ctx context.Context, db interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}) error {
	var genuineLogin bool
	if err := db.QueryRow(ctx, `SELECT session_user=current_user AND current_setting('role') IN ('none',session_user)
 FROM kaname.authority_protocol_require_owner()`).Scan(&genuineLogin); err != nil {
		return fmt.Errorf("orphan-mirror repair requires the migration owner: %w", err)
	}
	if !genuineLogin {
		return fmt.Errorf("orphan-mirror repair requires the migration owner LOGIN")
	}
	return nil
}

func (r orphanMirrorOwnerSession) RepairMirrorParentFromChain(ctx context.Context, objectType, objectID string) (repaired bool, err error) {
	tx, err := r.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return false, err
	}
	defer func() { err = errors.Join(err, rollbackInstallation(ctx, tx)) }()
	if err := requireOrphanMirrorOwner(ctx, tx); err != nil {
		return false, err
	}
	var phase, model, catalog, projector string
	var contract int
	if err := tx.QueryRow(ctx, `SELECT i.phase,COALESCE(i.model_id,''),COALESCE(i.catalog_id,''),
 COALESCE(i.projector_version,''),c.required_contract
 FROM ONLY kaname.authority_semantic_identity i CROSS JOIN ONLY kaname.authority_writer_contract c
 WHERE i.singleton AND c.singleton`).Scan(&phase, &model, &catalog, &projector, &contract); err != nil {
		return false, err
	}
	switch phase {
	case "prepared", "active":
		enter := `SELECT kaname.authority_protocol_enter_typed_v2(
 'global',ARRAY[]::text[],'[]'::jsonb,'resource',$1,$2,$3,'participant')`
		if contract == 2 {
			enter = `SELECT kaname.authority_protocol_enter_typed_v3(
 'global',ARRAY[]::text[],'[]'::jsonb,'resource',$1,$2,$3,'participant')`
		}
		if _, err := tx.Exec(ctx, enter, model, catalog, projector); err != nil {
			return false, err
		}
	default:
		return false, kaname.ErrSemanticIdentityUnavailable
	}
	if _, err := tx.Exec(ctx, registrationWriterLockSQL); err != nil {
		return false, err
	}
	// Read the closest stored project and account in the same statement as
	// the conditional UPDATE. The operation changes only the missing columns.
	tag, err := tx.Exec(ctx, `WITH chain AS (
 SELECT
  `+orphanMirrorParentsSQL+`
 FROM ONLY kaname.resource_mirror m WHERE m.object_type=$1 AND m.object_id=$2
 )
 UPDATE ONLY kaname.resource_mirror m
 SET parent_project_id=COALESCE(chain.project_id,''),parent_account_id=COALESCE(chain.account_id,''),updated_at=now()
 FROM chain WHERE m.object_type=$1 AND m.object_id=$2
 AND m.parent_project_id='' AND m.parent_account_id=''
 AND `+orphanMirrorActiveChainSQL, objectType, objectID)
	if err != nil {
		return false, fmt.Errorf("orphan-mirror repair: %w", err)
	}
	if err = tx.Commit(ctx); err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}
