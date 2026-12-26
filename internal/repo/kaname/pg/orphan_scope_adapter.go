// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

// orphan_scope_adapter.go — pgx-адаптер порта seed.OrphanScopeStore (задача kacho#810).
//
// Ведёт общую очередь и перепроверку областей, чьей
// строки-владельца в базе iam нет. Снятие выдач сюда не попадает by construction:
// оно идёт через `shared.RevokeOrphanBindingBatch` → `Writer.EmitFGARelationDelete`,
// то есть тем же путём, что и `Project.Delete`. Второй экземпляр этой логики —
// хоть на Go, хоть на SQL — разошёлся бы с первым молча.

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/PRO-Robotech/kaname/internal/domain"
)

// Bound all waits inside the installation writer, including a row held by a
// forwarder without an advisory lock. Respect a stricter connection policy.
func (w *installationWriteTx) BoundOrphanScopeWait(ctx context.Context) error {
	_, err := w.tx.Exec(ctx, `SELECT set_config('lock_timeout',
		(SELECT least(coalesce(nullif(setting::int,0),50),50)::text
		 FROM pg_settings WHERE name='lock_timeout'),true)`)
	return err
}

// Use the existing binding lock namespace. A busy binding yields the
// entire batch before any further work or attempt to lock its queue row.
func (w *installationWriteTx) TryOrphanBindingLock(ctx context.Context, id string) error {
	var acquired bool
	if err := w.tx.QueryRow(ctx, `SELECT pg_try_advisory_xact_lock(hashtext($1))`, id).Scan(&acquired); err != nil {
		return err
	}
	if !acquired {
		return seed.ErrOrphanBindingBusy
	}
	return nil
}

// BindingScopeExists доступен только уборке в пишущей транзакции установки.
// Проверяем тот же физический источник, что и при переписи.
func (w *installationWriteTx) BindingScopeExists(ctx context.Context, kind domain.ResourceType, id string) (bool, error) {
	var query string
	switch kind {
	case "account":
		query = "SELECT EXISTS(SELECT FROM ONLY kaname.accounts WHERE id=$1)"
	case "project":
		query = "SELECT EXISTS(SELECT FROM ONLY kaname.projects WHERE id=$1)"
	default:
		return false, fmt.Errorf("orphan-scope sweep: unsupported scope type %q", kind)
	}
	var exists bool
	err := w.tx.QueryRow(ctx, query, id).Scan(&exists)
	return exists, err
}

// orphanScopeSingletonLockKey — известный ключ общего замка уборки. Отличен от
// backfillSingletonLockKey ("P8BF"): два разных прогона не вправе исключать друг
// друга. Мнемоника "OSSW" (orphan-scope sweep).
const orphanScopeSingletonLockKey int64 = 0x4F_53_53_57 // "OSSW"

// OrphanScopeAdapter — адаптер уборки висячих областей.
type OrphanScopeAdapter struct {
	pool     *pgxpool.Pool
	revision string
}

// NewOrphanScopeAdapter собирает адаптер над пулом.
func NewOrphanScopeAdapter(pool *pgxpool.Pool) *OrphanScopeAdapter {
	return &OrphanScopeAdapter{pool: pool}
}

var _ seed.OrphanScopeStore = (*OrphanScopeAdapter)(nil)

func (a OrphanScopeAdapter) ForRelease(revision string) *OrphanScopeAdapter {
	a.revision = revision
	return &a
}

// orphanScopeCandidates выбирает РАЗЛИЧНЫЕ области, на которые
// есть выдачи, но чьей строки-владельца в базе iam нет.
//
// ПОЧЕМУ ТОЛЬКО project И account. Это единственные виды области, чьи строки
// лежат в собственной базе iam, — только про них отсутствие строки ЗНАЧИТ, что
// ресурса нет. `cluster` таблицы-владельца не имеет вовсе, а межсервисный вид
// принадлежит чужому владельцу, и объявить его отсутствующим по своей базе
// нельзя. Перечень закрыт ЗДЕСЬ и продублирован разбором в `seed`
// (`revokeScope`), который отказывает на неизвестном виде вслух: перепись и
// уборка обязаны сходиться, а расхождение обязано быть слышно.
//
// Порядок детерминирован (тип, затем идентификатор), чтобы потолок прогона
// отрезал одно и то же место, а не случайное.
const orphanScopeCandidates = `SELECT DISTINCT ab.resource_type, ab.resource_id
	FROM kaname.access_bindings ab
	WHERE ((ab.resource_type = 'project' AND NOT EXISTS (
	          SELECT 1 FROM kaname.projects p WHERE p.id = ab.resource_id))
	    OR (ab.resource_type = 'account' AND NOT EXISTS (
	          SELECT 1 FROM kaname.accounts a WHERE a.id = ab.resource_id)))`

func (a *OrphanScopeAdapter) ListOrphanBindingScopes(ctx context.Context, limit int) ([]seed.OrphanScope, error) {
	rows, err := a.pool.Query(ctx, orphanScopeCandidates+` ORDER BY ab.resource_type,ab.resource_id LIMIT $1`, limit)
	if err != nil {
		return nil, fmt.Errorf("orphan-scope sweep: list orphan binding scopes: %w", err)
	}
	defer rows.Close()
	var out []seed.OrphanScope
	for rows.Next() {
		var rt, rid string
		if err := rows.Scan(&rt, &rid); err != nil {
			return nil, fmt.Errorf("orphan-scope sweep: scan orphan binding scope: %w", err)
		}
		out = append(out, seed.OrphanScope{ResourceType: domain.ResourceType(rt), ResourceID: rid})
	}
	return out, rows.Err()
}

// Planning never updates a pending row. A new scan cannot replace a live
// claim, and a persistent failure cannot take up a slot in the next census.
func (a *OrphanScopeAdapter) PlanOrphanScopes(ctx context.Context, limit int) (bool, int, error) {
	var scheduled int
	ran, err := runStartupCensus(ctx, a.pool, orphanScopeSingletonLockKey, a.revision, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `INSERT INTO kaname.orphan_scope_work(resource_type,resource_id) `+orphanScopeCandidates+`
			AND NOT EXISTS (SELECT FROM kaname.orphan_scope_work w
				WHERE w.resource_type=ab.resource_type AND w.resource_id=ab.resource_id)
			ORDER BY ab.resource_type,ab.resource_id LIMIT $1 ON CONFLICT DO NOTHING`, limit)
		scheduled = int(tag.RowsAffected())
		return err
	})
	if err != nil {
		return false, 0, err
	}
	return ran, scheduled, nil
}

func (a *OrphanScopeAdapter) ClaimOrphanScope(ctx context.Context) (*seed.OrphanScopeClaim, error) {
	var claim seed.OrphanScopeClaim
	err := a.pool.QueryRow(ctx, `WITH candidate AS (
		SELECT resource_type,resource_id FROM kaname.orphan_scope_work
		WHERE available_at<=statement_timestamp()
		ORDER BY available_at,resource_type,resource_id LIMIT 1 FOR UPDATE SKIP LOCKED
	)
	UPDATE kaname.orphan_scope_work w SET lease_token=gen_random_uuid(),
		available_at=clock_timestamp()+interval '30 seconds'
	FROM candidate c WHERE (w.resource_type,w.resource_id)=(c.resource_type,c.resource_id)
	RETURNING w.resource_type,w.resource_id,w.generation::text,w.lease_token::text,w.failures`).
		Scan(&claim.ResourceType, &claim.ResourceID, &claim.Generation, &claim.Token, &claim.Failures)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &claim, nil
}

func (a *OrphanScopeAdapter) DeferOrphanScope(ctx context.Context, claim seed.OrphanScopeClaim) error {
	tag, err := a.pool.Exec(ctx, `WITH current_attempt AS MATERIALIZED (
		SELECT resource_type,resource_id FROM kaname.orphan_scope_work
		WHERE resource_type=$1 AND resource_id=$2 AND generation=$3::uuid
		  AND lease_token=$4::uuid FOR UPDATE SKIP LOCKED
	)
	UPDATE kaname.orphan_scope_work w SET lease_token=NULL,
		available_at=clock_timestamp()+make_interval(secs=>least(300,5 << least(6,failures))),
		failures=least(31,failures+1)
	FROM current_attempt c WHERE (w.resource_type,w.resource_id)=(c.resource_type,c.resource_id)
	  AND w.available_at>clock_timestamp()`,
		claim.ResourceType, claim.ResourceID, claim.Generation, claim.Token)
	if err == nil && tag.RowsAffected() == 0 {
		return seed.ErrOrphanScopeClaimLost
	}
	return err
}

// This is the final write of the installation transaction. Check the lease
// after waiting for the row. A stale claim rolls back grants, audit and outbox.
func (w *installationWriteTx) CompleteOrphanScope(ctx context.Context, claim seed.OrphanScopeClaim, more bool) error {
	args := []any{claim.ResourceType, claim.ResourceID, claim.Generation, claim.Token}
	const target = ` FROM kaname.orphan_scope_work WHERE resource_type=$1 AND resource_id=$2
		AND generation=$3::uuid AND lease_token=$4::uuid`
	if _, err := w.tx.Exec(ctx, `SELECT 1`+target+` FOR UPDATE NOWAIT`, args...); err != nil {
		return err
	}
	finish := `DELETE` + target
	if more {
		// A completed page goes to the back of the ready queue. Its token
		// can no longer apply work or defer the next page, even after a
		// lost reply to COMMIT.
		finish = `UPDATE kaname.orphan_scope_work SET failures=0,lease_token=NULL,
			available_at=clock_timestamp() WHERE resource_type=$1 AND resource_id=$2
			AND generation=$3::uuid AND lease_token=$4::uuid`
	}
	tag, err := w.tx.Exec(ctx, finish+` AND available_at>clock_timestamp()`, args...)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return seed.ErrOrphanScopeClaimLost
	}
	return nil
}
