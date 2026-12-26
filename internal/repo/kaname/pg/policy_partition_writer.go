// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later
package pg

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
)

// Один pool slot: readonly RR -> rollback -> новый RC на той же connection.
// Внешний API writer владеет lease до Commit/Rollback, включая ошибки Commit.
type policyLeaseTx struct {
	pgx.Tx
	conn     *pgxpool.Conn
	reserved *reservedPolicyDiscovery
	once     sync.Once
}

func (t *policyLeaseTx) Commit(ctx context.Context) error {
	defer t.release(ctx)
	return t.Tx.Commit(ctx)
}
func (t *policyLeaseTx) Rollback(ctx context.Context) error {
	defer t.release(ctx)
	return t.Tx.Rollback(ctx)
}
func (t *policyLeaseTx) release(ctx context.Context) {
	t.once.Do(func() { releasePolicyDiscoveryLease(ctx, t.conn, t.reserved) })
}
func policyRollback(ctx context.Context, tx pgx.Tx) error {
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	err := tx.Rollback(cleanup)
	if err == pgx.ErrTxClosed {
		return nil
	}
	return preparedEntryFailure(nil, err)
}
func policyRetry(err error) bool {
	var pgerr *pgconn.PgError
	return errors.Is(err, kaname.ErrAuthorityClassificationChanged) || (errors.As(err, &pgerr) && (pgerr.Code == "40001" || pgerr.Code == "40P01" || pgerr.Code == "P1034"))
}

func (p *GrantPolicyWriters) openPolicyWriter(ctx context.Context, in policyWriteRequest) (kaname.SemanticAuthorityWriter, error) {
	return p.openPolicyWriterWithFinalCheck(ctx, in, nil)
}

func (p *GrantPolicyWriters) openPolicyWriterWithFinalCheck(ctx context.Context, in policyWriteRequest,
	finalCheck func(context.Context, *authorityWriteTx, *policyPlan) error) (kaname.SemanticAuthorityWriter, error) {
	if p == nil || p.repo == nil {
		return nil, kaname.ErrInvalidAuthorityFencePlan
	}
	in.groupNative.recordAdmissionStage("acquire")
	conn, err := p.repo.master.Acquire(ctx)
	if err != nil {
		return nil, err
	}
	transferred := false
	var reserved *reservedPolicyDiscovery
	defer func() {
		if !transferred {
			releasePolicyDiscoveryLease(ctx, conn, reserved)
		}
	}()
	if in.roleNative != nil && in.roleNative.content && preparedPolicyPopulationRetry(ctx) {
		if err := awaitSnapshotWriters(ctx, conn); err != nil {
			return nil, err
		}
	}
	if in.groupNative != nil && preparedPolicyPopulationRetry(ctx) {
		in.groupNative.recordAdmissionStage("reserve")
		reserved, err = p.reserveGroupPolicyDiscovery(ctx, conn)
		if err != nil {
			return nil, err
		}
		if reserved != nil {
			in.global = true
		}
	}
	for attempt := 0; attempt < authorityEntryLimit(ctx); attempt++ {
		if err = ctx.Err(); err != nil {
			return nil, err
		}
		in.groupNative.recordAdmissionStage("discover")
		snapshot, e := conn.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
		if e != nil {
			return nil, e
		}
		plan, e := p.discoverPolicyPlan(ctx, snapshot, in)
		if cleanup := policyRollback(ctx, snapshot); cleanup != nil {
			return nil, errors.Join(e, cleanup)
		}
		if e != nil {
			if !preparedSingleEntry(ctx) && policyRetry(e) {
				continue
			}
			return nil, e
		}
		plan.reservedDiscovery = reserved
		intent := plan.intent(p.bundle)
		if e = validateAuthorityIntent(intent); e != nil {
			return nil, e
		}
		owners, e := json.Marshal(intent.Owners)
		if e != nil {
			return nil, e
		}
		in.groupNative.recordAdmissionStage("enter")
		tx, e := conn.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
		if e != nil {
			return nil, e
		}
		// Не вызываем internal rediscover(owner-only): потерялся бы полный actor
		// footprint. Любое изменение возвращает целую новую RR/RC попытку.
		w, e := p.repo.enterAuthority(ctx, tx, intent, owners, intent.Plan.Mode, intent.Plan.Accounts, false, "decision", plan)
		if e == nil && in.suspension != nil {
			e = in.suspension.lock(ctx, w.tx)
		}
		if e == nil {
			in.groupNative.recordAdmissionStage("hold-policy")
			e = p.protectPolicyPlan(ctx, w, plan)
		}
		var groupStage *groupAdditionStage
		if e == nil && p.repo.fullContract != nil && in.groupNative != nil && !in.groupNative.admissionOnly {
			groupStage, e = prepareGroupAdditionStage(ctx, w, plan, in.groupNative.member)
			if e == nil {
				// Все ожидания подготовленного тела предшествуют последнему policy clock.
				e = p.protectPolicyPlan(ctx, w, plan)
			}
			if e == nil {
				e = groupStage.finalize(ctx, w, plan)
			}
		}
		if e == nil && in.groupNative != nil {
			e = w.requireActiveGroup(ctx, in.groupNative.member.GroupID, plan.nativeBudget)
		}
		if e == nil && finalCheck != nil {
			e = finalCheck(ctx, w, plan)
		}
		if e != nil {
			if cleanup := policyRollback(ctx, tx); cleanup != nil {
				return nil, errors.Join(e, cleanup)
			}
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			if !preparedSingleEntry(ctx) && policyRetry(e) {
				continue
			}
			return nil, e
		}
		w.tx = &policyLeaseTx{Tx: tx, conn: conn, reserved: reserved}
		transferred = true
		semantic := newSemanticAuthorityWriter(w, p.bundle)
		if groupStage != nil {
			return &preparedGroupAdditionWriter{semanticAuthorityWriteTx: semantic, stage: groupStage}, nil
		}
		return semantic, nil
	}
	return nil, kaname.ErrAuthorityClassificationChanged
}
