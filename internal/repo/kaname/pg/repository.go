// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package pg — pgxpool implementation of [kaname.Repository].
//
// Composition: New(master, slave) → *Repository, поддерживающий Reader/Writer.
// slave-pool опционально, при nil — fallback на master.
//
// Этот пакет — единственное место, импортирующее pgx из repo-слоя.
// Use-case'ы (`internal/apps/kaname/api/*`) видят только iface'ы из родительского
// `internal/repo/kaname`.
package pg

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/kaname/internal/domain"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/reconcile_outbox"
)

// Repository — реализация kaname.Repository поверх pgxpool.
type Repository struct {
	fullContract *FullWriterContract
	ioriHistory  IORIHistoryAuthority
	master       *pgxpool.Pool
	slave        *pgxpool.Pool // nil = fallback на master
}

// New собирает Repository. slave может быть nil — тогда Reader-TX идут на master
// (G.4 fallback).
func New(master, slave *pgxpool.Pool) *Repository {
	return &Repository{master: master, slave: slave}
}

// Reader открывает read-only TX на slave (если есть) или master.
func (r *Repository) Reader(ctx context.Context) (kaname.Reader, error) {
	if primary, _ := ctx.Value(operationPrimaryRead{}).(bool); primary {
		return r.ReaderFromPrimary(ctx)
	}
	tx, err := r.readPool().BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, mapErr(err, "", "")
	}
	return &readTx{tx: tx}, nil
}

// Writer открывает read-write TX на master.
func (r *Repository) Writer(ctx context.Context) (kaname.Writer, error) {
	tx, err := r.master.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return nil, mapErr(err, "", "")
	}
	// Общий compatibility fence предшествует бизнес-блокировкам: поздний
	// вход из statement guard допускает взаимную блокировку с отзывом права.
	// Здесь нужен только advisory fence; attestation запирает control rows
	// и нарушил бы порядок блокировок lifecycle drain.
	if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(1262569292,0)"); err != nil {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		rollbackErr := tx.Rollback(cleanup)
		cancel()
		if rollbackErr != nil && !errors.Is(rollbackErr, pgx.ErrTxClosed) {
			err = errors.Join(err, rollbackErr)
		}
		return nil, mapErr(err, "", "")
	}
	if err := prepareOperationCreation(ctx, tx, nil); err != nil {
		return nil, errors.Join(err, policyRollback(ctx, tx))
	}
	return &writeTx{readTx: readTx{tx: tx}, accountAdmission: &authorityFence{mode: kaname.AuthorityFenceGlobal}}, nil
}

// Close — освобождает pgxpool.
func (r *Repository) Close() {
	if r.slave != nil {
		r.slave.Close()
	}
	r.master.Close()
}

// readPool — slave если есть, иначе master.
func (r *Repository) readPool() *pgxpool.Pool {
	if r.slave != nil {
		return r.slave
	}
	return r.master
}

// Compile-time guard.
var _ kaname.Repository = (*Repository)(nil)

// ReaderFromPrimary opens a read-only TX on the PRIMARY, never on a replica.
//
// Reader() prefers the replica, which is right for ordinary reads and wrong for one
// specific job: reading a row in order to decide authorization about that same row.
// Such a row is, by construction, one that was just committed — precisely what a
// replica lags on. A decision that reads it from a replica has not stopped depending
// on a delivery pipeline, it has changed which pipeline it depends on.
//
// The only caller is internal/authzcascade, which projects committed rows into the
// structural facts the super-access cascade resolves over. See that package's doc.
func (r *Repository) ReaderFromPrimary(ctx context.Context) (kaname.Reader, error) {
	tx, err := r.master.BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, mapErr(err, "", "")
	}
	return &readTx{tx: tx}, nil
}

// A distributed consumer can finish the object pass before the binding pass.
// The forward shortcut requires both effects for the exact create event.
func (r *Repository) BindingCreationReconcileSent(ctx context.Context, bindingID domain.AccessBindingID, eventID int64) (bool, error) {
	var sent bool
	err := r.master.QueryRow(ctx, `SELECT EXISTS (
		SELECT 1 FROM kaname.resource_reconcile_outbox o
		WHERE o.id = $1 AND o.object_type = 'iam.accessBinding' AND o.object_id = $2
		  AND o.event_type = $3 AND o.sent_at IS NOT NULL
		  AND NOT EXISTS(SELECT FROM kaname.binding_reconcile_event e WHERE e.binding_id=o.object_id
		      AND e.event_id=o.id AND NOT e.reconciled)
	)`, eventID, bindingID, reconcile_outbox.EventUpsert).Scan(&sent)
	return sent, err
}
