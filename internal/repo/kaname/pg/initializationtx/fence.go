// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package initializationtx carries the operator's database handoff into
// transactions opened on the managed initialization path.
package initializationtx

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

type Fence interface {
	FullInitialization() bool
	Check(context.Context, pgx.Tx) error
	BeforeCommit(context.Context, pgx.Tx) error
}

type fenceKey struct{}

func WithFence(ctx context.Context, fence Fence) context.Context {
	return context.WithValue(ctx, fenceKey{}, fence)
}

// FullInitialization adds constraints only while initializing a fresh
// database through the FULL operator handoff. It never selects a writer.
func FullInitialization(ctx context.Context) bool {
	fence, guarded := ctx.Value(fenceKey{}).(Fence)
	return guarded && fence.FullInitialization()
}

// Begin checks the exact transaction before returning it to the writer.
// Direct CLI and serving contexts retain the ordinary transaction.
func Begin(ctx context.Context, begin func(context.Context, pgx.TxOptions) (pgx.Tx, error), opts pgx.TxOptions) (pgx.Tx, error) {
	tx, err := begin(ctx, opts)
	fence, guarded := ctx.Value(fenceKey{}).(Fence)
	if err != nil || !guarded {
		return tx, err
	}
	if err := fence.Check(ctx, tx); err != nil {
		return nil, errors.Join(err, rollback(ctx, tx))
	}
	return fencedTx{Tx: tx, fence: fence}, nil
}

type fencedTx struct {
	pgx.Tx
	fence Fence
}

func (tx fencedTx) Commit(ctx context.Context) error {
	if err := tx.fence.BeforeCommit(ctx, tx.Tx); err != nil {
		return errors.Join(err, rollback(ctx, tx.Tx))
	}
	return tx.Tx.Commit(ctx)
}

func rollback(ctx context.Context, tx pgx.Tx) error {
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	return tx.Rollback(cleanup)
}

type beginner interface {
	BeginTx(context.Context, pgx.TxOptions) (pgx.Tx, error)
}

type fencedBeginner struct {
	beginner
}

func (b fencedBeginner) BeginTx(ctx context.Context, opts pgx.TxOptions) (pgx.Tx, error) {
	return Begin(ctx, b.beginner.BeginTx, opts)
}

func BeginTxFunc(ctx context.Context, conn beginner, opts pgx.TxOptions, fn func(pgx.Tx) error) error {
	return pgx.BeginTxFunc(ctx, fencedBeginner{conn}, opts, fn)
}
