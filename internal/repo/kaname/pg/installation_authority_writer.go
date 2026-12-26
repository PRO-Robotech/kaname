// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"errors"
	"time"

	"github.com/PRO-Robotech/kaname/internal/domain"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/authorityprotocol"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/role"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// InstallationAuthorityWriter входит в протокол до передачи тела писателя.
func (r *Repository) InstallationAuthorityWriter(ctx context.Context, kind kaname.AuthorityOperation) (kaname.Writer, error) {
	if r == nil {
		return nil, kaname.ErrInvalidAuthorityFencePlan
	}
	if r.fullContract != nil {
		ctx = r.fullContract.Context(ctx)
	}
	tx, err := authorityprotocol.OpenParticipant(ctx, r.master, kind)
	if err != nil {
		return nil, err
	}
	return &installationWriteTx{writeTx: &writeTx{readTx: readTx{tx: tx}}}, nil
}

type installationWriteTx struct{ *writeTx }

// The installation participant can repair a set under its authority fence.
// Prepared public commands keep their exact captured DELETE/INSERT ordinals.
type installationRoleWriter struct{ *roleWriter }

func (w *installationWriteTx) RolesW() role.WriterIface {
	return &installationRoleWriter{&roleWriter{roleReader{tx: w.tx}}}
}

func (w *installationRoleWriter) ReplaceRoleVerbs(ctx context.Context, id domain.RoleID, pairs []domain.RoleVerb) error {
	return mapErr(writeRoleVerbProjection(ctx, w.tx, string(id), nil, pairs...), "", string(id))
}

func (w *installationRoleWriter) ReplaceRuleRefs(ctx context.Context, id domain.RoleID, refs []domain.RoleRuleRef) error {
	if len(refs) == 0 {
		return w.roleWriter.ReplaceRuleRefs(ctx, id, nil)
	}
	return writeRoleRuleRefProjection(ctx, w.tx, string(id), nil, refs...)
}

// Отмена тела не отменяет ограниченное освобождение единственного соединения.
func (w *installationWriteTx) Rollback(ctx context.Context) error {
	return rollbackInstallation(ctx, w.tx)
}

func rollbackInstallation(ctx context.Context, tx pgx.Tx) error {
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	err := tx.Rollback(cleanup)
	if err == pgx.ErrTxClosed {
		return nil
	}
	return err
}

// Вся мутация остаётся одной попыткой; неопределённый Commit не повторяет тело.
func runInstallationTx(ctx context.Context, pool *pgxpool.Pool, kind kaname.AuthorityOperation, fn func(pgx.Tx) error) (err error) {
	tx, err := authorityprotocol.OpenParticipant(ctx, pool, kind)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, rollbackInstallation(ctx, tx)) }()
	if err = fn(tx); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

var _ kaname.InstallationAuthorityWriterFactory = (*Repository)(nil)

// Full использует общий budget всей попытки, включая entry, тело и Commit.
func runFullInstallationTx(ctx context.Context, pool *pgxpool.Pool, kind kaname.AuthorityOperation, fn func(context.Context, pgx.Tx) error) error {
	return executePreparedAttempts(ctx, func(ctx context.Context) (pgx.Tx, error) {
		return authorityprotocol.OpenParticipant(ctx, pool, kind)
	}, fn)
}
