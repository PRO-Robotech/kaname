// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/kaname/internal/iorihistory"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
)

type IORIHistoryAuthority interface {
	Confirm(context.Context, iorihistory.Primary, string) (iorihistory.Fence, error)
}

func NewIORIRegistrationReader(primary *pgxpool.Pool, authority IORIHistoryAuthority) *Repository {
	return &Repository{master: primary, ioriHistory: authority}
}

// IORIHistoryRead holds the opening admission for one primary snapshot.
// Callers release the verdict only after Confirm on the same transaction.
type IORIHistoryRead struct {
	conn       *pgxpool.Conn
	tx         pgx.Tx
	authority  IORIHistoryAuthority
	opening    iorihistory.Fence
	decisionAt time.Time
}

func (r *Repository) OpenIORIHistory(ctx context.Context) (_ *IORIHistoryRead, err error) {
	if r.ioriHistory == nil || r.master == nil {
		return nil, errIORIRegistrationUnconfirmed
	}
	conn, err := r.master.Acquire(ctx)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			conn.Release()
		}
	}()
	// The live authorization precedes the decision snapshot. Reading a current
	// WAL position in an already-open snapshot does not prove visibility there.
	fence, err := confirmIORIPrimary(ctx, conn, r.ioriHistory)
	if err != nil {
		return nil, err
	}
	tx, err := conn.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, err
	}
	primary, flush, decisionAt, err := observeIORIPrimary(ctx, tx)
	if err != nil || !fence.Covers(primary, flush) || ctx.Err() != nil {
		_ = rollbackInstallation(ctx, tx)
		return nil, errIORIRegistrationUnconfirmed
	}
	return &IORIHistoryRead{conn: conn, tx: tx, authority: r.ioriHistory, opening: fence, decisionAt: decisionAt}, nil
}

// Transaction returns the same read-only SQL snapshot used by ReadObjectScope.
func (r *IORIHistoryRead) Transaction() pgx.Tx { return r.tx }

// DecisionAt is the PostgreSQL transaction timestamp of the admitted snapshot.
func (r *IORIHistoryRead) DecisionAt() time.Time { return r.decisionAt }

func (r *IORIHistoryRead) Close(ctx context.Context) error {
	defer r.conn.Release()
	return rollbackInstallation(ctx, r.tx)
}

func (r *IORIHistoryRead) Confirm(ctx context.Context) error {
	if r == nil || ctx.Err() != nil {
		return errIORIRegistrationUnconfirmed
	}
	closing, err := confirmIORIPrimary(ctx, r.tx, r.authority)
	if err != nil || closing != r.opening || ctx.Err() != nil {
		return errIORIRegistrationUnconfirmed
	}
	return nil
}

func (r *IORIHistoryRead) ReadObjectScope(ctx context.Context, objectType, objectID string) (string, string, bool, error) {
	target, valid := kaname.NewRegistrationTarget(objectType, objectID)
	if !valid || target.Type == "account" {
		return "", "", false, nil
	}
	return readIORIObjectScope(ctx, r.tx, target)
}

type ioriPrimaryReader interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

func confirmIORIPrimary(ctx context.Context, db ioriPrimaryReader, authority IORIHistoryAuthority) (iorihistory.Fence, error) {
	primary, flush, _, err := observeIORIPrimary(ctx, db)
	if err != nil {
		return iorihistory.Fence{}, err
	}
	fence, err := authority.Confirm(ctx, primary, flush)
	if err != nil || !fence.Covers(primary, flush) || ctx.Err() != nil {
		return iorihistory.Fence{}, errIORIRegistrationUnconfirmed
	}
	return fence, nil
}

func observeIORIPrimary(ctx context.Context, db ioriPrimaryReader) (iorihistory.Primary, string, time.Time, error) {
	var primary iorihistory.Primary
	var flush string
	var databaseOID int64
	var transactionTime time.Time
	err := db.QueryRow(ctx, `SELECT system_identifier, database_oid, bootstrap_timeline, bootstrapped_at,
		primary_timeline, postmaster_started_at, primary_flush_lsn, transaction_timestamp()
		FROM kaname.iori_registration_history_observation()`).
		Scan(&primary.SystemIdentifier, &databaseOID, &primary.BootstrapTimeline, &primary.BootstrappedAt,
			&primary.Timeline, &primary.StartedAt, &flush, &transactionTime)
	if err != nil || databaseOID <= 0 || databaseOID > int64(^uint32(0)) {
		return iorihistory.Primary{}, "", time.Time{}, errIORIRegistrationUnconfirmed
	}
	primary.DatabaseOID = uint32(databaseOID)
	primary.StartedAt = primary.StartedAt.UTC()
	primary.BootstrappedAt = primary.BootstrappedAt.UTC()
	return primary, flush, transactionTime, nil
}
