// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"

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
	tx        pgx.Tx
	authority IORIHistoryAuthority
	opening   iorihistory.Fence
}

func (r *Repository) OpenIORIHistory(ctx context.Context, tx pgx.Tx) (*IORIHistoryRead, error) {
	if r.ioriHistory == nil || tx == nil {
		return nil, errIORIRegistrationUnconfirmed
	}
	fence, err := confirmIORIPrimary(ctx, tx, r.ioriHistory)
	if err != nil {
		return nil, err
	}
	return &IORIHistoryRead{tx: tx, authority: r.ioriHistory, opening: fence}, nil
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

func confirmIORIPrimary(ctx context.Context, tx pgx.Tx, authority IORIHistoryAuthority) (iorihistory.Fence, error) {
	primary, flush, err := observeIORIPrimary(ctx, tx)
	if err != nil {
		return iorihistory.Fence{}, err
	}
	fence, err := authority.Confirm(ctx, primary, flush)
	if err != nil || !fence.Active || fence.Primary != primary || ctx.Err() != nil {
		return iorihistory.Fence{}, errIORIRegistrationUnconfirmed
	}
	return fence, nil
}

func observeIORIPrimary(ctx context.Context, tx pgx.Tx) (iorihistory.Primary, string, error) {
	var primary iorihistory.Primary
	var flush string
	var databaseOID int64
	err := tx.QueryRow(ctx, `SELECT system_identifier, database_oid, bootstrap_timeline, bootstrapped_at,
		primary_timeline, postmaster_started_at, primary_flush_lsn FROM kaname.iori_registration_history_observation()`).
		Scan(&primary.SystemIdentifier, &databaseOID, &primary.BootstrapTimeline, &primary.BootstrappedAt,
			&primary.Timeline, &primary.StartedAt, &flush)
	if err != nil || databaseOID <= 0 || databaseOID > int64(^uint32(0)) {
		return iorihistory.Primary{}, "", errIORIRegistrationUnconfirmed
	}
	primary.DatabaseOID = uint32(databaseOID)
	primary.StartedAt = primary.StartedAt.UTC()
	primary.BootstrappedAt = primary.BootstrappedAt.UTC()
	return primary, flush, nil
}
