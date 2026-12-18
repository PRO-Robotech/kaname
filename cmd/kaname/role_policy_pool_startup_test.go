// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"testing"

	coredb "github.com/PRO-Robotech/corelib/db"
	"github.com/PRO-Robotech/corelib/pgtest"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/config"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
)

func TestPrepareRolePolicyPoolRequiresParticipant(t *testing.T) {
	for _, mode := range []struct{ name, participation string }{
		{name: "default"},
		{name: "explicit legacy", participation: "legacy"},
	} {
		t.Run(mode.name, func(t *testing.T) {
			cfg := config.Config{AuthorityProtocol: config.AuthorityProtocolConfig{Participation: mode.participation}}
			pool, writers, err := prepareRolePolicyPool(t.Context(), cfg, nil, nil)
			require.NoError(t, err)
			require.Nil(t, pool)
			require.Nil(t, writers)

			cfg.Repository.Postgres.RoleWriter = config.RoleWriterConfig{User: "role_executor"}
			pool, writers, err = prepareRolePolicyPool(t.Context(), cfg, nil, nil)
			require.EqualError(t, err, "repository.postgres.role-writer requires authority-protocol.participation=participant")
			require.Nil(t, pool)
			require.Nil(t, writers)
		})
	}
}

func TestPrepareRolePolicyPoolRefusesCombinedBudgetBeforeWriterLogin(t *testing.T) {
	const (
		primaryMax   = 8
		writerMax    = 4
		primarySpare = 2
		writerLogin  = "budget_test_role_writer"
	)
	ctx := t.Context()
	pgConfig, err := pgxpool.ParseConfig(pgtest.NewDB(t))
	require.NoError(t, err)
	pgConfig.MaxConns = primaryMax
	pgConfig.MinConns = 0
	pgConfig.MinIdleConns = 0

	var writerAttempts atomic.Int32
	pgConfig.BeforeConnect = func(_ context.Context, conn *pgx.ConnConfig) error {
		if conn.User == writerLogin {
			writerAttempts.Add(1)
			return errors.New("ролевой пул попытался подключиться до проверки бюджета")
		}
		return nil
	}
	primary, err := pgxpool.NewWithConfig(ctx, pgConfig)
	require.NoError(t, err)
	pgtest.ClosePoolAtEnd(t, primary)

	// Основной пул оставляет два слота, а пул записи ролей требует четыре.
	ceiling, err := coredb.ReadConnCeiling(ctx, primary)
	require.NoError(t, err)
	streams := ceiling.Available() - primaryMax - backgroundDBConnections - primarySpare
	require.Positive(t, streams, "у стенда недостаточно слотов для проверки бюджета")
	cfg := config.Config{AuthorityProtocol: config.AuthorityProtocolConfig{Participation: "participant"}}
	cfg.Repository.Postgres.ReplicaBudget = 1
	cfg.Repository.Postgres.RoleWriter = config.RoleWriterConfig{User: writerLogin, MaxConns: writerMax}
	cfg.APIServer.Subscription.MaxStreams = streams

	require.NoError(t, assertConnBudgetFits(ctx, primary, cfg.Repository.Postgres.ReplicaBudget, streams))
	seat, writers, err := prepareRolePolicyPool(ctx, cfg, primary, nil)
	if seat != nil {
		pgtest.ClosePoolAtEnd(t, seat)
	}
	require.Zero(t, writerAttempts.Load(), "бюджет должен быть проверен до подключения ролевого пула")
	require.Nil(t, seat)
	require.Nil(t, writers)
	require.ErrorContains(t, err, "role-writer.max-conns included in combined pool cap")
	require.ErrorContains(t, err, fmt.Sprintf("= %d, база принимает %d",
		ceiling.Available()+writerMax-primarySpare, ceiling.Available()))
}
