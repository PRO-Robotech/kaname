// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"testing"

	"github.com/PRO-Robotech/corelib/operations"
	userapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/user"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/stretchr/testify/require"
)

type accessKeysOperationResetStore struct{ *pg.AccessKeyRepo }

func (s accessKeysOperationResetStore) ResetWriter(ctx context.Context, id domain.UserID) (userapp.AccessKeysResetWriter, error) {
	return s.AccessKeysResetWriter(ctx, id)
}

type secondFactorOperationResetStore struct{ *pg.HumanSessionRepo }

func (s secondFactorOperationResetStore) ResetWriter(ctx context.Context, id domain.UserID) (userapp.SecondFactorResetWriter, error) {
	return s.SecondFactorResetWriter(ctx, id)
}

func TestLoginMethodResetOperationExecution(t *testing.T) {
	pool := akPool(t)
	ctx := t.Context()
	people := lmPeople(t, pool, "resetop", 3)
	caller := declarerCtx(ctx, string(people[0]))
	repo := pg.New(pool, nil)
	methods := pg.NewLoginMethodRepo(pool)
	ops, err := pg.NewOperationRepo(pool, shared.NewTerminalRefusalRepo(operations.NewRepo(pool, "kaname")))
	require.NoError(t, err)
	checkSuccess := func(t *testing.T, op *operations.Operation, target domain.UserID) {
		t.Helper()
		done := awaitOperation(t, ctx, ops, op.ID)
		require.Nil(t, done.Error)
		var response iamv1.User
		require.NoError(t, done.Response.UnmarshalTo(&response))
		require.Equal(t, string(target), response.GetId())
		state := readOperationExecution(t, ctx, pool, done.ID)
		require.NotNil(t, state.token)
		require.NotNil(t, state.effect)
		require.Equal(t, "applied", *state.effect)
	}
	t.Run("access-keys", func(t *testing.T) {
		target := people[1]
		akCeiling(t, pool, 1)
		keys := pg.NewAccessKeyRepo(pool)
		akInsert(t, keys, akKey(target, "reset-operation-key"))
		reset := userapp.NewResetAccessKeysUseCase(repo, ops, methods, accessKeysOperationResetStore{keys})
		pending, err := reset.Execute(caller, target)
		require.NoError(t, err)
		checkSuccess(t, pending, target)
		require.Zero(t, akCount(t, pool, target))
	})
	t.Run("compatible-second-factor", func(t *testing.T) {
		target := people[2]
		seedResetEffectFactor(t, protocolRig{ctx: ctx, admin: pool}, string(target))
		reset := userapp.NewResetSecondFactorUseCase(repo, ops, methods, secondFactorOperationResetStore{pg.NewHumanSessionRepo(pool)})
		pending, err := reset.Execute(caller, target)
		require.NoError(t, err)
		checkSuccess(t, pending, target)
		var remaining int
		require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM ONLY kaname.user_login_methods
			WHERE user_id=$1 AND kind IN ('totp','lookup_secret')`, target).Scan(&remaining))
		require.Zero(t, remaining)
	})
}
