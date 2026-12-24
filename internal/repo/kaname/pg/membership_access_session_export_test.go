// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build integration

package pg

import (
	"context"
	"time"

	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/jackc/pgx/v5"
)

func MembershipAccessSessionForTest(ctx context.Context, sessions authzguard.OperationSessions, account domain.AccountID) (func(context.Context, pgx.Tx, time.Time) (bool, error), error) {
	login, err := resolveMembershipAccessLogin(ctx, sessions, account)
	if err != nil {
		return nil, err
	}
	return login.current, nil
}
