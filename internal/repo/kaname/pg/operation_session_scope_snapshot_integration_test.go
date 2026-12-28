// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
)

func TestPublicReader_OperationSessionUsesReadSnapshot(t *testing.T) {
	ctx := context.Background()
	pool := hsPool(t)
	user := lmPeople(t, pool, "opsnapshota", 1)[0]
	otherOwner := lmPeople(t, pool, "opsnapshotb", 1)[0]
	accountOf := func(owner domain.UserID) domain.AccountID {
		t.Helper()
		var id string
		require.NoError(t, pool.QueryRow(ctx, "SELECT id FROM kaname.accounts WHERE owner_user_id=$1", string(owner)).Scan(&id))
		return domain.AccountID(id)
	}
	firstAccount, secondAccount := accountOf(user), accountOf(otherOwner)
	seedMembership(t, ctx, pool, user, firstAccount, "ACTIVE")
	seedMembership(t, ctx, pool, user, secondAccount, "ACTIVE")
	now := time.Now().UTC()
	first := hsSession(user, "scope-snapshot-a", now.Add(-time.Minute))
	first.OperationScope = domain.OperationScope{AccountID: firstAccount}
	second := hsSession(user, "scope-snapshot-b", now)
	second.OperationScope = domain.OperationScope{AccountID: secondAccount}

	plans, err := authzmodel.Shared()
	require.NoError(t, err)
	repo := pg.NewPrimaryAccountDecisions(pool, plans).PublicViews(pg.New(pool, nil))
	open := func() authzguard.OperationSessions {
		t.Helper()
		reader, err := repo.Reader(ctx)
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, reader.Rollback(ctx)) })
		sessions, ok := reader.(authzguard.OperationSessions)
		require.True(t, ok, "public reader provides operation session reads")
		return sessions
	}
	check := func(reader authzguard.OperationSessions, session domain.HumanSession) {
		t.Helper()
		id, scope, found, err := reader.OperationSession(ctx, user, session.ID, "")
		require.NoError(t, err)
		require.True(t, found)
		require.Equal(t, session.ID, id)
		require.Equal(t, session.OperationScope, scope)
	}

	sessions := pg.NewHumanSessionRepo(pool)
	hsIssue(t, sessions, first)
	beforeIssuance := open()
	hsIssue(t, sessions, second)
	check(beforeIssuance, first)
	_, _, found, err := beforeIssuance.OperationSession(ctx, user, second.ID, "")
	require.NoError(t, err)
	require.False(t, found, "the pinned snapshot predates the second session")

	afterIssuance := open()
	check(afterIssuance, first)
	check(afterIssuance, second)
}
