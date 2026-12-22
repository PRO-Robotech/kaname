// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"testing"
	"time"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/humansession"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/stretchr/testify/require"
)

func TestOperationSession_DistinctAccountsOnePerson(t *testing.T) {
	pool := hsPool(t)
	repo := pg.NewHumanSessionRepo(pool)
	ctx := context.Background()
	user := lmPeople(t, pool, "oh18a", 1)[0]
	other := lmPeople(t, pool, "oh18b", 1)[0]
	account := func(owner domain.UserID) domain.AccountID {
		t.Helper()
		var id string
		require.NoError(t, pool.QueryRow(ctx, "SELECT id FROM kaname.accounts WHERE owner_user_id=$1", string(owner)).Scan(&id))
		return domain.AccountID(id)
	}
	a, b := account(user), account(other)
	require.NotEqual(t, a, b)
	seedMembership(t, ctx, pool, user, b, "ACTIVE")
	issue := func(tag string, scope domain.OperationScope) domain.HumanSessionID {
		t.Helper()
		s := hsSession(user, tag, time.Now().UTC().Add(-time.Minute))
		s.OperationScope = scope
		hsIssue(t, repo, s)
		return s.ID
	}
	first := issue("oh18a", domain.OperationScope{AccountID: a})
	second := issue("oh18b", domain.OperationScope{AccountID: b})
	global := issue("oh18g", domain.OperationScope{Global: true})
	legacy := issue("oh18n", domain.OperationScope{})
	// A user with two tenant scopes must keep the global session and B
	// while both a fresh A bearer and rotation of the first one are refused.
	renew := func(id domain.HumanSessionID, fresh domain.AccountID) error {
		t.Helper()
		w, err := repo.Writer(ctx)
		require.NoError(t, err)
		defer func() { _ = w.Rollback(ctx) }()
		token, err := domain.NewSessionBearer()
		require.NoError(t, err)
		if fresh != "" {
			s := hsSession(user, "oh18new-"+string(fresh), time.Now().UTC().Add(-time.Minute))
			s.OperationScope = domain.OperationScope{AccountID: fresh}
			err = w.InsertSession(ctx, s, token.Digest())
		} else {
			err = w.RotateBearer(ctx, id, token.Digest(), time.Now().UTC())
		}
		if err != nil {
			return err
		}
		return w.Commit(ctx)
	}
	present := func(id domain.HumanSessionID) error {
		t.Helper()
		w, err := repo.Writer(ctx)
		require.NoError(t, err)
		defer func() { _ = w.Rollback(ctx) }()
		next, err := domain.NewSessionBearer()
		require.NoError(t, err)
		step, err := w.PresentInSession(ctx, id, []string{"password", "totp"}, "2", next.Digest(), humansession.PresentationTime{At: time.Now().UTC(), TOTP: humansession.ConfirmTOTPStepUp})
		if err != nil {
			return err
		}
		require.Equal(t, "2", step.Level)
		return w.Commit(ctx)
	}
	suspend := func(on bool) {
		t.Helper()
		tag, err := pool.Exec(ctx, `UPDATE kaname.authority_account_access_state SET suspended=$2,revision=revision+1 WHERE account_id=$1 AND suspended<>$2`, a, on)
		require.NoError(t, err)
		require.EqualValues(t, 1, tag.RowsAffected())
	}
	require.NoError(t, renew(first, ""))
	require.NoError(t, renew(second, ""))
	suspend(true)
	require.ErrorIs(t, renew(first, ""), iamerr.ErrPermissionDenied)
	require.ErrorIs(t, renew("", a), iamerr.ErrPermissionDenied)
	require.NoError(t, renew("", b))
	require.NoError(t, renew(second, ""))
	require.NoError(t, renew(global, ""))
	require.ErrorIs(t, present(first), iamerr.ErrPermissionDenied)
	require.NoError(t, present(second))
	var isolated bool
	require.NoError(t, pool.QueryRow(ctx, `SELECT a.assurance_level='1' AND a.second_factor_verified_at IS NULL
 AND b.assurance_level='2' AND b.second_factor_verified_at IS NOT NULL
 FROM kaname.human_sessions a, kaname.human_sessions b WHERE a.id=$1 AND b.id=$2`, string(first), string(second)).Scan(&isolated))
	require.True(t, isolated)
	suspend(false)
	require.NoError(t, renew("", a))
	issue("oh18b-restored", domain.OperationScope{AccountID: b})
	require.NoError(t, renew(first, ""))
	require.NoError(t, renew(second, ""))
	check := func(person domain.UserID, session domain.HumanSessionID, credential string, expected domain.OperationScope) {
		t.Helper()
		id, scope, ok, err := repo.OperationSession(ctx, person, session, credential)
		require.NoError(t, err)
		require.Equal(t, expected, scope)
		require.Equal(t, expected.Valid(), ok)
		if ok {
			require.Equal(t, session, id)
		} else {
			require.Empty(t, id)
		}
		require.Equal(t, ok && (expected.Global || expected.AccountID == a), scope.Allows(a))
		require.Equal(t, ok && (expected.Global || expected.AccountID == b), scope.Allows(b))
		require.Equal(t, ok && expected.Global, scope.Allows(""))
	}
	none := domain.OperationScope{}
	check(user, first, "", domain.OperationScope{AccountID: a})
	check(user, second, "", domain.OperationScope{AccountID: b})
	check(user, global, "", domain.OperationScope{Global: true})
	check(user, legacy, "", none)
	expired := hsSession(user, "oh18x", time.Now().UTC().Add(-hsTTL-time.Hour))
	expired.OperationScope = domain.OperationScope{AccountID: a}
	hsIssue(t, repo, expired)
	check(user, expired.ID, "", none)
	require.NoError(t, present(first))
	check(user, first, "", domain.OperationScope{AccountID: a})
	check(other, first, "", none)
	check(user, "", "", none)
	check(user, first, "unconfirmed-credential", none)
	_, err := pool.Exec(ctx, "UPDATE kaname.human_sessions SET operation_scope='global' WHERE id=$1", string(first))
	require.Error(t, err, "a restricted session cannot be broadened")
	_, err = pool.Exec(ctx, "UPDATE kaname.human_sessions SET operation_account_id=$2 WHERE id=$1", string(first), string(b))
	require.Error(t, err, "even an active membership cannot retarget an existing session")
	check(user, first, "", domain.OperationScope{AccountID: a})
	_, err = pool.Exec(ctx, "UPDATE kaname.human_sessions SET operation_scope=NULL WHERE id=$1", string(first))
	require.NoError(t, err)
	check(user, first, "", none)
	_, err = pool.Exec(ctx, "UPDATE kaname.human_sessions SET operation_scope='global' WHERE id=$1", string(first))
	require.Error(t, err, "withdrawal is permanent for this session")
	check(user, second, "", domain.OperationScope{AccountID: b})
	_, err = pool.Exec(ctx, "DELETE FROM kaname.memberships WHERE user_id=$1 AND account_id=$2", string(user), string(b))
	require.NoError(t, err)
	check(user, second, "", none)
	_, err = pool.Exec(ctx, "UPDATE kaname.human_sessions SET ended_at=statement_timestamp(),ended_reason='logout' WHERE id=$1", string(global))
	require.NoError(t, err)
	check(user, global, "", none)
}
