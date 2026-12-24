// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build integration

package pg_test

import (
	"strconv"
	"testing"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/edgecredential"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestAccountSuspensionStatus(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	f, other := prepareSuspensionOperator(t, true)
	r := f.r
	c, _ := suspensionControl(t, r)
	owner := bindingPublicOwner(t, r)
	account := domain.AccountID(r.a)
	require.True(t, domain.IsAccountID(r.a), r.a)
	for i, tc := range []struct {
		name, who string
		allowed   bool
	}{
		{"owner", owner, true}, {"operator", f.keeper, true}, {"member", other, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, s := forwardedOperationLoginACR(t, r.ctx, r.admin, tc.who, "a19"+strconv.Itoa(i), "1")
			_, valid := domain.ParseHumanSessionID(string(s.ID))
			require.True(t, valid)
			ctx = edgecredential.From(ctx)
			out, e := c.AccountAccessStatus(ctx, account)
			if !tc.allowed {
				require.Error(t, e)
				require.Equal(t, codes.PermissionDenied, status.Code(e), "%v", e)
				require.Zero(t, out)
				return
			}
			require.NoError(t, e)
			require.Equal(t, account, out.Account)
			require.True(t, out.Suspended)
			require.EqualValues(t, 1, out.Revision)
			require.False(t, out.ChangedAt.IsZero())
			_, e = r.admin.Exec(r.ctx, "UPDATE kaname.human_sessions SET ended_at=clock_timestamp(),ended_reason='logout' WHERE id=$1", s.ID)
			require.NoError(t, e)
			out, e = c.AccountAccessStatus(ctx, account)
			require.Equal(t, codes.PermissionDenied, status.Code(e), "%v", e)
			require.Zero(t, out)
		})
	}
}

func TestAccountSuspensionStatusUsesTheOperatorsLogin(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	f := newClusterParticipantFixture(t, false)
	r := f.r
	a, b := domain.AccountID(r.a), domain.AccountID(r.b)
	seedMembership(t, r.ctx, r.admin, domain.UserID(f.keeper), b, "ACTIVE")
	scopedA, _ := forwardedScopedOperationLogin(t, r.ctx, r.admin, f.keeper, "sa51", "1", domain.OperationScope{AccountID: a})
	scopedB, _ := forwardedScopedOperationLogin(t, r.ctx, r.admin, f.keeper, "sb51", "1", domain.OperationScope{AccountID: b})
	global, _ := forwardedOperationLoginACR(t, r.ctx, r.admin, f.keeper, "sg51", "1")
	r.repo, _ = fullContractActivate(t, r)
	control, _ := suspensionControl(t, r)
	setSuspensionFixture(t, r, r.a, true, 0)
	statusA, err := control.AccountAccessStatus(edgecredential.From(scopedA), a)
	require.NoError(t, err)
	require.True(t, statusA.Suspended)
	require.Equal(t, a, statusA.Account)
	wide, err := control.AccountAccessStatus(edgecredential.From(global), a)
	require.NoError(t, err)
	require.Equal(t, statusA, wide)
	foreign, err := control.AccountAccessStatus(edgecredential.From(scopedB), a)
	require.Equal(t, codes.PermissionDenied, status.Code(err))
	require.Zero(t, foreign)
	statusB, err := control.AccountAccessStatus(edgecredential.From(scopedB), b)
	require.NoError(t, err)
	require.False(t, statusB.Suspended)
	require.Equal(t, b, statusB.Account)
}
