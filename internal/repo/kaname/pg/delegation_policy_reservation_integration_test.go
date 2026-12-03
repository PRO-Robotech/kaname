// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"testing"

	"github.com/PRO-Robotech/corelib/ids"
	gdapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/grant_delegation"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/stretchr/testify/require"
)

func TestGrantDelegationRevokeRetriesWithReservedFullPolicyCensus(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	w := delegationUCFixture(t)
	w.r = bindingFunctionalRequestRig(t, w.r, context.WithoutCancel(w.r.ctx))
	ctx := w.r.ctx
	id := w.create(t, w.owner, false)
	delegationRevokeBindings(t, w, id, 1)
	otherAccount := seedIdentityHomeAccount(t, ctx, w.r.admin, "revoke-reservation-"+ids.NewID("tst"))
	group := domain.Group{
		ID: domain.GroupID(ids.NewID(domain.PrefixGroup)), AccountID: domain.AccountID(otherAccount), Name: "revoke-reservation-source",
	}

	full, _ := fullContractActivate(t, w.r)
	observedRepo, tracer := observePolicyCensusRetryWithSource(t, w.r, func(ctx context.Context) error {
		writer, err := full.ParticipantAuthorityWriter(ctx, w.r.intent(otherAccount))
		if err != nil {
			return err
		}
		defer policyFixtureRollback(writer)
		if _, err = writer.GroupsW().Insert(ctx, group); err != nil {
			return err
		}
		return writer.Commit(ctx)
	})
	w.r.repo = observedRepo
	participant := delegationRevokeParticipant(t, w)
	revoke := gdapp.NewRevokeGrantDelegationUseCase(w.r.repo, w.ops).
		WithRelationStore(w.door, nil).WithRevokeAuthorityWriter(participant)
	op, err := revoke.Execute(declarerCtx(ctx, w.owner), domain.GrantDelegationID(id))
	require.NoError(t, err)
	require.NotNil(t, op)
	done := awaitOperation(t, ctx, w.ops, op.ID)
	require.Nil(t, done.Error)
	requireReservedPolicyRecovery(t, tracer)
	var status, revokedBy string
	require.NoError(t, w.r.admin.QueryRow(ctx, `SELECT status,revoked_by_id FROM kaname.grant_delegations WHERE id=$1`, id).Scan(&status, &revokedBy))
	require.Equal(t, "REVOKED", status)
	require.Equal(t, w.owner, revokedBy)
	active, revoked, audit := delegationRevokeCounts(t, w, id)
	require.Zero(t, active)
	require.Equal(t, 1, revoked)
	require.Equal(t, 1, audit)
	var exists bool
	require.NoError(t, w.r.admin.QueryRow(ctx, `SELECT EXISTS(SELECT FROM kaname.groups WHERE id=$1)`, group.ID).Scan(&exists))
	require.True(t, exists)
}
