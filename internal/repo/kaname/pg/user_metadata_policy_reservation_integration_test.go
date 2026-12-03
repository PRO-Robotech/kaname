// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/operations"
	groupapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/group"
	userapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/user"
	"github.com/PRO-Robotech/kaname/internal/callerorigin"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/service"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/fieldmaskpb"
)

func TestSignedOrdinaryUserLabelsRetryWithReservedFullPolicyCensus(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	var actor, target, sourceActor, sourceMember string
	var sourceGroup domain.GroupID
	w := metadataFixture(t, false, func(r protocolRig) {
		actor = bindingPublicOwner(t, r)
		target = seedMemberUser(t, r.ctx, r.admin, r.a, "user-label-reservation-target")
		seedMembership(t, r.ctx, r.admin, domain.UserID(actor), domain.AccountID(r.a), "ACTIVE")
		seedMembership(t, r.ctx, r.admin, domain.UserID(target), domain.AccountID(r.a), "ACTIVE")
		allowBindingCreateTestActors(t, r, actor)
		tx, err := r.admin.Begin(r.ctx)
		require.NoError(t, err)
		defer policyFixtureRollback(tx)
		_, _, err = kanamepg.NewClusterAdminGrantWriter(r.admin).Grant(r.ctx, tx, domain.GrantSubjectTypeUser, domain.SubjectID(actor), actor)
		require.NoError(t, err)
		facts := append(fgaTuplesGrantSystemAdmin(actor),
			service.RelationTuple{User: "cluster:" + domain.ClusterSingletonID, Relation: "cluster", Object: "account:" + r.a},
			service.RelationTuple{User: "account:" + r.a, Relation: "account", Object: "iam_user:" + target})
		require.NoError(t, kanamepg.NewFGAOutboxEmitter().EmitWriteTx(r.ctx, tx, facts))
		require.NoError(t, tx.Commit(r.ctx))
		require.True(t, r.a != r.b)
		sourceActor = string(policyActor(t, r, r.b).ID)
		sourceMember = seedMemberUser(t, r.ctx, r.admin, r.b, "user-label-reservation-member")
		allowBindingCreateTestActors(t, r, sourceActor, sourceMember)
		sourceGroup = seedGroup(t, r.ctx, lifecycleOwner(r), domain.AccountID(r.b), "user-label-reservation-group").ID
	})
	r := w.r
	seat, seatName, _ := roleActorFiniteLogin(t, r)
	_, err := r.admin.Exec(r.ctx, `SELECT kaname.authority_metadata_user_install_v1($1::regrole,$2::regrole,true)`, r.role, seatName)
	require.NoError(t, err)
	sourceWriters, err := kanamepg.NewGrantPolicyWriters(r.ctx, w.full, r.bundle)
	require.NoError(t, err)
	add := groupapp.NewAddMemberUseCase(w.full, w.ops).
		WithGroupAdditionAuthorityWriter(sourceWriters).
		WithGroupAdditionAuthorityAdmission(sourceWriters)
	enrolled := r
	enrolled.runtime = seat
	sourceCommits := 0
	seatRepo, trace := observePolicyCensusRetryWithEntry(t, enrolled, "kaname.authority_protocol_enter_full_v3(", func(context.Context) error {
		ctx, cancel := context.WithTimeout(r.ctx, 20*time.Second)
		defer cancel()
		const census = `SELECT generation::text,row_count::text,revision_sum::text FROM kaname.authority_policy_population_read(4096)`
		var before, after [3]string
		if r.runtime.QueryRow(ctx, census).Scan(&before[0], &before[1], &before[2]) != nil {
			return errors.New("cannot read initial policy population")
		}
		op, err := add.Execute(declarerCtx(ctx, sourceActor), groupapp.AddMemberInput{
			GroupID: sourceGroup, MemberType: domain.SubjectTypeUser, MemberID: domain.SubjectID(sourceMember),
		})
		if err != nil || op == nil || awaitOperationOutcome(ctx, w.ops, op.ID) != nil {
			return errors.New("authorized concurrent group operation did not commit")
		}
		sourceCommits++
		if r.runtime.QueryRow(ctx, census).Scan(&after[0], &after[1], &after[2]) != nil || before == after {
			return errors.New("authorized group operation must change the policy population")
		}
		return nil
	})
	roles, err := kanamepg.NewRolePolicyWriters(r.ctx, w.full, seatRepo, r.bundle)
	require.NoError(t, err)
	writer, err := roles.InstalledUserAccessLabels(r.ctx)
	require.NoError(t, err)
	require.NotNil(t, writer)
	update := userapp.NewUpdateUserUseCase(w.full, w.ops)
	handler := userapp.NewHandler(nil, nil, update, nil, nil, nil, nil, nil).WithUserAccessLabelsWriter(writer)
	actorCtx := callerorigin.WithAssurance(callerorigin.With(declarerCtx(r.ctx, actor), callerorigin.PresentedCredential), "1")
	allowed, err := w.door.Check(actorCtx, "user:"+actor, "record_writer", "iam_user:"+target)
	require.True(t, err == nil && allowed, "cloud admin must be authorized for the target")

	op, err := handler.Update(actorCtx, &iamv1.UpdateUserRequest{
		UserId: target, Labels: map[string]string{"tier": "gold"}, UpdateMask: &fieldmaskpb.FieldMask{Paths: []string{"labels"}},
	})
	require.True(t, err == nil && op != nil && op.GetId() != "", "signed update must be admitted")
	ctx, cancel := context.WithTimeout(r.ctx, 30*time.Second)
	defer cancel()
	require.True(t, operations.Wait(ctx) == nil, "update worker must finish")
	trace.mu.Lock()
	proof, commits := trace.observed, sourceCommits
	trace.mu.Unlock()
	require.NoError(t, proof.err)
	require.True(t, proof.sourceCommitted)
	require.Equal(t, 1, commits)
	require.True(t, proof.firstError != nil && proof.firstError.Code == "40001" && proof.firstError.Message == "full policy population changed", "first policy protection must report the closed population conflict")
	require.Equal(t, 2, proof.attempts)
	require.Truef(t, proof.reservationOutsideTx && proof.lockHeldInSnapshot && proof.reservedPolicySucceeded,
		"reservation at idle entry=%v, held in snapshot=%v, accepted policy=%v", proof.reservationOutsideTx, proof.lockHeldInSnapshot, proof.reservedPolicySucceeded)
	require.True(t, proof.reservationPID != 0 && proof.reservationPID == proof.reservedSnapshotPID && proof.reservationPID == proof.reservedEntryPID,
		"one backend must own the reservation, RR snapshot, and reserved RC entry")
	var signed, labelsCommitted bool
	const result = `SELECT o.user_access_labels AND NOT o.signed_second_factor_reset AND o.done AND o.error_code IS NULL,
		u.labels->>'tier'='gold' AND u.access_labels='{}'::jsonb
		FROM ONLY kaname.operations o JOIN ONLY kaname.users u ON u.id=o.resource_id WHERE o.id=$1 AND o.resource_id=$2`
	require.True(t, r.admin.QueryRow(ctx, result, op.GetId(), target).Scan(&signed, &labelsCommitted) == nil && signed && labelsCommitted,
		"reserved retry must durably complete the signed ordinary update without protected labels")
	require.Eventually(t, func() bool {
		var gone bool
		return r.admin.QueryRow(ctx, `SELECT NOT EXISTS(SELECT FROM pg_catalog.pg_stat_activity WHERE pid=$1)`, proof.reservationPID).Scan(&gone) == nil && gone
	}, 5*time.Second, 25*time.Millisecond, "reserved backend must be discarded after commit")
	var unlocked bool
	require.True(t, r.admin.QueryRow(ctx, `SELECT pg_catalog.pg_try_advisory_xact_lock(1262569283,0)`).Scan(&unlocked) == nil && unlocked,
		"a separate backend must be able to acquire the global reservation after cleanup")
}
