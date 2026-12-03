// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"errors"
	"log/slog"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding/reconcile"
	groupapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/group"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/stretchr/testify/require"
)

func TestGroupAdditionRetriesWithReservedFullPolicyCensus(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	r := writerProtocolRig(t)
	target, _, recipientSA := membershipFixture(t, r)
	actorID := seedMemberUser(t, r.ctx, r.admin, r.a, "group-reservation-admin")
	sourceActor := policyActor(t, r, r.b)
	sourceAdmission := seedMemberUser(t, r.ctx, r.admin, r.b, "group-reservation-admission-source")
	sourceWorker := seedMemberUser(t, r.ctx, r.admin, r.b, "group-reservation-worker-source")
	allowBindingCreateTestActors(t, r, actorID, string(sourceActor.ID), sourceAdmission, sourceWorker)
	adminBinding := groupLifecycleBinding(t, r, r.a, actorID, "group_reservation_admin", domain.Rule{
		Module: "iam", Resources: []string{"account"}, Verbs: []string{"*"},
	})
	catalog := rolePolicyCatalog(t, r)
	engine := reconcile.New(kanamepg.NewReconcileAdapter(r.admin, catalog), slog.Default(), catalog)
	require.NoError(t, engine.ReconcileBinding(r.ctx, adminBinding))
	membershipBinding(t, r, string(target.ID), r.a, "ACTIVE", false)
	source := seedGroup(t, r.ctx, lifecycleOwner(r), domain.AccountID(r.b), "group-reservation-source")
	full, contract := fullContractActivate(t, r)
	r.repo = full
	ordinary, err := kanamepg.NewGrantPolicyWriters(r.ctx, full, r.bundle)
	require.NoError(t, err)
	ops := operations.NewRepo(r.runtime, "kaname")
	addSource := groupapp.NewAddMemberUseCase(full, ops).
		WithGroupAdditionAuthorityWriter(ordinary).
		WithGroupAdditionAuthorityAdmission(ordinary)
	actor := domain.Subject{Type: domain.SubjectTypeUser, ID: domain.SubjectID(actorID)}
	recipient := domain.GroupMember{GroupID: target.ID, MemberType: domain.SubjectTypeServiceAccount, MemberID: domain.SubjectID(recipientSA)}
	actorCtx := declarerCtx(contract.Context(r.ctx), actorID)

	observe := func(sourceID string) (*kanamepg.GrantPolicyWriters, *bindingReservationTrace) {
		repo, trace := observePolicyCensusRetryWithEntry(t, r, "kaname.authority_protocol_enter_full_v3(", func(context.Context) error {
			ctx, cancel := context.WithTimeout(r.ctx, 20*time.Second)
			defer cancel()
			op, err := addSource.Execute(declarerCtx(ctx, string(sourceActor.ID)), groupapp.AddMemberInput{
				GroupID: source.ID, MemberType: domain.SubjectTypeUser, MemberID: domain.SubjectID(sourceID),
			})
			if err != nil {
				return err
			}
			if op == nil {
				return errors.New("the authorized source request did not create an operation")
			}
			return awaitOperationOutcome(ctx, ops, op.ID)
		})
		writer, err := kanamepg.NewGrantPolicyWriters(r.ctx, repo, r.bundle)
		require.NoError(t, err)
		return writer, trace
	}

	var before, after int
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT count(*) FROM kaname.operations`).Scan(&before))
	admission, admissionTrace := observe(sourceAdmission)
	require.NoError(t, admission.CheckGroupAdditionAuthority(actorCtx, recipient, actor))
	admissionPID := requireReservedPolicyRecovery(t, admissionTrace)
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT count(*) FROM kaname.operations`).Scan(&after))
	require.Equal(t, before+1, after, "only the interposed source request creates an operation")
	membershipCounts(t, r, string(target.ID), "service_account:"+recipientSA, 0)

	worker, workerTrace := observe(sourceWorker)
	addTarget := groupapp.NewAddMemberUseCase(full, ops).
		WithGroupAdditionAuthorityWriter(worker).
		WithGroupAdditionAuthorityAdmission(ordinary)
	op, err := addTarget.Execute(actorCtx, groupapp.AddMemberInput{
		GroupID: recipient.GroupID, MemberType: recipient.MemberType, MemberID: recipient.MemberID,
	})
	require.NoError(t, err)
	require.NotNil(t, op)
	require.NoError(t, awaitOperationOutcome(r.ctx, ops, op.ID))
	workerPID := requireReservedPolicyRecovery(t, workerTrace)
	membershipCounts(t, r, string(target.ID), "service_account:"+recipientSA, 1)
	var events int
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT count(*) FROM kaname.subject_change_outbox WHERE subject_id=$1 AND event_type='group_member_change'`, recipientSA).Scan(&events))
	require.Equal(t, 1, events)
	// The client closes both connections without waiting for PostgreSQL to
	// acknowledge Terminate. Check the fate of the actual reserved backends.
	require.Eventually(t, func() bool {
		var gone bool
		return r.admin.QueryRow(r.ctx, `SELECT NOT EXISTS(SELECT FROM pg_catalog.pg_stat_activity WHERE pid IN ($1,$2))`,
			admissionPID, workerPID).Scan(&gone) == nil && gone
	}, 5*time.Second, 25*time.Millisecond, "PostgreSQL must terminate both reserved backends")
	var released bool
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT pg_catalog.pg_try_advisory_xact_lock(1262569283,0)`).Scan(&released))
	require.True(t, released, "both reservations are released")
}
