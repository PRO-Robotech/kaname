// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"testing"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/corelib/operations"
	groupapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/group"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

func TestGroupAdditionAdmissionRefusesBeforeOperation(t *testing.T) {
	r := writerProtocolRig(t)
	group, uid, sa := membershipFixture(t, r)
	membershipBinding(t, r, string(group.ID), r.b, "PENDING", true)
	emptyGroup := seedGroup(t, r.ctx, lifecycleOwner(r), domain.AccountID(r.a), "admission-empty-group")
	full, contract := fullContractActivate(t, r)
	r.ctx = contract.Context(r.ctx)
	writers, err := kanamepg.NewGrantPolicyWriters(r.ctx, full, r.bundle)
	require.NoError(t, err)
	ops := operations.NewRepo(r.runtime, "kaname")
	add := groupapp.NewAddMemberUseCase(full, ops).
		WithGroupAdditionAuthorityWriter(writers).
		WithGroupAdditionAuthorityAdmission(writers)
	ctx := declarerCtx(r.ctx, uid)
	existing := groupapp.AddMemberInput{GroupID: group.ID, MemberType: domain.SubjectTypeServiceAccount, MemberID: domain.SubjectID(sa)}
	missing := existing
	missing.MemberID = domain.SubjectID(ids.NewID(domain.PrefixServiceAccount))
	counts := func() (int64, string) {
		var operations int64
		var sequence string
		require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT (SELECT count(*) FROM kaname.operations),
 (SELECT last_value||':'||is_called FROM kaname.subject_change_outbox_id_seq)`).Scan(&operations, &sequence))
		return operations, sequence
	}
	beforeOps, beforeSequence := counts()
	op, refused := add.Execute(ctx, existing)
	require.Nil(t, op)
	require.Equal(t, codes.PermissionDenied, status.Code(refused))
	require.Equal(t, "permission denied", status.Convert(refused).Message())
	op, refusedWithoutMember := add.Execute(ctx, missing)
	require.Nil(t, op)
	require.True(t, proto.Equal(status.Convert(refused).Proto(), status.Convert(refusedWithoutMember).Proto()))
	afterOps, afterSequence := counts()
	require.Equal(t, beforeOps, afterOps)
	require.Equal(t, beforeSequence, afterSequence)
	membershipCounts(t, r, string(group.ID), "service_account:"+sa, 0)

	// Admission on the empty group succeeds. The worker distinguishes a valid
	// member from a missing reference while keeping the latter in the LRO lane.
	existing.GroupID, missing.GroupID = emptyGroup.ID, emptyGroup.ID
	op, err = add.Execute(ctx, existing)
	require.NoError(t, err)
	require.Nil(t, awaitOperation(t, r.ctx, ops, op.ID).Error)
	membershipCounts(t, r, string(emptyGroup.ID), "service_account:"+sa, 1)
	op, err = add.Execute(ctx, missing)
	require.NoError(t, err)
	done := awaitOperation(t, r.ctx, ops, op.ID)
	require.NotNil(t, done.Error)
	require.EqualValues(t, codes.FailedPrecondition, done.Error.Code)
	require.Equal(t, "referenced resource does not exist; create it or correct the reference before retrying", done.Error.Message)
	authorityWaitReleased(t, r.runtime)
}
