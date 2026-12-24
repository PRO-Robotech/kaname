// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build integration

package pg_test

import (
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/callerorigin"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestMembershipAccessTerminalReceiptRetention(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	r, control, login, suspend := membershipCommandFixture(t, false)
	core, ok := operations.NewRepo(r.runtime, "kaname").(operations.TerminalSweeper)
	require.True(t, ok)
	retention := operations.RetentionSubject(core)
	require.Equal(t, 168*time.Hour+5*time.Minute, retention.Grace)

	success := func(in domain.MembershipAccessChange) string {
		t.Helper()
		op, err := control.ChangeMembershipAccess(login, in)
		require.NoError(t, err)
		require.NotNil(t, op)
		require.True(t, op.Done)
		require.Nil(t, op.Error)
		require.NotEmpty(t, op.ID)
		return op.ID
	}
	refused := func(in domain.MembershipAccessChange, code codes.Code, message string) {
		t.Helper()
		op, err := control.ChangeMembershipAccess(login, in)
		require.Nil(t, op)
		require.Equal(t, code, status.Code(err), "%v", err)
		require.Equal(t, message, status.Convert(err).Message())
	}
	age := func(id string, age time.Duration) {
		t.Helper()
		tag, err := r.admin.Exec(r.ctx, `UPDATE ONLY kaname.operations SET modified_at=now()-make_interval(secs=>$2)
 WHERE id=$1 AND done`, id, age.Seconds())
		require.NoError(t, err)
		require.EqualValues(t, 1, tag.RowsAffected())
	}
	sweep := func(want int64) {
		t.Helper()
		deleted, full, err := retention.Sweep(r.ctx, retention.Grace, 16)
		require.NoError(t, err)
		require.False(t, full)
		require.Equal(t, want, deleted)
	}
	stored := func(id string, exists, marked bool) {
		t.Helper()
		var operation, admission, expired bool
		require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT
 EXISTS(SELECT FROM ONLY kaname.operations o WHERE o.id=c.operation_id),
 EXISTS(SELECT FROM ONLY kaname.operation_admissions a WHERE a.operation_id=c.operation_id), c.receipt_expired
 FROM ONLY kaname_history.membership_commands c WHERE c.operation_id=$1`, id).Scan(&operation, &admission, &expired))
		require.Equal(t, exists, operation)
		require.Equal(t, exists, admission)
		require.Equal(t, marked, expired)
	}
	checkRevision := func(revision int64, suspended bool) {
		t.Helper()
		var got, changes, events, audits int64
		var paused bool
		require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT m.revision,m.suspended,
 (SELECT count(*) FROM ONLY kaname_history.membership_changes c WHERE (c.account_id,c.user_id)=(m.account_id,m.user_id)),
 (SELECT count(*) FROM ONLY kaname_history.membership_access_events e WHERE (e.account_id,e.user_id)=(m.account_id,m.user_id)),
 (SELECT count(*) FROM ONLY kaname.audit_outbox a WHERE a.tenant_account_id=m.account_id
   AND a.event_payload->>'membership_id'=m.membership_id AND a.event_type IN ('iam.membership.suspended','iam.membership.resumed'))
 FROM ONLY kaname_history.membership_access m WHERE (m.account_id,m.membership_id)=($1,$2)`,
			suspend.Account, suspend.Membership).Scan(&got, &paused, &changes, &events, &audits))
		require.Equal(t, revision, got)
		require.Equal(t, suspended, paused)
		require.Equal(t, []int64{revision, revision, revision}, []int64{changes, events, audits})
	}

	suspendID := success(suspend)
	resume := suspend
	resume.Reason, resume.ExpectedRevision, resume.Key = domain.ResumeAfterAbuse, 1, ids.NewID("req")
	resumeID := success(resume)
	checkRevision(2, false)
	conflict := resume
	conflict.Key = suspend.Key
	refused(conflict, codes.AlreadyExists, "idempotency key already used")

	age(suspendID, operations.OperationRetention+operations.ClockDrift/2)
	sweep(0)
	stored(suspendID, true, false)
	require.Equal(t, suspendID, success(suspend))

	age(suspendID, retention.Grace+time.Hour)
	tx, err := r.admin.Begin(r.ctx)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback(r.ctx) }()
	_, err = tx.Exec(r.ctx, `DELETE FROM ONLY kaname.operations WHERE id=$1`, suspendID)
	require.NoError(t, err)
	var marked bool
	require.NoError(t, tx.QueryRow(r.ctx, `SELECT receipt_expired FROM ONLY kaname_history.membership_commands
 WHERE operation_id=$1`, suspendID).Scan(&marked))
	require.True(t, marked)
	require.NoError(t, tx.Rollback(r.ctx))
	stored(suspendID, true, false)
	require.Equal(t, suspendID, success(suspend))

	age(resumeID, retention.Grace+time.Hour)
	sweep(2)
	for _, id := range []string{suspendID, resumeID} {
		stored(id, false, true)
	}
	refused(suspend, codes.FailedPrecondition, "membership operation receipt expired")
	refused(resume, codes.FailedPrecondition, "membership operation receipt expired")
	refused(conflict, codes.AlreadyExists, "idempotency key already used")
	checkRevision(2, false)

	// A receipt marker never carries forward the original operator's factor.
	issuance, ok := callerorigin.CredentialIDFrom(login)
	require.True(t, ok)
	var session domain.HumanSessionID
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT f.session_id FROM ONLY kaname.access_tokens t
 JOIN ONLY kaname.token_families f ON f.id=t.family_id WHERE t.jti=$1`, issuance).Scan(&session))
	refreshSuspensionFactor(t, r, session, false)
	refused(suspend, codes.PermissionDenied, "permission denied")
	refused(conflict, codes.PermissionDenied, "permission denied")
	refreshSuspensionFactor(t, r, session, true)

	// Losing a young row or an expired row with a mismatched admission is
	// distinguishable from ordinary retention. Neither can reopen the key.
	early := suspend
	early.Key = ids.NewID("req")
	earlyID := success(early)
	age(earlyID, operations.OperationRetention+operations.ClockDrift/2)
	_, err = r.admin.Exec(r.ctx, `DELETE FROM ONLY kaname.operations WHERE id=$1`, earlyID)
	require.NoError(t, err)
	stored(earlyID, false, false)
	refused(early, codes.Unavailable, "membership access control unavailable")

	mismatch := resume
	mismatch.ExpectedRevision, mismatch.Key = 3, ids.NewID("req")
	mismatchID := success(mismatch)
	tag, err := r.admin.Exec(r.ctx, `UPDATE ONLY kaname.operation_admissions
 SET execution_login=decode(repeat('00',32),'hex') WHERE operation_id=$1`, mismatchID)
	require.NoError(t, err)
	require.EqualValues(t, 1, tag.RowsAffected())
	refused(mismatch, codes.Unavailable, "membership access control unavailable")
	age(mismatchID, retention.Grace+time.Hour)
	sweep(1)
	stored(mismatchID, false, false)
	refused(mismatch, codes.Unavailable, "membership access control unavailable")
	checkRevision(4, false)
}
