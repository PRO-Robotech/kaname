// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build integration

package pg_test

import (
	"context"
	"errors"
	"testing"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/callerorigin"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func membershipCommandCounts(t *testing.T, r protocolRig, admitted, applied int) {
	t.Helper()
	var commands, admissions, transitions, events, audit int
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT
        (SELECT count(*) FROM ONLY kaname_history.membership_commands WHERE account_id=$1),
        (SELECT count(*) FROM ONLY kaname.operation_admissions a
          JOIN ONLY kaname.operations o ON a.operation_id=o.id
          WHERE a.account_id=$1 AND a.target_type='iam.account' AND a.target_id=$1
            AND a.account_generation=a.target_generation AND octet_length(a.execution_login)=32
            AND o.metadata_type IN ('type.googleapis.com/kaname.cloud.iam.v1.SuspendMembershipMetadata',
                                    'type.googleapis.com/kaname.cloud.iam.v1.ResumeMembershipMetadata')
            AND o.metadata_data=decode('0a','hex')||set_byte(decode('00','hex'),0,octet_length($1::text))||convert_to($1,'UTF8')),
        (SELECT count(*) FROM ONLY kaname_history.membership_changes WHERE account_id=$1),
        (SELECT count(*) FROM ONLY kaname_history.membership_access_events e
          JOIN ONLY kaname_history.membership_changes c USING(operation_id,account_id,user_id,incarnation,revision,suspended)
          WHERE account_id=$1 AND e.changed_at=c.confirmed_at),
        (SELECT count(*) FROM ONLY kaname.audit_outbox a
          JOIN ONLY kaname_history.membership_changes c ON a.event_payload->>'operation_id'=c.operation_id
          WHERE a.tenant_account_id=$1 AND a.event_payload->>'operator_id'=c.operator_id
            AND a.event_payload->>'membership_id'=c.membership_id AND a.event_payload->>'reason'=c.reason
            AND a.event_payload->>'result'='applied' AND (a.event_payload->>'revision')::bigint=c.revision
            AND (a.event_payload->>'before_revision')::bigint=c.before_revision)`, r.a).
		Scan(&commands, &admissions, &transitions, &events, &audit))
	require.Equal(t, []int{admitted, admitted, applied, applied, applied}, []int{commands, admissions, transitions, events, audit})
}

func TestMembershipAccessDeferredFactorAndCommitReceipt(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	r, c, ctx, change := membershipCommandFixture(t, false)
	cmd, err := c.AdmitMembershipForTest(ctx, change)
	require.NoError(t, err)
	membershipCommandCounts(t, r, 1, 0)
	refreshSuspensionFactor(t, r, cmd.Session(), false)
	refused, err := cmd.Complete(ctx)
	require.NoError(t, err)
	require.True(t, refused.Done)
	require.Equal(t, int32(codes.PermissionDenied), refused.Error.GetCode())
	membershipCommandCounts(t, r, 1, 0)
	refreshSuspensionFactor(t, r, cmd.Session(), true)
	same, err := c.ChangeMembershipAccess(ctx, change)
	require.NoError(t, err)
	require.Equal(t, refused, same)
	change.Key = "second-admission"
	cmd, err = c.AdmitMembershipForTest(ctx, change)
	require.NoError(t, err)
	op, err := cmd.Execute(ctx)
	require.NoError(t, err)
	require.True(t, op.Done)
	require.Nil(t, op.Error)
	// The effect committed. Reproduce the worker's ambiguous return path.
	recovered, err := cmd.Settle(ctx, errors.New("lost commit response"))
	require.NoError(t, err)
	require.Equal(t, op, recovered)
	membershipCommandCounts(t, r, 2, 1)
	change.Reason, change.ExpectedRevision = domain.ResumeAfterAbuse, 1
	_, err = c.ChangeMembershipAccess(ctx, change)
	require.Equal(t, codes.AlreadyExists, status.Code(err))
	change.Key, change.ExpectedRevision = "wrong-revision", 2
	_, err = c.ChangeMembershipAccess(ctx, change)
	require.Equal(t, codes.FailedPrecondition, status.Code(err))
	membershipCommandCounts(t, r, 2, 1)
}

func TestMembershipAccessConcurrentReplayAndAuditRollback(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	r, c, ctx, change := membershipCommandFixture(t, true)
	_, err := r.admin.Exec(r.ctx, `ALTER TABLE kaname.audit_outbox ADD CONSTRAINT refuse_membership_for_test
        CHECK (event_type<>'iam.membership.suspended') NOT VALID`)
	require.NoError(t, err)
	failed, err := c.ChangeMembershipAccess(ctx, change)
	require.NoError(t, err)
	require.True(t, failed.Done)
	require.Equal(t, int32(codes.Unavailable), failed.Error.GetCode())
	membershipCommandCounts(t, r, 1, 0)
	_, err = r.admin.Exec(r.ctx, `ALTER TABLE kaname.audit_outbox DROP CONSTRAINT refuse_membership_for_test`)
	require.NoError(t, err)
	retry, err := c.ChangeMembershipAccess(ctx, change)
	require.NoError(t, err)
	require.Equal(t, failed, retry)

	type answer struct {
		op  *operations.Operation
		err error
	}
	start := make(chan struct{})
	results := make(chan answer, 2)
	change.Key = "concurrent-attempt"
	for range 2 {
		go func(ctx context.Context) {
			<-start
			op, err := c.ChangeMembershipAccess(ctx, change)
			results <- answer{op, err}
		}(ctx)
	}
	close(start)
	a, b := <-results, <-results
	require.NoError(t, a.err)
	require.NoError(t, b.err)
	require.Equal(t, a.op.ID, b.op.ID)
	require.True(t, a.op.Done || b.op.Done)
	require.Nil(t, a.op.Error)
	require.Nil(t, b.op.Error)
	membershipCommandCounts(t, r, 2, 1)
}

func TestMembershipAccessDelayedCommandKeepsItsAdmission(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	r, c, ctx, change := membershipCommandFixture(t, true)
	queued, err := c.AdmitMembershipForTest(ctx, change)
	require.NoError(t, err)
	pending, err := c.ChangeMembershipAccess(ctx, change)
	require.NoError(t, err)
	require.Equal(t, queued.OperationID(), pending.ID)
	require.False(t, pending.Done)
	membershipCommandCounts(t, r, 1, 0)

	// A second operator decision can go first. Both operations see the
	// same visible active state again, with different admission generations.
	newer := change
	newer.Key = "intervening-suspend"
	op, err := c.ChangeMembershipAccess(ctx, newer)
	require.NoError(t, err)
	require.True(t, op.Done)
	require.Nil(t, op.Error)
	newer.Reason, newer.ExpectedRevision, newer.Key = domain.ResumeAfterAbuse, 1, "intervening-resume"
	op, err = c.ChangeMembershipAccess(ctx, newer)
	require.NoError(t, err)
	require.True(t, op.Done)
	require.Nil(t, op.Error)
	stale, err := queued.Complete(ctx)
	require.NoError(t, err)
	require.True(t, stale.Done)
	require.Equal(t, int32(codes.FailedPrecondition), stale.Error.GetCode())
	require.Nil(t, stale.Response)
	same, err := c.ChangeMembershipAccess(ctx, change)
	require.NoError(t, err)
	require.Equal(t, stale, same)
	membershipCommandCounts(t, r, 3, 2)

	// Now keep the account and membership stable. Revoke only the exact
	// issuance while the original session and its fresh factor remain.
	change.Key = "deferred-before-revocation"
	queued, err = c.AdmitMembershipForTest(ctx, change)
	require.NoError(t, err)
	jti, ok := callerorigin.CredentialIDFrom(ctx)
	require.True(t, ok)
	var rev domain.SessionRevocation
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT s.user_id,t.expires_at
        FROM ONLY kaname.human_sessions s JOIN ONLY kaname.token_families f ON f.session_id=s.id
        JOIN ONLY kaname.access_tokens t ON t.family_id=f.id WHERE s.id=$1 AND t.jti=$2`,
		queued.Session(), jti).Scan(&rev.UserID, &rev.TTLExpiresAt))
	rev.TokenJTI, rev.Reason = jti, "synthetic membership revocation"
	tx, err := r.admin.Begin(r.ctx)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback(r.ctx) }()
	_, err = pg.NewSessionRevocationRepo(r.admin).RevokeWithAdminTx(r.ctx, tx, rev, "")
	require.NoError(t, err)
	require.NoError(t, tx.Commit(r.ctx))
	revoked, err := queued.Complete(ctx)
	require.NoError(t, err)
	require.True(t, revoked.Done)
	require.Equal(t, int32(codes.PermissionDenied), revoked.Error.GetCode())
	membershipCommandCounts(t, r, 4, 2)
}

func TestMembershipAccessTwoAdmittedResumes(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	r, c, ctx, change := membershipCommandFixture(t, true)
	paused, err := c.ChangeMembershipAccess(ctx, change)
	require.NoError(t, err)
	require.True(t, paused.Done)
	require.Nil(t, paused.Error)
	change.Reason, change.ExpectedRevision, change.Key = domain.ResumeAfterAbuse, 1, "resume-first"
	first, err := c.AdmitMembershipForTest(ctx, change)
	require.NoError(t, err)
	change.Key = "resume-second"
	second, err := c.AdmitMembershipForTest(ctx, change)
	require.NoError(t, err)
	require.NotEqual(t, first.OperationID(), second.OperationID())
	membershipCommandCounts(t, r, 3, 1)

	applied, err := first.Complete(ctx)
	require.NoError(t, err)
	require.True(t, applied.Done)
	require.Nil(t, applied.Error)
	conflict, err := second.Complete(ctx)
	require.NoError(t, err)
	require.True(t, conflict.Done)
	require.Equal(t, second.OperationID(), conflict.ID)
	require.Equal(t, int32(codes.FailedPrecondition), conflict.Error.GetCode())
	require.Nil(t, conflict.Response)
	same, err := c.ChangeMembershipAccess(ctx, change)
	require.NoError(t, err)
	require.Equal(t, conflict, same)
	membershipCommandCounts(t, r, 3, 2)
}
