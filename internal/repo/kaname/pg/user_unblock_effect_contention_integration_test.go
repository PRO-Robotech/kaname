// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"

	"github.com/PRO-Robotech/kaname/internal/domain"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

const (
	userUnblockAuditClaim = `SELECT a.id FROM ONLY kaname.audit_outbox a
	  WHERE a.id=$1 AND a.status='pending' AND a.sent_at IS NULL AND a.next_attempt_at<=statement_timestamp()
	  FOR UPDATE OF a SKIP LOCKED`
	userUnblockOperationClaim = `UPDATE ONLY kaname.operations SET modified_at=clock_timestamp() WHERE id=$1 AND NOT done`
	userUnblockUserLock       = `SELECT id FROM ONLY kaname.users WHERE id=$1 FOR UPDATE`
	userUnblockNeighborLock   = `SELECT id FROM ONLY kaname.users WHERE id=$1 FOR NO KEY UPDATE`
	userUnblockMembershipLock = `SELECT id FROM ONLY kaname.memberships WHERE user_id=$1 AND account_id=$2 FOR UPDATE`
	userUnblockPasswordWrite  = `UPDATE ONLY kaname.user_login_methods SET created_at=created_at
	  WHERE user_id=$1 AND kind='password'`
	userUnblockPasswordDelete  = `DELETE FROM ONLY kaname.user_login_methods WHERE user_id=$1 AND kind='password'`
	userUnblockLoginMethodLock = `SELECT user_id FROM ONLY kaname.user_login_methods WHERE user_id=$1 AND kind=$2 FOR UPDATE`
)

type userUnblockStorageLock struct {
	name, sql string
	pool      *pgxpool.Pool
	args      []any
}

func (l userUnblockStorageLock) take(t *testing.T, ctx context.Context) pgx.Tx {
	t.Helper()
	tx := tokenStorageTx(t, ctx, l.pool)
	_, err := tx.Exec(ctx, `SET LOCAL lock_timeout='1s'`)
	require.NoError(t, err)
	tag, err := tx.Exec(ctx, l.sql, l.args...)
	require.NoError(t, err)
	require.EqualValues(t, 1, tag.RowsAffected(), "lock must match the exact fixture row")
	return tx
}

// Run each blocker separately so a relation-level NOWAIT failure identifies its
// source. Then commit with every blocker still open. The membership and user
// lockers use row-locking SELECTs that are compatible with the source census
// SHARE locks. The neighbor user lock also admits the login method insert's FK.
func userUnblockWithIndependentLocks(t *testing.T, r protocolRig, ops operations.Repo, caller context.Context, target, neighbor string,
	run func(*testing.T, bool) time.Time, unchanged func(*testing.T),
) time.Time {
	t.Helper()
	foreign := r
	foreign.a = r.b
	audit := auditEvent(t, foreign, 84100)
	_, err := r.admin.Exec(r.ctx, `INSERT INTO kaname.user_login_methods(user_id,kind,verifier,state)
	  VALUES($1,'lookup_secret','contending-test-material','active')`, target)
	require.NoError(t, err)
	op, err := operations.NewFromContext(caller, domain.PrefixOperationIAM, "Unblock user",
		&iamv1.UnblockUserMetadata{UserId: neighbor, AccountId: r.b})
	require.NoError(t, err)
	require.NoError(t, ops.Create(caller, op))
	before, err := ops.Get(caller, op.ID)
	require.NoError(t, err)

	locks := []userUnblockStorageLock{
		{name: "audit-claim", sql: userUnblockAuditClaim, pool: r.runtime, args: []any{audit}},
		{name: "operation-claim", sql: userUnblockOperationClaim, pool: r.runtime, args: []any{op.ID}},
		{name: "user", sql: userUnblockNeighborLock, pool: r.admin, args: []any{neighbor}},
		{name: "membership", sql: userUnblockMembershipLock, pool: r.admin, args: []any{neighbor, r.b}},
		{name: "password-write", sql: userUnblockPasswordWrite, pool: r.admin, args: []any{neighbor}},
		{name: "login-method-insert", pool: r.admin, args: []any{neighbor},
			sql: `INSERT INTO kaname.user_login_methods(user_id,kind,verifier,state)
			      VALUES($1,'totp','contending-test-material','pending')`},
		{name: "target-other-login-method", sql: userUnblockLoginMethodLock, pool: r.admin, args: []any{target, "lookup_secret"}},
	}
	for _, lock := range locks {
		t.Run("independent-"+lock.name, func(t *testing.T) {
			blocker := lock.take(t, r.ctx)
			run(t, false)
			unchanged(t)
			require.NoError(t, blocker.Rollback(r.ctx))
		})
	}

	blockers := make([]pgx.Tx, 0, len(locks))
	for _, lock := range locks {
		blockers = append(blockers, lock.take(t, r.ctx))
	}
	appliedAt := run(t, true)
	for _, blocker := range blockers {
		require.NoError(t, blocker.Rollback(r.ctx))
	}
	t.Run("all-seven-held-commit", func(t *testing.T) {
		require.False(t, appliedAt.IsZero(), "the signed operation must commit while all competitors are held")
		after, err := ops.Get(caller, op.ID)
		require.NoError(t, err)
		require.Equal(t, before, after)
		var status, state string
		var attempts, audits int
		require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT u.invite_status,m.state,a.attempts,
	  (SELECT count(*) FROM ONLY kaname.audit_outbox WHERE event_type='iam.user.unblocked' AND event_payload->>'resource_id'=u.id)
	  FROM ONLY kaname.users u JOIN ONLY kaname.memberships m ON m.user_id=u.id
	  JOIN ONLY kaname.audit_outbox a ON a.id=$3 AND a.status='pending' AND a.tenant_account_id=$2
	  WHERE u.id=$1 AND m.account_id=$2`, neighbor, r.b, audit).Scan(&status, &state, &attempts, &audits))
		require.Equal(t, "BLOCKED", status)
		require.Equal(t, "ACTIVE", state)
		require.Zero(t, attempts)
		require.Zero(t, audits)
	})
	return appliedAt
}

type userUnblockSignedReservation struct {
	seat                   *pgxpool.Pool
	prepare, hold, reserve string
	args                   []any
}

func (s userUnblockSignedReservation) requireRefusal(t *testing.T, ctx context.Context, audit, phase, sqlstate, constraint string) {
	t.Helper()
	failedAt, err := s.run(t, ctx, audit)
	require.Equal(t, phase, failedAt)
	requireUserUnblockPgError(t, err, sqlstate, constraint)
}

func (s userUnblockSignedReservation) try(t *testing.T, ctx context.Context, audit string) error {
	t.Helper()
	_, err := s.run(t, ctx, audit)
	return err
}

func (s userUnblockSignedReservation) run(t *testing.T, ctx context.Context, audit string) (string, error) {
	t.Helper()
	tx := tokenStorageTx(t, ctx, s.seat)
	defer attestationLocksetRollback(tx)
	_, err := tx.Exec(ctx, `SET LOCAL lock_timeout='350ms'`)
	require.NoError(t, err)
	for _, step := range []struct {
		name, sql string
		args      []any
	}{
		{"prepare", s.prepare, s.args},
		{"hold", s.hold, nil},
		{"reserve", s.reserve, []any{audit}},
	} {
		_, err := tx.Exec(ctx, step.sql, step.args...)
		if err != nil {
			require.NoError(t, tx.Rollback(ctx))
			return step.name, err
		}
	}
	require.NoError(t, tx.Rollback(ctx))
	return "", nil
}

func requireUserUnblockPgError(t *testing.T, err error, sqlstate, constraint string) {
	t.Helper()
	var pgErr *pgconn.PgError
	require.True(t, errors.As(err, &pgErr), "expected a PostgreSQL refusal")
	require.Equal(t, sqlstate, pgErr.Code)
	require.Equal(t, constraint, pgErr.ConstraintName)
}

// Prepare already holds the operation and the user. The exact home membership
// is pending, so Reserve must hold it for the later mirror write.
func (s userUnblockSignedReservation) checkOverlaps(t *testing.T, r protocolRig, request, target, audit string, unchanged func(*testing.T)) {
	t.Helper()
	for _, tc := range []struct {
		lock              userUnblockStorageLock
		phase, constraint string
	}{
		{userUnblockStorageLock{"claimed-operation", userUnblockOperationClaim, r.runtime, []any{request}}, "prepare", ""},
		{userUnblockStorageLock{"target-user", userUnblockUserLock, r.admin, []any{target}}, "prepare", ""},
		{userUnblockStorageLock{"target-home-membership", userUnblockMembershipLock, r.admin, []any{target, r.a}}, "reserve", userUnblockBusyConstraint},
		{userUnblockStorageLock{"target-password-delete", userUnblockPasswordDelete, r.admin, []any{target}}, "reserve", userUnblockBusyConstraint},
		{userUnblockStorageLock{"target-password-for-update", userUnblockLoginMethodLock, r.admin, []any{target, "password"}}, "reserve", userUnblockBusyConstraint},
	} {
		t.Run(tc.lock.name, func(t *testing.T) {
			blocker := tc.lock.take(t, r.ctx)
			s.requireRefusal(t, r.ctx, audit, tc.phase, "55P03", tc.constraint)
			unchanged(t)
			require.NoError(t, blocker.Rollback(r.ctx))
		})
	}
	t.Run("same-audit-identifier", func(t *testing.T) {
		const collision = "evt_0000000000000000084101"
		blocker := (userUnblockStorageLock{
			name: "audit-insert", pool: r.admin, args: []any{collision, r.b},
			sql: `INSERT INTO kaname.audit_outbox(id,event_type,tenant_account_id,event_payload,status)
			      VALUES($1,'iam.user.updated',$2,'{}','pending')`,
		}).take(t, r.ctx)
		s.requireRefusal(t, r.ctx, collision, "reserve", "55P03", userUnblockBusyConstraint)
		unchanged(t)
		require.NoError(t, blocker.Commit(r.ctx))

		s.requireRefusal(t, r.ctx, collision, "reserve", "40001", "")
		unchanged(t)
		var exact int
		require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT count(*) FROM ONLY kaname.audit_outbox
		  WHERE id=$1 AND event_type='iam.user.updated' AND tenant_account_id=$2 AND event_payload='{}'::jsonb
		    AND status='pending' AND attempts=0 AND sent_at IS NULL`, collision, r.b).Scan(&exact))
		require.Equal(t, 1, exact)
	})
}

func requireUserUnblockExactCommit(t *testing.T, r protocolRig, request, target, actor, audit string, at time.Time, response []byte) {
	t.Helper()
	var operation bool
	var exactAudit, totalAudits int
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT
	  EXISTS(SELECT FROM ONLY kaname.operations WHERE id=$1 AND done AND resource_id=$2
	    AND principal_type='service_account' AND principal_id=$3 AND created_by=$3 AND account_id=$4
	    AND modified_at=$6 AND modified_at>created_at AND num_nonnulls(error_code,error_message,error_details)=0
	    AND metadata_type='type.googleapis.com/kaname.cloud.iam.v1.UnblockUserMetadata'
	    AND response_type='type.googleapis.com/kaname.cloud.iam.v1.User' AND response_data=$7),
	  count(*) FILTER (WHERE id=$5 AND tenant_account_id=$4 AND created_at=$6 AND next_attempt_at=$6
	    AND status='pending' AND attempts=0 AND sent_at IS NULL AND last_error IS NULL
	    AND event_payload=jsonb_build_object('actor',$3::text,'resource_type','user','resource_id',$2::text,
	        'account_id',$4::text,'invite_status','ACTIVE')),
	  count(*)
	  FROM ONLY kaname.audit_outbox WHERE event_type='iam.user.unblocked' AND event_payload->>'resource_id'=$2`,
		request, target, actor, r.a, audit, at, response).Scan(&operation, &exactAudit, &totalAudits))
	require.True(t, operation)
	require.Equal(t, 1, exactAudit)
	require.Equal(t, 1, totalAudits)
}
