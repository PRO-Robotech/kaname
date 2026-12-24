// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build integration

package pg_test

import (
	"context"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestMembershipAccessRestoresLastStewardThroughPlatform(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	var steward, limitedEditor, ordinaryOperator, owner domain.UserID
	var ownerSession domain.HumanSessionID
	var editorCtx, ordinaryCtx context.Context
	r, control, platformCtx, suspend := membershipCommandFixtureWithSetup(t, false,
		func(r protocolRig, logins operationLogins, target domain.UserID) {
			steward = target
			require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT owner_user_id FROM ONLY kaname.accounts WHERE id=$1`, r.a).Scan(&owner))
			require.NotEqual(t, owner, steward)
			session := hsSession(owner, ceremonyPad("stdwn"), time.Now().UTC().Add(-time.Minute))
			session.OperationScope = domain.OperationScope{Global: true}
			hsIssue(t, pg.NewHumanSessionRepo(r.admin), session)
			ownerSession = session.ID
			require.True(t, membershipStewardOwnerLogin(t, r, owner, ownerSession))

			_, err := r.admin.Exec(r.ctx, `WITH blocked AS (
 UPDATE ONLY kaname.users SET invite_status='BLOCKED' WHERE id=$1 AND invite_status='ACTIVE' RETURNING id
 ) INSERT INTO kaname.relation_fact(object_type,object_id,relation,subject)
 SELECT 'account',$2,'owner','user:'||id FROM blocked ON CONFLICT DO NOTHING`, owner, r.a)
			require.NoError(t, err)
			_, err = r.admin.Exec(r.ctx, `UPDATE ONLY kaname.users SET email_verified_at=clock_timestamp() WHERE id=$1`, steward)
			require.NoError(t, err)
			// Self-read is independent of tenant administration and uses its
			// own canonical structural fact throughout the transition.
			_, err = r.admin.Exec(r.ctx, `INSERT INTO kaname.relation_fact(object_type,object_id,relation,subject)
 VALUES('iam_user',$1,'subject','user:'||$1) ON CONFLICT DO NOTHING`, steward)
			require.NoError(t, err)

			seedMembership(t, r.ctx, r.admin, steward, domain.AccountID(r.b), "ACTIVE")
			sevenCRUDSystemRelation(t, r, string(steward), "account", r.a, "admin")
			sevenCRUDSystemRelation(t, r, string(steward), "account", r.b, "viewer")

			editorScene := ceremonyScene(t, r.ctx, r.admin, "mse01")
			editorCtx, limitedEditor = membershipCommandLogin(t, r, logins, editorScene, "msed", 0x4654)
			seedMembership(t, r.ctx, r.admin, limitedEditor, domain.AccountID(r.a), "ACTIVE")
			sevenCRUDSystemRelation(t, r, string(limitedEditor), "account", r.a, "editor")
			ordinaryScene := ceremonyScene(t, r.ctx, r.admin, "msv002")
			ordinaryCtx, ordinaryOperator = membershipCommandLogin(t, r, logins, ordinaryScene, "msvv", 0x4660)
			seedMembership(t, r.ctx, r.admin, ordinaryOperator, domain.AccountID(r.a), "ACTIVE")
			sevenCRUDSystemRelation(t, r, string(ordinaryOperator), "account", r.a, "viewer")
		})
	require.False(t, membershipStewardOwnerLogin(t, r, owner, ownerSession))

	native := delegationNativeDoor{r: r}
	can := func(subject domain.UserID, relation, account string, want bool) {
		t.Helper()
		allowed, err := native.Check(r.ctx, "user:"+string(subject), relation, "account:"+account)
		require.NoError(t, err)
		require.Equal(t, want, allowed, "%s account %s", relation, account)
	}
	can(steward, "admin", r.a, true)
	can(steward, "viewer", r.b, true)
	can(limitedEditor, "editor", r.a, true)
	can(limitedEditor, "admin", r.a, false)
	can(ordinaryOperator, "viewer", r.a, true)
	can(ordinaryOperator, "member_remover", r.a, false)

	denied := func(ctx context.Context, in domain.MembershipAccessChange, want codes.Code) {
		t.Helper()
		in.Key = ids.NewID("req")
		op, err := control.ChangeMembershipAccess(ctx, in)
		require.Nil(t, op)
		require.Equal(t, want, status.Code(err), "%v", err)
	}
	denied(ordinaryCtx, suspend, codes.PermissionDenied)
	membershipCommandCounts(t, r, 0, 0)

	success := func(in domain.MembershipAccessChange) string {
		t.Helper()
		op, err := control.ChangeMembershipAccess(platformCtx, in)
		require.NoError(t, err)
		require.NotNil(t, op)
		require.NotEmpty(t, op.ID)
		require.True(t, op.Done)
		require.Nil(t, op.Error)
		return op.ID
	}
	paused := success(suspend)
	can(steward, "admin", r.a, false)
	can(steward, "viewer", r.b, true)
	membershipCommandCounts(t, r, 1, 1)

	resume := suspend
	resume.Reason, resume.Key, resume.ExpectedRevision = domain.ResumeAfterAbuse, ids.NewID("req"), 1
	stale := resume
	stale.ExpectedRevision = 2
	denied(platformCtx, stale, codes.FailedPrecondition)
	for _, refusal := range []struct {
		name string
		ctx  context.Context
	}{
		{"ordinary_operator_cannot_resume", ordinaryCtx},
		{"editor_cannot_restore_admin", editorCtx},
	} {
		t.Run(refusal.name, func(t *testing.T) {
			request := resume
			request.Key = ids.NewID("req")
			op, err := control.ChangeMembershipAccess(refusal.ctx, request)
			require.Nil(t, op)
			require.Equal(t, codes.PermissionDenied, status.Code(err), "%v", err)
		})
	}
	membershipCommandCounts(t, r, 1, 1)
	can(steward, "admin", r.a, false)
	can(steward, "viewer", r.b, true)

	restored := success(resume)
	require.NotEqual(t, paused, restored)
	can(steward, "admin", r.a, true)
	can(steward, "viewer", r.b, true)
	require.False(t, membershipStewardOwnerLogin(t, r, owner, ownerSession))
	membershipCommandCounts(t, r, 2, 2)

	platform, ok := authzguard.VerifiedPublicPrincipal(platformCtx)
	require.True(t, ok)
	var revision int64
	var suspended, audited bool
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT s.revision,s.suspended,EXISTS(
 SELECT FROM ONLY kaname.audit_outbox a WHERE a.tenant_account_id=s.account_id
 AND a.event_type='iam.membership.resumed'
 AND a.event_payload->>'account_id'=s.account_id AND a.event_payload->>'membership_id'=s.membership_id
 AND a.event_payload->>'incarnation'=s.incarnation::text AND a.event_payload->>'operation_id'=$3
 AND a.event_payload->>'operator_id'=$4 AND a.event_payload->>'scope_mode'='global'
 AND a.event_payload->>'reason'='ABUSE_RESOLVED' AND a.event_payload->>'result'='applied'
 AND (a.event_payload->>'before_revision')::bigint=$5 AND (a.event_payload->>'revision')::bigint=s.revision)
 FROM ONLY kaname_history.membership_access s WHERE s.account_id=$1 AND s.membership_id=$2 AND s.operation_id=$3`,
		suspend.Account, suspend.Membership, restored, platform.ID, resume.ExpectedRevision).Scan(&revision, &suspended, &audited))
	require.Equal(t, int64(2), revision)
	require.False(t, suspended)
	require.True(t, audited)
}

func membershipStewardOwnerLogin(t *testing.T, r protocolRig, owner domain.UserID, session domain.HumanSessionID) bool {
	t.Helper()
	var live bool
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT EXISTS(
 SELECT FROM kaname.operation_live_session($1,$2,NULL))`, owner, session).Scan(&live))
	return live
}
