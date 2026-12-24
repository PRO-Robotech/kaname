// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/operations"
	membershipapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/membership"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/user"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	"github.com/PRO-Robotech/kaname/internal/outboxtypes"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
)

func TestMembershipResendTerminalFailureRollsBackMailAndQuota(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	f := newInviteDecisionFixture(t)
	r := f.r
	ctx := r.ctx
	grantInviteAccountAdmin(t, f)
	door := delegationNativeDoor{r: r}

	logins := twoOperationLogins(t, r.admin)
	account := domain.AccountID(r.a)
	scene := logins.first.ctx
	scene.UserID = f.actor
	lmTOTP(t, pg.NewLoginMethodRepo(r.admin), domain.UserID(f.actor), "synthetic-resend-rollback-factor", domain.LoginMethodStateActive)
	login := sharedMembershipRefusalLogin(t, r, logins, scene, account, "resrb", 0x5d10)
	caller := logins.presented(t, login)

	ops, err := pg.NewOperationRepo(r.runtime, shared.NewTerminalRefusalRepo(operations.NewRepo(r.runtime, "kaname")))
	require.NoError(t, err)
	ops.WithMembershipAuthority(func(context.Context) (*granteffect.Bundle, *pg.FullWriterContract, error) {
		return r.bundle, nil, nil
	})

	const recipient domain.Email = "resend-atomic@example.org"
	limit := outboxtypes.InviteMailRateLimit{MaxPerWindow: 2, Window: time.Hour}
	create := user.NewInviteUserUseCase(r.repo, ops, door).WithInviteDecisions(f.runner).
		WithInviteTTL(time.Hour).WithInviteMailRateLimit(limit, nil)
	invite, err := create.CreateMembership(caller, membershipapp.CreateInput{AccountID: account, Email: recipient})
	require.NoError(t, err)
	created := awaitOperation(t, ctx, ops, invite.ID)
	require.Nil(t, created.Error)
	var member iamv1.Membership
	require.NoError(t, created.Response.UnmarshalTo(&member))
	require.Equal(t, iamv1.Membership_PENDING, member.GetState())
	require.Equal(t, r.a, member.GetAccountId())
	require.NotEmpty(t, member.GetUserId())
	person := domain.UserID(member.GetUserId())

	type effects struct {
		mail, reconcile, audit []string
		window                 time.Time
		sent                   int
	}
	readEffects := func() effects {
		t.Helper()
		var result effects
		require.NoError(t, r.admin.QueryRow(ctx, `SELECT
 ARRAY(SELECT to_jsonb(m)::text FROM ONLY kaname.invite_mail_outbox m
       WHERE m.resource_id=$1 AND m.event_type='mail.invite.send' ORDER BY m.id),
 ARRAY(SELECT to_jsonb(q)::text FROM ONLY kaname.resource_reconcile_outbox q
       WHERE q.object_type='iam.user' AND q.object_id=$1 ORDER BY q.id),
 ARRAY(SELECT to_jsonb(a)::text FROM ONLY kaname.audit_outbox a
       WHERE a.event_payload->>'resource_id'=$1 ORDER BY a.id),
 w.window_started_at, w.sent
 FROM ONLY kaname.invite_mail_windows w WHERE w.kind='invite' AND w.recipient=$2`,
			person, recipient).Scan(&result.mail, &result.reconcile, &result.audit, &result.window, &result.sent))
		return result
	}
	before := readEffects()
	require.Len(t, before.mail, 1)
	require.NotEmpty(t, before.reconcile)
	require.Equal(t, limit.MaxPerWindow-1, before.sent)
	beforeInvite := inviteArtifacts(t, r, recipient)

	// A sequence records that the successful result UPDATE reached the trigger
	// with both effects already present inside its transaction.
	_, err = r.admin.Exec(ctx, `CREATE SEQUENCE kaname.test_resend_terminal_failure_reached;
 CREATE FUNCTION kaname.test_resend_terminal_failure() RETURNS trigger
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 BEGIN
  IF (SELECT count(*) FROM ONLY kaname.invite_mail_outbox
       WHERE event_type='mail.invite.send' AND payload->>'to'=TG_ARGV[0]) = 2
     AND EXISTS (SELECT FROM ONLY kaname.invite_mail_windows
                 WHERE kind='invite' AND recipient=TG_ARGV[0] AND sent=2) THEN
   PERFORM nextval('kaname.test_resend_terminal_failure_reached'::regclass);
  END IF;
  RAISE EXCEPTION 'test resend result write failure' USING ERRCODE='P0001';
 END; $$;
 CREATE TRIGGER test_resend_terminal_failure AFTER UPDATE OF done ON kaname.operations
 FOR EACH ROW WHEN (NOT OLD.done AND NEW.done AND NEW.response_data IS NOT NULL
    AND NEW.metadata_type='type.googleapis.com/kaname.cloud.iam.v1.ResendInviteMetadata'
    AND NEW.response_type='type.googleapis.com/kaname.cloud.iam.v1.User')
 EXECUTE FUNCTION kaname.test_resend_terminal_failure('resend-atomic@example.org')`)
	require.NoError(t, err)

	resend := user.NewResendInviteUseCase(r.repo, ops, door, limit, nil)
	first, err := resend.Execute(caller, person, account)
	require.NoError(t, err)
	failed := awaitOperation(t, ctx, ops, first.ID)
	require.EqualValues(t, codes.Internal, failed.Error.GetCode(), "%v", failed.Error)
	require.Nil(t, failed.Response)
	var reached bool
	require.NoError(t, r.admin.QueryRow(ctx, `SELECT is_called AND last_value=1
 FROM kaname.test_resend_terminal_failure_reached`).Scan(&reached))
	require.True(t, reached, "terminal failure must occur after the mail and quota writes")
	require.Equal(t, before, readEffects())
	require.Equal(t, beforeInvite, inviteArtifacts(t, r, recipient))

	_, err = r.admin.Exec(ctx, `DROP TRIGGER test_resend_terminal_failure ON kaname.operations;
 DROP FUNCTION kaname.test_resend_terminal_failure();
 DROP SEQUENCE kaname.test_resend_terminal_failure_reached`)
	require.NoError(t, err)

	// Force the invitation to expire after queuing the mail but before
	// recording a successful operation. The actor remains authorized.
	_, err = r.admin.Exec(ctx, `CREATE SEQUENCE kaname.test_resend_expiry_reached;
 CREATE FUNCTION kaname.test_resend_wait_for_expiry() RETURNS trigger
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 DECLARE deadline timestamptz;
 BEGIN
  SELECT invite_expires_at INTO STRICT deadline FROM ONLY kaname.users WHERE id=NEW.resource_id;
  IF deadline > clock_timestamp() AND deadline < clock_timestamp()+interval '10 seconds' THEN
   PERFORM nextval('kaname.test_resend_expiry_reached'::regclass);
   PERFORM pg_sleep(greatest(0,extract(epoch FROM (deadline-clock_timestamp())))::double precision);
  END IF;
  RETURN NEW;
 END; $$;
 CREATE TRIGGER test_resend_expiry AFTER INSERT ON kaname.invite_mail_outbox
 FOR EACH ROW WHEN (NEW.event_type='mail.invite.send' AND NEW.payload->>'to'='resend-atomic@example.org')
 EXECUTE FUNCTION kaname.test_resend_wait_for_expiry()`)
	require.NoError(t, err)
	var originalDeadline time.Time
	require.NoError(t, r.admin.QueryRow(ctx, `SELECT invite_expires_at FROM ONLY kaname.users WHERE id=$1`, person).Scan(&originalDeadline))
	_, err = r.admin.Exec(ctx, `UPDATE ONLY kaname.users SET invite_expires_at=clock_timestamp()+interval '4 seconds' WHERE id=$1`, person)
	require.NoError(t, err)
	atDeadline := readEffects()
	expiring, err := resend.Execute(caller, person, account)
	require.NoError(t, err)
	expired := awaitOperation(t, ctx, ops, expiring.ID)
	require.NoError(t, r.admin.QueryRow(ctx, `SELECT is_called AND last_value=1
 FROM kaname.test_resend_expiry_reached`).Scan(&reached))
	require.True(t, reached, "the mail must have been queued before the deadline")
	require.EqualValues(t, codes.FailedPrecondition, expired.Error.GetCode(), "%v", expired.Error)
	require.Nil(t, expired.Response)
	require.Equal(t, atDeadline, readEffects())
	_, err = r.admin.Exec(ctx, `DROP TRIGGER test_resend_expiry ON kaname.invite_mail_outbox;
 DROP FUNCTION kaname.test_resend_wait_for_expiry();
 DROP SEQUENCE kaname.test_resend_expiry_reached`)
	require.NoError(t, err)
	_, err = r.admin.Exec(ctx, `UPDATE ONLY kaname.users SET invite_expires_at=$2 WHERE id=$1`, person, originalDeadline)
	require.NoError(t, err)
	before = readEffects()
	retry, err := resend.Execute(caller, person, account)
	require.NoError(t, err)
	require.NotEqual(t, first.ID, retry.ID)
	done := awaitOperation(t, ctx, ops, retry.ID)
	require.Nil(t, done.Error)
	var invited iamv1.User
	require.NoError(t, done.Response.UnmarshalTo(&invited))
	require.Equal(t, string(person), invited.GetId())
	require.Equal(t, string(recipient), invited.GetEmail())
	require.Equal(t, iamv1.User_PENDING, invited.GetInviteStatus())

	after := readEffects()
	require.Len(t, after.mail, 2)
	require.Equal(t, before.mail[0], after.mail[0])
	require.Equal(t, before.reconcile, after.reconcile)
	require.Equal(t, before.audit, after.audit)
	require.Equal(t, before.window, after.window)
	require.Equal(t, limit.MaxPerWindow, after.sent)
}
