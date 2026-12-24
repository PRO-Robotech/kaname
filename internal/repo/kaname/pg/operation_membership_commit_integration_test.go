// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"strings"
	"testing"
	"time"

	operationpb "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/operations"
	membershipapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/membership"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/user"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	"github.com/PRO-Robotech/kaname/internal/outboxtypes"
	"github.com/PRO-Robotech/kaname/internal/presentedcred"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/emptypb"
)

func TestOperationTarget_PublicMembershipInvitationRechecksDeadlineAtCommit(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	t.Run("create_editor_grant", func(t *testing.T) { testPublicMembershipInvitationCommitDeadline(t, false) })
	t.Run("resend_invitation", func(t *testing.T) { testPublicMembershipInvitationCommitDeadline(t, true) })
}

func testPublicMembershipInvitationCommitDeadline(t *testing.T, resend bool) {
	t.Helper()
	f := newInviteDecisionFixture(t)
	r := f.r
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.ctx), 90*time.Second)
	defer cancel()
	r.ctx = ctx
	account := domain.AccountID(r.a)
	grant := grantInviteAccountAdmin(t, f)
	grantInviteScopeAdmin(t, f, domain.ScopeAnchor{Type: "project", ID: string(f.project)})
	_, err := r.admin.Exec(ctx, `UPDATE ONLY kaname.access_bindings
 SET status='REVOKED',revoked_at=clock_timestamp() WHERE id=$1`, f.editor)
	require.NoError(t, err, "leave a single live account editor source")

	logins := twoOperationLogins(t, r.admin)
	scene := logins.first.ctx
	scene.UserID = f.actor
	lmTOTP(t, pg.NewLoginMethodRepo(r.admin), domain.UserID(f.actor), "synthetic-membership-commit-factor", domain.LoginMethodStateActive)
	login := sharedMembershipRefusalLogin(t, r, logins, scene, account, "memcm", 0x5f40)
	caller := metadata.AppendToOutgoingContext(ctx, presentedcred.MetadataKey, "Bearer "+login.at.Token)

	trace := membershipInviteCommitTrace{failed: make(chan error, 1)}
	cfg := r.runtime.Config()
	cfg.ConnConfig.Tracer = trace
	writerPool, err := pgxpool.NewWithConfig(ctx, cfg)
	require.NoError(t, err)
	t.Cleanup(func() { closeOperationPoolAfterDrain(t, operations.Wait, writerPool.Close) })
	repo := pg.New(writerPool, nil)
	inviteRunner, err := pg.NewInviteDecisionRunner(ctx, repo, r.bundle)
	require.NoError(t, err)
	ops, err := pg.NewOperationRepo(r.runtime, shared.NewTerminalRefusalRepo(operations.NewRepo(r.runtime, "kaname")))
	require.NoError(t, err)
	ops.WithMembershipAuthority(func(context.Context) (*granteffect.Bundle, *pg.FullWriterContract, error) {
		return r.bundle, nil, nil
	})
	require.NoError(t, ops.RequireOperationAccountGate(ctx))

	limit := outboxtypes.InviteMailRateLimit{MaxPerWindow: 3, Window: time.Hour}
	door := delegationNativeDoor{r: r}
	createUC := user.NewInviteUserUseCase(repo, ops, door).WithInviteDecisions(inviteRunner).
		WithInviteTTL(time.Hour).WithInviteMailRateLimit(limit, nil)
	resendUC := user.NewResendInviteUseCase(repo, ops, door, limit, nil)
	conn, _ := operationWireReader(t, logins, ops.PublicReads(), func(s *grpc.Server) {
		iamv1.RegisterMembershipServiceServer(s, membershipapp.NewHandler(nil, nil, nil, createUC))
		iamv1.RegisterUserServiceServer(s, user.NewHandler(nil, nil, nil, nil, nil, nil, nil).WithResendInvite(resendUC))
	})
	members, users := iamv1.NewMembershipServiceClient(conn), iamv1.NewUserServiceClient(conn)
	publicOps := operationpb.NewOperationServiceClient(conn)
	const email = "membership-commit@example.test"
	create := func() (*operationpb.Operation, error) {
		return members.Create(caller, &iamv1.CreateMembershipRequest{
			AccountId: r.a, Email: email, ProjectId: string(f.project), RoleId: string(f.role),
		})
	}
	run := create
	kind, resultType, mailCount := "CreateMembershipMetadata", "Membership", 1
	var person string
	if resend {
		seeded, err := create()
		require.NoError(t, err)
		done := awaitOperation(t, ctx, ops, seeded.GetId())
		require.Nil(t, done.Error, "%v", done.Error)
		var member iamv1.Membership
		require.NoError(t, done.Response.UnmarshalTo(&member))
		require.Equal(t, iamv1.Membership_PENDING, member.GetState())
		person = member.GetUserId()
		require.NotEmpty(t, person)
		kind, resultType, mailCount = "ResendInviteMetadata", "User", 2
		run = func() (*operationpb.Operation, error) {
			return users.ResendInvite(caller, &iamv1.ResendInviteRequest{AccountId: r.a, UserId: person})
		}
	}
	installMembershipInviteCommitBarrier(t, r, kind)

	deadline := func(ttl string) time.Time {
		t.Helper()
		var value time.Time
		if resend {
			require.NoError(t, r.admin.QueryRow(ctx, `UPDATE ONLY kaname.users
 SET invite_expires_at=clock_timestamp()+$2::interval WHERE id=$1 RETURNING invite_expires_at`, person, ttl).Scan(&value))
		} else {
			require.NoError(t, r.admin.QueryRow(ctx, `UPDATE ONLY kaname.access_bindings
 SET expires_at=clock_timestamp()+$2::interval WHERE id=$1 RETURNING expires_at`, grant, ttl).Scan(&value))
		}
		return value
	}
	expires := deadline("10 seconds")
	before := inviteAllArtifacts(t, r)
	pending, err := run()
	require.NoError(t, err)
	require.NotEmpty(t, pending.GetId())
	refused := awaitOperation(t, ctx, ops, pending.GetId())
	require.NotNil(t, refused.Error)
	require.Nil(t, refused.Response)

	var reached, heldDeadlineMicros int64
	require.NoError(t, r.admin.QueryRow(ctx, `SELECT last_value FROM kaname.test_membership_commit_reached`).Scan(&reached))
	require.EqualValues(t, 1, reached, "the terminal success UPDATE must observe the live window, pending membership, mail and quota")
	require.NoError(t, r.admin.QueryRow(ctx, `SELECT last_value FROM kaname.test_membership_commit_deadline`).Scan(&heldDeadlineMicros))
	require.Equal(t, expires.UnixMicro(), heldDeadlineMicros, "the held window must be limited by the source being tested")
	select {
	case err := <-trace.failed:
		var db *pgconn.PgError
		require.ErrorAs(t, err, &db)
		require.Equal(t, "40001", db.Code)
		require.Equal(t, "operation_sa_window", db.ConstraintName, "the deadline must be enforced by PostgreSQL on COMMIT")
	default:
		t.Fatal("terminal success reached the barrier but PostgreSQL did not report a COMMIT refusal")
	}

	public, err := publicOps.Get(caller, &operationpb.GetOperationRequest{OperationId: pending.GetId()})
	require.NoError(t, err)
	require.True(t, public.GetDone())
	require.Equal(t, refused.Error.GetCode(), public.GetError().GetCode())
	require.Nil(t, public.GetResponse())
	var noWindow bool
	require.NoError(t, r.admin.QueryRow(ctx, `SELECT sa_window IS NULL FROM ONLY kaname.operation_admissions
 WHERE operation_id=$1`, pending.GetId()).Scan(&noWindow))
	require.True(t, noWindow, "a rolled-back success must not retain an authority window")
	require.Equal(t, before, inviteAllArtifacts(t, r), "the commit refusal must roll back every invitation effect")

	deadline("1 hour")
	control, err := run()
	require.NoError(t, err)
	require.NotEqual(t, pending.GetId(), control.GetId())
	done := awaitOperation(t, ctx, ops, control.GetId())
	require.Nil(t, done.Error, "%v", done.Error)
	public, err = publicOps.Get(caller, &operationpb.GetOperationRequest{OperationId: control.GetId()})
	require.NoError(t, err)
	require.True(t, public.GetDone())
	// PublicReads has no independent resource Get. It must acknowledge
	// success without exposing the worker's typed invitation or user.
	require.Nil(t, public.GetError())
	require.Nil(t, public.GetMetadata())
	empty, err := anypb.New(&emptypb.Empty{})
	require.NoError(t, err)
	require.True(t, proto.Equal(empty, public.GetResponse()), "expected the minimal public receipt")
	require.NotNil(t, done.Response)
	if resend {
		var invited iamv1.User
		require.NoError(t, done.Response.UnmarshalTo(&invited))
		require.Equal(t, person, invited.GetId())
		require.Equal(t, email, invited.GetEmail())
		require.Equal(t, iamv1.User_PENDING, invited.GetInviteStatus())
	} else {
		var invited iamv1.Membership
		require.NoError(t, done.Response.UnmarshalTo(&invited))
		require.NotEmpty(t, invited.GetId())
		require.NotEmpty(t, invited.GetUserId())
		require.Equal(t, r.a, invited.GetAccountId())
		require.Equal(t, iamv1.Membership_PENDING, invited.GetState())
		person = invited.GetUserId()
	}
	require.NoError(t, r.admin.QueryRow(ctx, `SELECT last_value FROM kaname.test_membership_commit_reached`).Scan(&reached))
	require.EqualValues(t, 2, reached, "the successful control must reach the same terminal checkpoint")
	var committed bool
	require.NoError(t, r.admin.QueryRow(ctx, `SELECT EXISTS (SELECT FROM ONLY kaname.operations o
 JOIN ONLY kaname.operation_admissions a ON a.operation_id=o.id AND a.xmin=o.xmin
 JOIN ONLY kaname.invite_mail_outbox mail ON mail.xmin=o.xmin AND mail.resource_id=$3
 JOIN ONLY kaname.invite_mail_windows quota ON quota.xmin=o.xmin AND quota.kind='invite' AND quota.recipient=$4
 WHERE o.id=$1 AND o.done AND o.error_code IS NULL AND o.response_type='type.googleapis.com/kaname.cloud.iam.v1.'||$5
   AND a.account_id=$2 AND a.execution_login IS NOT NULL AND a.sa_window IS NOT NULL
   AND mail.event_type='mail.invite.send' AND mail.payload->>'to'=$4 AND quota.sent=$6)`,
		control.GetId(), account, person, email, resultType, mailCount).Scan(&committed))
	require.True(t, committed, "the live window, successful receipt, mail and quota must commit together")
}

// The immediate AFTER trigger pauses after the real terminal UPDATE has
// selected success. It only waits on the server clock. Deferred production
// checks decide the outcome when PostgreSQL receives COMMIT.
func installMembershipInviteCommitBarrier(t *testing.T, r protocolRig, kind string) {
	t.Helper()
	require.Contains(t, []string{"CreateMembershipMetadata", "ResendInviteMetadata"}, kind)
	_, err := r.admin.Exec(r.ctx, `CREATE SEQUENCE kaname.test_membership_commit_reached;
 CREATE SEQUENCE kaname.test_membership_commit_deadline;
 CREATE FUNCTION kaname.test_membership_wait_at_commit() RETURNS trigger
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 DECLARE held_until timestamptz; expected_mail integer; observed_at timestamptz;
 BEGIN
  IF NEW.metadata_type<>'type.googleapis.com/kaname.cloud.iam.v1.'||TG_ARGV[0] THEN RETURN NEW; END IF;
  expected_mail:=CASE TG_ARGV[0] WHEN 'CreateMembershipMetadata' THEN 1 ELSE 2 END;
  SELECT (a.sa_window->>'until')::timestamptz INTO held_until
   FROM ONLY kaname.operation_admissions a
   JOIN ONLY kaname.memberships m ON m.account_id=a.account_id
   JOIN ONLY kaname.users u ON u.id=m.user_id AND u.email='membership-commit@example.test'
   JOIN ONLY kaname.invite_mail_windows quota ON quota.recipient=u.email AND quota.kind='invite'
   WHERE a.operation_id=NEW.id AND a.sa_window->>'xid'=pg_current_xact_id()::text
    AND m.state='PENDING' AND u.invite_status='PENDING' AND quota.sent=expected_mail
    AND quota.xmin=pg_current_xact_id()::xid
    AND EXISTS (SELECT FROM ONLY kaname.invite_mail_outbox mail
                 WHERE mail.resource_id=u.id AND mail.event_type='mail.invite.send'
                   AND mail.payload->>'account_id'=a.account_id AND mail.xmin=pg_current_xact_id()::xid);
  observed_at:=clock_timestamp();
  IF held_until>observed_at THEN
   PERFORM nextval('kaname.test_membership_commit_reached'::regclass);
   PERFORM setval('kaname.test_membership_commit_deadline'::regclass,
                   (extract(epoch FROM held_until)*1000000)::bigint);
   IF held_until<observed_at+interval '12 seconds' THEN
    PERFORM pg_sleep(greatest(0,extract(epoch FROM (held_until+interval '1 millisecond'-clock_timestamp())))::double precision);
   END IF;
  END IF;
  RETURN NEW;
 END; $$;
 REVOKE ALL ON FUNCTION kaname.test_membership_wait_at_commit() FROM PUBLIC;
 CREATE TRIGGER test_membership_wait_at_commit AFTER UPDATE OF done ON kaname.operations
 FOR EACH ROW WHEN (NOT OLD.done AND NEW.done AND NEW.error_code IS NULL AND NEW.response_data IS NOT NULL)
 EXECUTE FUNCTION kaname.test_membership_wait_at_commit('`+kind+`')`)
	require.NoError(t, err)
}

type membershipInviteCommitTraceKey struct{}

type membershipInviteCommitTrace struct{ failed chan error }

func (t membershipInviteCommitTrace) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	if strings.EqualFold(strings.TrimSpace(data.SQL), "commit") {
		return context.WithValue(ctx, membershipInviteCommitTraceKey{}, true)
	}
	return ctx
}

func (t membershipInviteCommitTrace) TraceQueryEnd(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryEndData) {
	if ctx.Value(membershipInviteCommitTraceKey{}) != nil && data.Err != nil {
		select {
		case t.failed <- data.Err:
		default:
		}
	}
}
