// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"testing"
	"time"

	operationpb "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/corelib/operations"
	authorizeapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/authorize"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/config"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/catalog"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/observability/metrics"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/fga_outbox"
	"github.com/PRO-Robotech/kaname/internal/service"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/emptypb"
)

func TestMembershipInviteLifecyclePublicGRPC(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	for _, mode := range []struct {
		name string
		full bool
	}{{name: "gen1"}, {name: "published-full", full: true}} {
		t.Run(mode.name, func(t *testing.T) {
			testMembershipInviteLifecycle(t, mode.full)
		})
	}
}

type membershipInviteLifecycleFixture struct {
	primary            *pgxpool.Pool
	conn               *grpc.ClientConn
	callerA, callerB   context.Context
	accountA, accountB string
	actorA, actorB     string
}

func newMembershipInviteLifecycleFixture(t *testing.T, full bool) membershipInviteLifecycleFixture {
	t.Helper()
	ctx, owner, _, logger := bootRolesOnLiveBase(t)
	actorA, accountA := fullStartupSeedPerson(t, ctx, owner, "invite lifecycle A")
	actorB, accountB := fullStartupSeedPerson(t, ctx, owner, "invite lifecycle B")
	cluster := "cluster:" + domain.ClusterSingletonID
	require.NoError(t, pgx.BeginFunc(ctx, owner, func(tx pgx.Tx) error {
		// The second operator can authorize the effect of adding B to an existing identity from A.
		_, created, err := kanamepg.NewClusterAdminGrantWriter(owner).Grant(ctx, tx, domain.GrantSubjectTypeUser, domain.SubjectID(actorB), actorB)
		if err != nil {
			return err
		}
		require.True(t, created)
		return kanamepg.NewFGAOutboxEmitter().EmitWriteTx(ctx, tx, []service.RelationTuple{
			{User: "user:" + actorA, Relation: "owner", Object: "account:" + accountA},
			{User: "user:" + actorB, Relation: "owner", Object: "account:" + accountB},
			{User: cluster, Relation: "cluster", Object: "account:" + accountA},
			{User: cluster, Relation: "cluster", Object: "account:" + accountB},
			{User: "user:" + actorB, Relation: "system_admin", Object: cluster},
		})
	}))

	const redirect = "https://invite-lifecycle.example.test/callback"
	clientID := ids.NewHyphenID(ids.PrefixInteractiveClientHyphen)
	_, err := owner.Exec(ctx, `INSERT INTO kaname.interactive_clients
(id,name,redirect_uris,client_id,token_endpoint_auth_method) VALUES($1,'invite-lifecycle',ARRAY[$2::text],$1,'none')`, clientID, redirect)
	require.NoError(t, err)
	reader, mint := chainMintWithRevocations(t, kanamepg.NewMintedTokenRevocationRepo(owner))
	tokenA := membershipStartupBearer(t, ctx, owner, mint, actorA, accountA, clientID, redirect)
	tokenB := membershipStartupBearer(t, ctx, owner, mint, actorB, accountB, clientID, redirect)

	model, bundle := fullStartupTestBundle(t, ctx, owner)
	privileged := kanamepg.New(owner, nil)
	halves, err := kanamepg.NewCatalogRepo(owner).ReadCatalogHalves(ctx)
	require.NoError(t, err)
	facts, err := catalog.NewFacts(halves)
	require.NoError(t, err)
	require.NoError(t, seed.SyncAllSystemRoleSelectorsWithFacts(ctx, owner, facts))
	census, err := seed.ReseedSystemRoleVerbs(ctx, privileged, owner, facts, nil)
	require.NoError(t, err)
	require.True(t, census.Completed)

	if full {
		t.Setenv(catalogSnapshotRefreshKnob, "30000")
		_, err = privileged.BootstrapCatalogPublication(ctx, bundle, nil)
		require.NoError(t, err)
	} else {
		require.NoError(t, privileged.PrepareAuthorityBundle(ctx, bundle))
		require.NoError(t, privileged.ActivateAuthorityBundle(ctx, bundle))
	}
	runtime := fullStartupRuntimePool(t, ctx, owner)
	seatName, password := fullStartupRestrictedLogin(t, ctx, owner)
	runtimeName := runtime.Config().ConnConfig.User
	require.NoError(t, pgx.BeginFunc(ctx, owner, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT kaname.authority_role_actor_login_configure_v1($1::regrole,$2::regrole)`, runtimeName, seatName); err != nil {
			return err
		}
		if full {
			_, err := tx.Exec(ctx, `SELECT kaname.authority_sa_create_install_v1($1::regrole,$2::regrole)`, runtimeName, seatName)
			return err
		}
		return nil
	}))
	cfg := fullStartupCompositionConfig(t)
	cfg.Repository.Postgres.ReplicaBudget = 1
	cfg.AuthorityProtocol = config.AuthorityProtocolConfig{Participation: "participant", FullSemantics: full}
	cfg.Invite = config.InviteConfig{TTL: time.Hour, MailRateLimit: config.InviteMailRateLimitConfig{MaxPerWindow: 4, Window: time.Hour}}
	const passwordEnv = "KANAME_TEST_MEMBERSHIP_INVITE_LIFECYCLE_ROLE_PASSWORD"
	t.Setenv(passwordEnv, password)
	cfg.Repository.Postgres.RoleWriter = config.RoleWriterConfig{User: seatName, PasswordFromEnv: passwordEnv, MaxConns: 2}

	startup, profile, err := prepareFullStartup(ctx, cfg, runtime, logger)
	require.NoError(t, err)
	require.Equal(t, full, profile != nil)
	seat, roles, err := prepareRolePolicyPool(startup, cfg, runtime, profile)
	require.NoError(t, err)
	require.NotNil(t, seat)
	t.Cleanup(seat.Close)

	primary := kanamepg.New(runtime, nil)
	var pin grpc.UnaryServerInterceptor
	if full {
		require.NotNil(t, profile.publication)
		primary, model = profile.primary, profile.model
		pin, err = authorizeapp.PublicationUnary(profile.publication.store)
		require.NoError(t, err)
	}
	ops, err := kanamepg.NewOperationRepo(runtime, shared.NewTerminalRefusalRepo(operations.NewRepo(runtime, "kaname")))
	require.NoError(t, err)
	operations.Start()
	rows := kanamepg.NewCatalogRepo(runtime)
	svcs := buildServices(runtime, nil, ops, primary, primary, catalog.Fixed{F: facts}, nil,
		rows, metrics.NewRegistry(), cfg, testModuleRoster(), nil, logger, model.plans)
	if full {
		var dependencies []*kanamepg.RolePolicyWriters
		if roles != nil {
			dependencies = append(dependencies, roles)
		}
		_, err = wireFullStartupServices(startup, profile, primary, svcs, runtime, dependencies...)
		require.NoError(t, err)
	} else {
		invites, err := kanamepg.NewInviteDecisionRunner(startup, primary, bundle)
		require.NoError(t, err)
		invites, err = invites.WithInviteServiceOriginIssuer(startup, kanamepg.New(seat, nil))
		require.NoError(t, err)
		admission, err := kanamepg.NewHumanAdmissionParticipant(startup, primary, bundle)
		require.NoError(t, err)
		objects, err := kanamepg.NewResourceObjectParticipant(startup, primary, bundle)
		require.NoError(t, err)
		reconciler, err := objects.NewObjectReconciler(logger)
		require.NoError(t, err)
		require.NoError(t, svcs.bindingReconciler.WithObjectReconciler(reconciler))
		svcs.userInvite.WithInviteDecisions(invites)
		svcs.userHandler.WithIdentityLifecycleWriter(admission)
	}
	svcs.wireMembershipAccess(primary, ops, profile, roles, seat, bundle)
	conn := membershipStartupConnection(t, startup, runtime, svcs, ops, svcs.accountDecisions, pin, logger, reader)
	return membershipInviteLifecycleFixture{
		primary: owner, conn: conn,
		callerA: membershipProfileBearer(t.Context(), tokenA), callerB: membershipProfileBearer(t.Context(), tokenB),
		accountA: accountA, accountB: accountB, actorA: actorA, actorB: actorB,
	}
}

func testMembershipInviteLifecycle(t *testing.T, full bool) {
	t.Helper()
	f := newMembershipInviteLifecycleFixture(t, full)
	memberships := iamv1.NewMembershipServiceClient(f.conn)
	users := iamv1.NewUserServiceClient(f.conn)
	receipts := operationpb.NewOperationServiceClient(f.conn)
	email := ids.NewID("inv") + "@example.test"

	invite := func(caller context.Context, account, actor string) *iamv1.Membership {
		t.Helper()
		op, err := memberships.Create(caller, &iamv1.CreateMembershipRequest{AccountId: account, Email: email})
		require.NoError(t, err)
		result := new(iamv1.Membership)
		awaitMembershipInviteResult(t, caller, f.primary, receipts, op, result)
		require.NotEmpty(t, result.GetId())
		require.NotEmpty(t, result.GetUserId())
		require.Equal(t, account, result.GetAccountId())
		require.Equal(t, actor, result.GetInvitedBy())
		require.Equal(t, iamv1.Membership_PENDING, result.GetState())
		return result
	}
	inA := invite(f.callerA, f.accountA, f.actorA)
	userID := inA.GetUserId()
	deadline := func() time.Time {
		t.Helper()
		var expires time.Time
		require.NoError(t, f.primary.QueryRow(t.Context(), `SELECT invite_expires_at FROM kaname.users
WHERE id=$1 AND email=$2 AND invite_status='PENDING'`, userID, email).Scan(&expires))
		return expires
	}
	initialDeadline := deadline()
	requireMembershipInviteMail(t, f, userID, email, 1, 0)
	inB := invite(f.callerB, f.accountB, f.actorB)
	require.Equal(t, userID, inB.GetUserId())
	require.NotEqual(t, inA.GetId(), inB.GetId())
	require.True(t, initialDeadline.Equal(deadline()), "adding B uses the existing invitation window")
	requireMembershipInviteMail(t, f, userID, email, 1, 1)

	getB := &iamv1.GetMembershipRequest{AccountId: f.accountB, MembershipId: inB.GetId()}
	beforeB, err := memberships.Get(f.callerB, getB)
	require.NoError(t, err)
	require.Equal(t, inB.GetId(), beforeB.GetId())
	require.Equal(t, iamv1.Membership_PENDING, beforeB.GetState())

	resend := func(caller context.Context, account string) *iamv1.User {
		t.Helper()
		op, err := users.ResendInvite(caller, &iamv1.ResendInviteRequest{AccountId: account, UserId: userID})
		require.NoError(t, err)
		result := new(iamv1.User)
		awaitMembershipInviteResult(t, caller, f.primary, receipts, op, result)
		require.Equal(t, userID, result.GetId())
		require.Equal(t, email, result.GetEmail())
		require.Equal(t, iamv1.User_PENDING, result.GetInviteStatus())
		require.True(t, initialDeadline.Equal(deadline()), "resending preserves the invitation window")
		return result
	}
	resendA := resend(f.callerA, f.accountA)
	requireMembershipInviteMail(t, f, userID, email, 2, 1)
	removeA := &iamv1.RemoveUserFromAccountRequest{AccountId: f.accountA, UserId: userID}
	for _, repeat := range []bool{false, true} {
		op, err := users.RemoveFromAccount(f.callerA, removeA)
		require.NoError(t, err, "repeat=%t", repeat)
		awaitMembershipInviteResult(t, f.callerA, f.primary, receipts, op, &emptypb.Empty{})
		requireMembershipInviteRemoval(t, f, userID)
		afterB, err := memberships.Get(f.callerB, getB)
		require.NoError(t, err)
		require.True(t, proto.Equal(beforeB, afterB), "B's membership survives the removal and its no-op repeat")
		require.True(t, initialDeadline.Equal(deadline()), "B keeps the pending invitation live")
		requireMembershipInviteMail(t, f, userID, email, 2, 1)
	}

	_, err = users.ResendInvite(f.callerA, &iamv1.ResendInviteRequest{AccountId: f.accountA, UserId: userID})
	require.Equal(t, codes.NotFound, status.Code(err))
	requireMembershipInviteMail(t, f, userID, email, 2, 1)
	resendB := resend(f.callerB, f.accountB)
	require.True(t, proto.Equal(resendA, resendB))
	requireMembershipInviteMail(t, f, userID, email, 2, 2)
	capped := resend(f.callerB, f.accountB)
	require.True(t, proto.Equal(resendB, capped), "the address-wide mail limit preserves the successful response")
	requireMembershipInviteMail(t, f, userID, email, 2, 2)

	last, err := users.RemoveFromAccount(f.callerB, &iamv1.RemoveUserFromAccountRequest{AccountId: f.accountB, UserId: userID})
	require.NoError(t, err)
	awaitMembershipInviteResult(t, f.callerB, f.primary, receipts, last, &emptypb.Empty{})
	var expired bool
	require.NoError(t, f.primary.QueryRow(t.Context(), `SELECT invite_expires_at <= clock_timestamp()
FROM kaname.users WHERE id=$1 AND invite_status='PENDING'
AND NOT EXISTS (SELECT FROM kaname.memberships WHERE user_id=$1)`, userID).Scan(&expired))
	require.True(t, expired, "removing the final pair expires the unredeemed invitation")
	requireMembershipInviteMail(t, f, userID, email, 2, 2)
}

func awaitMembershipInviteResult(t *testing.T, caller context.Context, primary *pgxpool.Pool,
	client operationpb.OperationServiceClient, admitted *operationpb.Operation, result proto.Message,
) {
	t.Helper()
	require.NotEmpty(t, admitted.GetId())
	req := &operationpb.GetOperationRequest{OperationId: admitted.GetId()}
	ctx, cancel := context.WithTimeout(caller, 20*time.Second)
	defer cancel()
	var receipt *operationpb.Operation
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		var err error
		receipt, err = client.Get(ctx, req)
		require.NoError(c, err)
		require.True(c, receipt.GetDone())
	}, 20*time.Second, 20*time.Millisecond)
	require.Equal(t, req.GetOperationId(), receipt.GetId())
	// Account-anchored operations expose a minimal public receipt. The worker's
	// typed result is verified against the same operation on primary.
	stored, err := operations.NewRepo(primary, "kaname").Get(t.Context(), receipt.GetId())
	require.NoError(t, err)
	require.True(t, stored.Done)
	require.Nil(t, stored.Error, "operation %s failed: %v", receipt.GetId(), stored.Error)
	require.Nil(t, receipt.GetError())
	require.NotNil(t, receipt.GetResponse())
	require.NoError(t, receipt.GetResponse().UnmarshalTo(&emptypb.Empty{}))
	require.NotNil(t, stored.Response)
	require.NoError(t, stored.Response.UnmarshalTo(result))
}

func requireMembershipInviteMail(t *testing.T, f membershipInviteLifecycleFixture, userID, email string, wantA, wantB int) {
	t.Helper()
	var inA, inB, count int
	var addressMatches bool
	require.NoError(t, f.primary.QueryRow(t.Context(), `SELECT count(*) FILTER (WHERE payload->>'account_id'=$2),
 count(*) FILTER (WHERE payload->>'account_id'=$3), count(*),
 coalesce(bool_and(payload->>'to' IS NOT DISTINCT FROM $4), true)
FROM kaname.invite_mail_outbox WHERE event_type='mail.invite.send' AND payload->>'user_id'=$1`,
		userID, f.accountA, f.accountB, email).Scan(&inA, &inB, &count, &addressMatches))
	require.Equal(t, wantA, inA)
	require.Equal(t, wantB, inB)
	require.Equal(t, wantA+wantB, count)
	require.True(t, addressMatches)
}

func requireMembershipInviteRemoval(t *testing.T, f membershipInviteLifecycleFixture, userID string) {
	t.Helper()
	var inA, audits, deletes int
	require.NoError(t, f.primary.QueryRow(t.Context(), `SELECT
 (SELECT count(*) FROM kaname.memberships WHERE user_id=$1 AND account_id=$2),
 (SELECT count(*) FROM kaname.audit_outbox WHERE event_type='iam.user.removed_from_account'
 AND event_payload->>'resource_id'=$1 AND event_payload->>'account_id'=$2),
 (SELECT count(*) FROM kaname.fga_outbox WHERE event_type='fga.tuple.delete'
 AND payload->>'user'='account:'||$2 AND `+fga_outbox.RelationPredicate("payload", "'account'")+`
 AND payload->>'object'='iam_user:'||$1)`, userID, f.accountA).Scan(&inA, &audits, &deletes))
	require.Zero(t, inA)
	require.Equal(t, 1, audits)
	require.Equal(t, 1, deletes)
}
