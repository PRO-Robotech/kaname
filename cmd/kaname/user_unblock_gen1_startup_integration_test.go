// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"net"
	"testing"
	"time"

	operationpb "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/corelib/operations"
	authorizeapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/authorize"
	userapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/user"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/config"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/callerorigin"
	"github.com/PRO-Robotech/kaname/internal/catalog"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/presentedcred"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/service"
	"github.com/PRO-Robotech/kaname/internal/testsupport/activewayin"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
)

func TestUserUnblockGen1StartupPublicGRPC(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	for _, phase := range []string{"prepared", "active"} {
		t.Run(phase, func(t *testing.T) { testSignedUserUnblockStartup(t, phase, false) })
	}
}

func TestUserUnblockGen1StartupOwnedHomePublicGRPC(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	testSignedUserUnblockStartup(t, "active", true)
}

func TestUserUnblockFullStartupPublicGRPC(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	for _, phase := range []string{"static-full", "published-full"} {
		t.Run(phase, func(t *testing.T) { testSignedUserUnblockStartup(t, phase, false) })
	}
}

func testSignedUserUnblockStartup(t *testing.T, phase string, ownedHome bool) {
	t.Helper()
	ctx, owner, _, logger := bootRolesOnLiveBase(t)
	actor, account := fullStartupSeedPerson(t, ctx, owner, "unblock actor")
	target, invited := seedGen1UnblockUsers(t, ctx, owner, actor, account)
	model, bundle := fullStartupTestBundle(t, ctx, owner)
	privileged := kanamepg.New(owner, nil)
	var home userapp.BootstrapResult
	if ownedHome {
		home = seedGen1UnblockOwnedHome(t, ctx, owner)
		halves, err := kanamepg.NewCatalogRepo(owner).ReadCatalogHalves(ctx)
		require.NoError(t, err)
		facts, err := catalog.NewFacts(halves)
		require.NoError(t, err)
		require.NoError(t, seed.SyncAllSystemRoleSelectorsWithFacts(ctx, owner, facts))
		census, err := seed.ReseedSystemRoleVerbs(ctx, privileged, owner, facts, nil)
		require.NoError(t, err)
		require.True(t, census.Completed)
		trace := &fullStartupDiagnostic{started: time.Now()}
		ctx = context.WithValue(ctx, fullStartupDiagnosticScope{}, trace)
		t.Cleanup(func() { trace.report(t) })
	}
	full := phase == "static-full" || phase == "published-full"
	var revision int64
	var digest string
	switch phase {
	case "static-full":
		require.NoError(t, privileged.StageFullAuthorityBundle(ctx, bundle))
		require.NoError(t, privileged.ActivateFullAuthorityBundle(ctx, bundle))
	case "published-full":
		t.Setenv(catalogSnapshotRefreshKnob, "30000")
		publication, err := privileged.BootstrapCatalogPublication(ctx, bundle, nil)
		require.NoError(t, err)
		revision, digest = publication.Revision, publication.Digest
	default:
		require.NoError(t, privileged.StageAuthorityBundle(ctx, bundle))
	}
	runtime := fullStartupRuntimePool(t, ctx, owner)
	runtimeName := runtime.Config().ConnConfig.User
	seatName, password := fullStartupRestrictedLogin(t, ctx, owner)
	_, err := owner.Exec(ctx, `SELECT kaname.authority_role_actor_login_configure_v1($1::regrole,$2::regrole)`, runtimeName, seatName)
	require.NoError(t, err)
	if !full {
		require.NoError(t, pgx.BeginFunc(ctx, owner, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, `SELECT kaname.authority_protocol_drain()`); err != nil {
				return err
			}
			_, err := tx.Exec(ctx, `SELECT kaname.authority_group_create_install_v1($1::regrole,$2::regrole)`, runtimeName, seatName)
			return err
		}))
	}
	if phase == "active" {
		require.NoError(t, privileged.ActivateAuthorityBundle(ctx, bundle))
	}

	cfg := fullStartupCompositionConfig(t)
	cfg.Repository.Postgres.ReplicaBudget = 1
	cfg.AuthorityProtocol = config.AuthorityProtocolConfig{Participation: "participant", FullSemantics: full}
	const passwordEnv = "KANAME_TEST_UNBLOCK_ROLE_PASSWORD"
	t.Setenv(passwordEnv, password)
	cfg.Repository.Postgres.RoleWriter = config.RoleWriterConfig{User: seatName, PasswordFromEnv: passwordEnv, MaxConns: 2}
	startup, profile, err := prepareFullStartup(ctx, cfg, runtime, logger)
	require.NoError(t, err)
	require.Equal(t, full, profile != nil)
	seat, roles, err := prepareRolePolicyPool(startup, cfg, runtime, profile)
	require.NoError(t, err)
	t.Cleanup(seat.Close)
	primary := kanamepg.New(runtime, nil)
	repo := shared.NewTerminalRefusalRepo(operations.NewRepo(runtime, "kaname"))
	ops := &resetStartupOperationRepo{Repo: repo,
		claims: make(chan string, 1), resume: make(chan struct{}, 1)}
	var block *userapp.BlockUserUseCase
	if ownedHome {
		admission, err := kanamepg.NewHumanAdmissionParticipant(startup, primary, bundle)
		require.NoError(t, err)
		block = userapp.NewBlockUserUseCase(primary, repo).WithIdentityLifecycleWriter(admission)
	}
	svcs := &services{userHandler: userapp.NewHandler(userapp.NewGetUserUseCase(primary), nil, nil, nil, block,
		userapp.NewUnblockUserUseCase(primary, ops), nil)}
	var publicationPin grpc.UnaryServerInterceptor
	if full {
		svcs.wireFullUserUnblock(primary, ops, profile, roles)
		if phase == "published-full" {
			require.NotNil(t, profile.publication)
			publicationPin, err = authorizeapp.PublicationUnary(profile.publication.store)
			require.NoError(t, err)
		}
	} else {
		staged, err := loadGroupParticipationBundle(startup, cfg.AuthorityProtocol, primary, model)
		require.NoError(t, err)
		svcs.wireGen1UserUnblock(primary, ops, seat, staged)
	}
	conn, headers := signedUserUnblockPublicConnection(t, svcs, repo, actor, publicationPin)
	client := iamv1.NewUserServiceClient(conn)
	operationClient := operationpb.NewOperationServiceClient(conn)
	caller := metadata.AppendToOutgoingContext(ctx, "test-verified-unblock-assurance", "2")
	request := &iamv1.UnblockUserRequest{UserId: target}

	counts := func() (out [3]int) {
		t.Helper()
		require.NoError(t, owner.QueryRow(ctx, `SELECT
					(SELECT count(*) FROM ONLY kaname.operations WHERE resource_id=$1),
					(SELECT count(*) FROM ONLY kaname.audit_outbox WHERE event_type='iam.user.unblocked' AND event_payload->>'resource_id'=$1),
					(SELECT count(*) FROM ONLY kaname.resource_journal WHERE resource_kind='iam_user' AND resource_id=$1)`, target).
			Scan(&out[0], &out[1], &out[2]))
		return out
	}
	before := counts()
	refused, err := client.Unblock(caller, request)
	require.Equal(t, codes.Unavailable, status.Code(err), "%v", err)
	require.Nil(t, refused)
	require.Equal(t, before, counts())
	get := &iamv1.GetUserRequest{UserId: actor}
	_, err = client.Get(caller, get)
	require.Equal(t, codes.NotFound, status.Code(err), "a principal marker alone cannot establish a login")
	stillServing, err := client.Get(metadata.NewOutgoingContext(ctx, headers), get)
	require.NoError(t, err)
	require.Equal(t, actor, stillServing.GetId())

	identity := bundle.Identity()
	if full {
		_, err = owner.Exec(ctx, `SELECT kaname.authority_user_unblock_full_install_v1($1::regrole,$2::regrole,$3,$4,$5,$6,$7)`,
			runtimeName, seatName, identity.ModelID, identity.CatalogID, identity.ProjectorVersion, revision, digest)
	} else {
		_, err = owner.Exec(ctx, `SELECT kaname.authority_user_unblock_gen1_effects_install_v1($1::regrole,$2::regrole,$3,$4,$5)`,
			runtimeName, seatName, identity.ModelID, identity.CatalogID, identity.ProjectorVersion)
	}
	require.NoError(t, err)
	if ownedHome {
		checkGen1UnblockOwnedHome(t, caller, owner, client, operationClient, ops, home)
		return
	}
	if publicationPin != nil {
		withoutPin := metadata.AppendToOutgoingContext(caller, "test-unblock-without-publication-pin", "1")
		refused, err := client.Unblock(withoutPin, request)
		require.Equal(t, codes.Unavailable, status.Code(err), "%v", err)
		require.Nil(t, refused)
		require.Equal(t, before, counts())
	}
	_, err = client.Unblock(ctx, request)
	require.Equal(t, codes.PermissionDenied, status.Code(err))
	weak := metadata.AppendToOutgoingContext(ctx, "test-verified-unblock-assurance", "1")
	_, err = client.Unblock(weak, request)
	require.Equal(t, codes.PermissionDenied, status.Code(err))
	details := status.Convert(err).Details()
	require.Len(t, details, 1)
	stepUp, ok := details[0].(*errdetails.PreconditionFailure)
	require.True(t, ok)
	require.Len(t, stepUp.GetViolations(), 1)
	require.Equal(t, "acr_values:2", stepUp.GetViolations()[0].GetSubject())
	_, err = client.Unblock(caller, &iamv1.UnblockUserRequest{UserId: invited})
	require.Equal(t, codes.FailedPrecondition, status.Code(err))
	_, err = client.Unblock(caller, &iamv1.UnblockUserRequest{UserId: ids.NewID(domain.PrefixUser)})
	require.Equal(t, codes.NotFound, status.Code(err))
	require.Equal(t, before, counts())

	changed, err := client.Unblock(caller, request)
	require.NoError(t, err)
	_, err = owner.Exec(ctx, `UPDATE ONLY kaname.operations SET account_id=NULL WHERE id=$1`, changed.GetId())
	require.NoError(t, err)
	ops.releaseClaim(t, changed.GetId())
	wait, stop := context.WithTimeout(ctx, 20*time.Second)
	defer stop()
	require.NoError(t, operations.Wait(wait))
	failed, err := operationClient.Get(caller, &operationpb.GetOperationRequest{OperationId: changed.GetId()})
	require.NoError(t, err)
	require.True(t, failed.GetDone())
	require.EqualValues(t, codes.Unavailable, failed.GetError().GetCode())
	require.Nil(t, failed.GetResponse())
	before[0]++
	require.Equal(t, before, counts())

	for _, blocked := range []bool{true, false} {
		requestCtx, cancel := context.WithCancel(caller)
		accepted, err := client.Unblock(requestCtx, request)
		cancel()
		require.NoError(t, err)
		require.False(t, accepted.GetDone())
		var metadata iamv1.UnblockUserMetadata
		require.NoError(t, accepted.GetMetadata().UnmarshalTo(&metadata))
		require.Equal(t, target, metadata.GetUserId())
		require.Equal(t, account, metadata.GetAccountId())
		before[0]++
		require.Equal(t, before, counts(), "only the operation may exist before execution claim")
		ops.releaseClaim(t, accepted.GetId())
		fullStartupAwait(t, ctx, ops, accepted.GetId())
		done, err := operationClient.Get(caller, &operationpb.GetOperationRequest{OperationId: accepted.GetId()})
		require.NoError(t, err)
		require.True(t, done.GetDone())
		require.Nil(t, done.GetError())
		var result iamv1.User
		require.NoError(t, done.GetResponse().UnmarshalTo(&result))
		require.Equal(t, target, result.GetId())
		require.Equal(t, iamv1.User_ACTIVE, result.GetInviteStatus())

		var exact bool
		require.NoError(t, owner.QueryRow(ctx, `SELECT
					o.xmin=a.xmin AND o.modified_at=a.created_at AND
					o.principal_type='user' AND o.principal_id=$3 AND o.created_by=$3 AND
					u.invite_status='ACTIVE' AND m.state='ACTIVE' AND
					a.event_payload->>'actor'=$3 AND a.tenant_account_id=m.account_id AND
					CASE WHEN $4 THEN u.xmin=o.xmin AND EXISTS (
					  SELECT FROM ONLY kaname.resource_journal j WHERE j.resource_kind='iam_user'
					    AND j.resource_id=$2 AND j.xmin=o.xmin) ELSE u.xmin<>o.xmin END
					FROM ONLY kaname.operations o JOIN ONLY kaname.users u ON u.id=o.resource_id
					JOIN ONLY kaname.memberships m ON m.user_id=u.id AND m.account_id=o.account_id
					JOIN ONLY kaname.audit_outbox a ON a.event_type='iam.user.unblocked' AND a.xmin=o.xmin
					WHERE o.id=$1 AND o.resource_id=$2`, accepted.GetId(), target, actor, blocked).Scan(&exact))
		require.True(t, exact, "SQL committed the operation, audit, and any business effect in one transaction")
		before[1]++
		if blocked {
			before[2]++
		}
		require.Equal(t, before, counts())
	}
	finished, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	require.NoError(t, operations.Wait(finished))
	require.Zero(t, ops.genericSuccess.Load())
}

func seedGen1UnblockOwnedHome(t *testing.T, ctx context.Context, owner *pgxpool.Pool) userapp.BootstrapResult {
	t.Helper()
	w, err := kanamepg.NewRegistrationStore(owner).Writer(ctx)
	require.NoError(t, err)
	defer func() { _ = w.Rollback(ctx) }()
	user := ids.NewID(domain.PrefixUser)
	email := domain.Email(user + "@example.test")
	home, err := userapp.BootstrapPersonalResourcesTx(ctx, w.MirrorWriter(), userapp.BootstrapInput{
		CandidateUserID: user, Email: email, ExternalID: domain.NewOwnLaneSubject(), Actor: "system", NewIdentity: true,
	})
	require.NoError(t, err)
	verifier, err := domain.NewLoginVerifier("unblock-owned-home-fixture-without-a-known-password")
	require.NoError(t, err)
	require.NoError(t, w.InsertLoginMethod(ctx, domain.LoginMethod{
		UserID: home.User.ID, Kind: domain.LoginMethodPassword, Verifier: verifier, State: domain.LoginMethodStateActive,
	}))
	verified, err := w.MarkEmailVerified(ctx, home.User.ID, email, time.Now().UTC())
	require.NoError(t, err)
	require.True(t, verified)
	require.NoError(t, w.Commit(ctx))
	return home
}

func checkGen1UnblockOwnedHome(t *testing.T, caller context.Context, owner *pgxpool.Pool,
	client iamv1.UserServiceClient, operationClient operationpb.OperationServiceClient, ops *resetStartupOperationRepo, home userapp.BootstrapResult,
) {
	t.Helper()
	target := string(home.User.ID)
	checkState := func(state domain.InviteStatus) time.Time {
		t.Helper()
		var cutoff time.Time
		require.NoError(t, owner.QueryRow(caller, `SELECT c.revoke_before
 FROM ONLY kaname.users u JOIN ONLY kaname.accounts a ON a.id=u.account_id AND a.owner_user_id=u.id
 JOIN ONLY kaname.memberships m ON m.user_id=u.id AND m.account_id=a.id AND m.state='ACTIVE'
 JOIN ONLY kaname.access_bindings b ON b.resource_id=a.id AND b.role_id=$4 AND b.resource_type='account'
   AND b.status='ACTIVE' AND b.subject_type='user' AND b.subject_id=u.id AND b.deletion_protection
 JOIN ONLY kaname.user_token_revocations c ON c.user_id=u.id AND c.reason=$6
 WHERE u.id=$1 AND a.id=$2 AND u.invite_status=$3 AND b.id=$5`,
			target, home.AccountID, state, domain.OwnerRoleID, home.OwnerBindingID, domain.RevokeReasonIdentityBlocked).Scan(&cutoff))
		require.False(t, cutoff.IsZero())
		return cutoff
	}
	blocked, err := client.Block(caller, &iamv1.BlockUserRequest{UserId: target})
	require.NoError(t, err)
	fullStartupAwait(t, caller, ops.Repo, blocked.GetId())
	cutoff := checkState(domain.InviteStatusBlocked)

	accepted, err := client.Unblock(caller, &iamv1.UnblockUserRequest{UserId: target})
	require.NoError(t, err)
	var metadata iamv1.UnblockUserMetadata
	require.NoError(t, accepted.GetMetadata().UnmarshalTo(&metadata))
	require.Equal(t, target, metadata.GetUserId())
	require.Equal(t, string(home.AccountID), metadata.GetAccountId())
	ops.releaseClaim(t, accepted.GetId())
	fullStartupAwait(t, caller, ops, accepted.GetId())
	finished, err := operationClient.Get(caller, &operationpb.GetOperationRequest{OperationId: accepted.GetId()})
	require.NoError(t, err)
	require.True(t, finished.GetDone())
	require.Nil(t, finished.GetError())
	var result iamv1.User
	require.NoError(t, finished.GetResponse().UnmarshalTo(&result))
	require.Equal(t, target, result.GetId())
	require.Equal(t, iamv1.User_ACTIVE, result.GetInviteStatus())
	require.Equal(t, cutoff, checkState(domain.InviteStatusActive))
	var committed bool
	require.NoError(t, owner.QueryRow(caller, `SELECT EXISTS(
 SELECT FROM ONLY kaname.operations o JOIN ONLY kaname.users u ON u.id=o.resource_id AND u.xmin=o.xmin
 JOIN ONLY kaname.audit_outbox a ON a.xmin=o.xmin AND a.event_type='iam.user.unblocked'
   AND a.event_payload->>'resource_id'=u.id AND a.tenant_account_id=u.account_id
 JOIN ONLY kaname.resource_journal j ON j.xmin=o.xmin AND j.resource_kind='iam_user' AND j.resource_id=u.id
 WHERE o.id=$1 AND u.id=$2 AND o.done)`, finished.GetId(), target).Scan(&committed))
	require.True(t, committed)
	require.Zero(t, ops.genericSuccess.Load())
}

func seedGen1UnblockUsers(t *testing.T, ctx context.Context, owner *pgxpool.Pool, actor, account string) (target, invited string) {
	t.Helper()
	target, invited = ids.NewID(domain.PrefixUser), ids.NewID(domain.PrefixUser)
	require.NoError(t, pgx.BeginFunc(ctx, owner, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO kaname.users(id,account_id,external_id,email,invite_status,email_verified_at)
			VALUES($1,$3,$1,$1||'@example.test','ACTIVE',clock_timestamp()),($2,$3,'',$2||'@example.test','PENDING',NULL)`,
			target, invited, account)
		if err != nil {
			return err
		}
		activewayin.Seed(t, ctx, tx)
		if _, err = tx.Exec(ctx, `UPDATE ONLY kaname.users SET invite_status='BLOCKED' WHERE id=$1`, target); err != nil {
			return err
		}
		_, granted, err := kanamepg.NewClusterAdminGrantWriter(owner).Grant(ctx, tx, domain.GrantSubjectTypeUser, domain.SubjectID(actor), actor)
		require.True(t, granted)
		if err != nil {
			return err
		}
		return kanamepg.NewFGAOutboxEmitter().EmitWriteTx(ctx, tx, []service.RelationTuple{
			{User: "user:" + actor, Relation: "system_admin", Object: "cluster:" + domain.ClusterSingletonID},
			{User: "cluster:" + domain.ClusterSingletonID, Relation: "cluster", Object: "account:" + account},
			{User: "account:" + account, Relation: "account", Object: "iam_user:" + target},
			{User: "user:" + target, Relation: "subject", Object: "iam_user:" + target},
		})
	}))
	return target, invited
}

func signedUserUnblockPublicConnection(t *testing.T, svcs *services, ops operations.Repo, actor string,
	publicationPin grpc.UnaryServerInterceptor,
) (*grpc.ClientConn, metadata.MD) {
	t.Helper()
	identity, headers := startupSelfRead(t, actor)
	credential := func(ctx context.Context, req any, info *grpc.UnaryServerInfo, next grpc.UnaryHandler) (any, error) {
		md, _ := metadata.FromIncomingContext(ctx)
		if len(md.Get(presentedcred.MetadataKey)) != 0 {
			return identity(ctx, req, info, next)
		}
		if assurance := md.Get("test-verified-unblock-assurance"); len(assurance) == 1 {
			ctx = operations.WithPrincipal(ctx, operations.Principal{Type: "user", ID: actor})
			ctx = callerorigin.WithAssurance(callerorigin.With(ctx, callerorigin.PresentedCredential), assurance[0])
		}
		return next(ctx, req)
	}
	pin := func(ctx context.Context, req any, info *grpc.UnaryServerInfo, next grpc.UnaryHandler) (any, error) {
		md, _ := metadata.FromIncomingContext(ctx)
		if publicationPin != nil && len(md.Get("test-unblock-without-publication-pin")) == 0 {
			return publicationPin(ctx, req, info, next)
		}
		return next(ctx, req)
	}
	listener := bufconn.Listen(1 << 20)
	server := grpc.NewServer(grpc.ChainUnaryInterceptor(credential, pin))
	registerPublicServices(server, svcs, ops)
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(server.Stop)
	conn, err := grpc.NewClient("passthrough:///user-unblock", grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return listener.DialContext(ctx) }))
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	return conn, headers
}
