// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/humansession"
	userapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/user"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/config"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/callerorigin"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/service"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/stretchr/testify/require"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/anypb"
)

func TestResetSecondFactorStartupSignedAdmission(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	for _, mode := range []string{"prepared", "active", "static-full", "published-full"} {
		t.Run(mode, func(t *testing.T) {
			ctx, owner, _, logger := bootRolesOnLiveBase(t)
			t.Setenv(catalogSnapshotRefreshKnob, "30000")
			actor, _ := fullStartupSeedPerson(t, ctx, owner, "reset actor")
			expiredActor, _ := fullStartupSeedPerson(t, ctx, owner, "expired reset actor")
			target, account := fullStartupSeedPerson(t, ctx, owner, "reset target")
			seed, err := owner.Begin(ctx)
			require.NoError(t, err)
			defer func() { _ = seed.Rollback(ctx) }()
			grants := kanamepg.NewClusterAdminGrantWriter(owner)
			for _, subject := range []string{actor, expiredActor} {
				_, created, err := grants.Grant(ctx, seed, domain.GrantSubjectTypeUser, domain.SubjectID(subject), actor)
				require.NoError(t, err)
				require.True(t, created)
			}
			require.NoError(t, kanamepg.NewFGAOutboxEmitter().EmitWriteTx(ctx, seed, []service.RelationTuple{
				{User: "user:" + actor, Relation: "system_admin", Object: "cluster:" + domain.ClusterSingletonID},
				{User: "user:" + expiredActor, Relation: "system_admin", Object: "cluster:" + domain.ClusterSingletonID},
			}))
			// Preserve a projected admin fact for an already expired grant before activating the guard.
			expired, err := seed.Exec(ctx, `UPDATE ONLY kaname.cluster_admin_grants
				SET granted_at=clock_timestamp()-interval '2 hours', granted_until=clock_timestamp()-interval '1 hour'
				WHERE cluster_id=$1 AND subject_type='user' AND subject_id=$2`, domain.ClusterSingletonID, expiredActor)
			require.NoError(t, err)
			require.EqualValues(t, 1, expired.RowsAffected())
			require.NoError(t, seed.Commit(ctx))
			seedFactors := func() {
				t.Helper()
				verifier, err := domain.NewLoginVerifier("startup fixture")
				require.NoError(t, err)
				methods := kanamepg.NewLoginMethodRepo(owner)
				for _, kind := range []domain.LoginMethodKind{domain.LoginMethodTOTP, domain.LoginMethodLookupSecret} {
					_, err := methods.Create(ctx, domain.LoginMethod{
						UserID: domain.UserID(target), Kind: kind, State: domain.LoginMethodStateActive, Verifier: verifier,
					})
					require.NoError(t, err)
				}
			}
			seedFactors()

			model, bundle := fullStartupTestBundle(t, ctx, owner)
			privileged := kanamepg.New(owner, nil)
			full := mode == "static-full" || mode == "published-full"
			const stagedInstall = `SELECT kaname.authority_reset_second_factor_staged_install_v1($1::regrole,$2::regrole,$3)`
			const fullInstall = `SELECT kaname.authority_reset_second_factor_full_install_v1($1::regrole,$2::regrole,$3)`
			install := stagedInstall
			var revision int64
			var digest string
			switch mode {
			case "prepared", "active":
				require.NoError(t, privileged.StageAuthorityBundle(ctx, bundle))
				if mode == "active" {
					require.NoError(t, privileged.ActivateAuthorityBundle(ctx, bundle))
				}
			case "static-full":
				install = fullInstall
				require.NoError(t, privileged.StageFullAuthorityBundle(ctx, bundle))
				require.NoError(t, privileged.ActivateFullAuthorityBundle(ctx, bundle))
			case "published-full":
				install = fullInstall
				publication, err := privileged.BootstrapCatalogPublication(ctx, bundle, nil)
				require.NoError(t, err)
				revision, digest = publication.Revision, publication.Digest
			}

			runtime := fullStartupRuntimePool(t, ctx, owner)
			runtimeName := runtime.Config().ConnConfig.User
			primary := kanamepg.New(runtime, nil)
			seatName, password := fullStartupRestrictedLogin(t, ctx, owner)
			_, err = owner.Exec(ctx, `SELECT kaname.authority_role_actor_login_configure_v1($1::regrole,$2::regrole)`, runtimeName, seatName)
			require.NoError(t, err)
			cfg := fullStartupCompositionConfig(t)
			cfg.Repository.Postgres.ReplicaBudget = 1
			cfg.AuthorityProtocol = config.AuthorityProtocolConfig{Participation: "participant", FullSemantics: full}
			const passwordEnv = "KANAME_TEST_RESET_STARTUP_ROLE_PASSWORD"
			t.Setenv(passwordEnv, password)
			cfg.Repository.Postgres.RoleWriter = config.RoleWriterConfig{User: seatName, PasswordFromEnv: passwordEnv, MaxConns: 2}
			startup, profile, err := prepareFullStartup(ctx, cfg, runtime, logger)
			require.NoError(t, err)
			seat, roles, err := prepareRolePolicyPool(startup, cfg, runtime, profile)
			require.NoError(t, err)
			t.Cleanup(seat.Close)
			var staged *granteffect.Bundle
			if !full {
				staged, err = loadGroupParticipationBundle(startup, cfg.AuthorityProtocol, primary, model)
				require.NoError(t, err)
			}

			ops := &resetStartupOperationRepo{Repo: shared.NewTerminalRefusalRepo(operations.NewRepo(runtime, "kaname")),
				claims: make(chan string, 1), resume: make(chan struct{}, 1)}
			svcs := &services{userHandler: userapp.NewHandler(userapp.NewGetUserUseCase(primary), nil, nil, nil, nil, nil, nil)}
			svcs.wireResetSecondFactor(primary, ops, profile, roles, seat, staged)
			request := &iamv1.ResetSecondFactorRequest{UserId: target}
			presented := func(user string, acr string) context.Context {
				caller := operations.WithPrincipal(ctx, operations.Principal{Type: "user", ID: user})
				return callerorigin.WithAssurance(callerorigin.With(caller, callerorigin.PresentedCredential), acr)
			}
			pin := func(caller context.Context) context.Context {
				t.Helper()
				if mode == "published-full" {
					pinned, err := profile.publication.store.Pin(caller)
					require.NoError(t, err)
					return pinned
				}
				return caller
			}
			caller := pin(presented(actor, "2"))
			unsigned := &services{userHandler: userapp.NewHandler(userapp.NewGetUserUseCase(primary), nil, nil, nil, nil, nil, nil)}
			unsigned.wireResetSecondFactor(primary, ops, nil, nil, nil, nil)
			op, err := unsigned.userHandler.ResetSecondFactor(caller, request)
			require.Nil(t, op)
			require.Equal(t, codes.Unavailable, status.Code(err))

			assertRefusal := func(c context.Context, code codes.Code) *status.Status {
				t.Helper()
				op, err := svcs.userHandler.ResetSecondFactor(c, request)
				require.Nil(t, op)
				st := status.Convert(err)
				require.Equal(t, code, st.Code(), "%v", err)
				return st
			}
			assertRefusal(caller, codes.Unavailable)
			get := &iamv1.GetUserRequest{UserId: actor}
			_, err = svcs.userHandler.Get(caller, get)
			require.Equal(t, codes.NotFound, status.Code(err), "a principal marker alone cannot establish a login")
			read, headers := startupSelfRead(t, actor)
			otherVerb, err := read(metadata.NewIncomingContext(ctx, headers), get, &grpc.UnaryServerInfo{
				FullMethod: iamv1.UserService_Get_FullMethodName,
			}, func(c context.Context, req any) (any, error) {
				return svcs.userHandler.Get(pin(c), req.(*iamv1.GetUserRequest))
			})
			require.NoError(t, err)
			require.Equal(t, actor, otherVerb.(*iamv1.User).GetId())
			_, err = owner.Exec(ctx, install, runtimeName, seatName, true)
			require.NoError(t, err)
			if mode == "published-full" {
				assertRefusal(presented(actor, "2"), codes.Unavailable)
			}
			assertRefusal(pin(presented(actor, "1")), codes.PermissionDenied)
			assertRefusal(pin(presented(target, "2")), codes.PermissionDenied)
			var grantExpired, projected bool
			require.NoError(t, owner.QueryRow(ctx, `SELECT
				EXISTS(SELECT FROM ONLY kaname.cluster_admin_grants
					WHERE cluster_id=$1 AND subject_type='user' AND subject_id=$2 AND granted_until<=clock_timestamp()),
				EXISTS(SELECT FROM ONLY kaname.relation_fact
					WHERE object_type='cluster' AND object_id=$1 AND relation='system_admin' AND subject='user:' || $2
					AND condition_name='' AND condition_params='{}'::jsonb)`, domain.ClusterSingletonID, expiredActor).Scan(&grantExpired, &projected))
			require.True(t, grantExpired)
			require.True(t, projected)
			assertRefusal(pin(presented(expiredActor, "2")), codes.PermissionDenied)

			requestCtx, cancel := context.WithCancel(caller)
			defer cancel()
			pending, err := svcs.userHandler.ResetSecondFactor(requestCtx, request)
			require.NoError(t, err)
			require.False(t, pending.GetDone())
			var metadata iamv1.ResetSecondFactorMetadata
			require.NoError(t, pending.GetMetadata().UnmarshalTo(&metadata))
			require.Equal(t, target, metadata.GetUserId())
			require.Equal(t, account, metadata.GetAccountId())
			cancel()
			ops.releaseClaim(t, pending.GetId())
			done := fullStartupAwait(t, ctx, ops, pending.GetId())
			var result iamv1.User
			require.NoError(t, done.Response.UnmarshalTo(&result))
			require.Equal(t, target, result.GetId())
			var exact bool
			id := bundle.Identity()
			require.NoError(t, owner.QueryRow(ctx, `SELECT o.signed_second_factor_reset AND o.xmin=a.xmin AND o.xmin=c.xmin AND o.xmin=m.xmin
				AND o.principal_id=$3 AND o.modified_at=a.created_at AND o.modified_at=c.revoke_before AND o.modified_at=m.revoke_before
				AND CASE WHEN $4 THEN o.second_factor_reset_full_pin=jsonb_build_array($5::text,$6::text,$7::text,$8::bigint,$9::text)
				         ELSE o.second_factor_reset_full_pin IS NULL END
				AND NOT EXISTS(SELECT FROM ONLY kaname.user_login_methods WHERE user_id=$2 AND kind IN ('totp','lookup_secret'))
				FROM ONLY kaname.operations o JOIN ONLY kaname.audit_outbox a ON a.id=o.second_factor_reset_audit_id
				JOIN ONLY kaname.user_token_revocations c ON c.user_id=o.resource_id
				JOIN ONLY kaname.minted_token_revocations m ON m.subject=o.resource_id
				WHERE o.id=$1 AND o.resource_id=$2`, pending.GetId(), target, actor, full,
				id.ModelID, id.CatalogID, id.ProjectorVersion, revision, digest).Scan(&exact))
			require.True(t, exact)
			st := assertRefusal(caller, codes.FailedPrecondition)
			require.Equal(t, humansession.TextSecondFactorNotEnrolled, st.Message())
			require.Len(t, st.Details(), 1)
			detail, ok := st.Details()[0].(*errdetails.ErrorInfo)
			require.True(t, ok)
			require.Equal(t, humansession.ReasonSecondFactorNotEnrolled, detail.GetReason())

			seedFactors()
			interrupted, err := svcs.userHandler.ResetSecondFactor(caller, request)
			require.NoError(t, err)
			_, err = owner.Exec(ctx, install, runtimeName, seatName, false)
			require.NoError(t, err)
			ops.releaseClaim(t, interrupted.GetId())
			wait, stop := context.WithTimeout(ctx, 5*time.Second)
			defer stop()
			require.NoError(t, operations.Wait(wait))
			failed, err := ops.Get(ctx, interrupted.GetId())
			require.NoError(t, err)
			require.True(t, failed.Done)
			require.Nil(t, failed.Response)
			require.EqualValues(t, codes.Unavailable, failed.Error.GetCode())
			require.Zero(t, ops.genericSuccess.Load())
			assertRefusal(caller, codes.Unavailable)
			var stored, factors int
			require.NoError(t, owner.QueryRow(ctx, `SELECT
				(SELECT count(*) FROM ONLY kaname.operations WHERE resource_id=$1),
				(SELECT count(*) FROM ONLY kaname.user_login_methods WHERE user_id=$1 AND kind IN ('totp','lookup_secret'))`, target).Scan(&stored, &factors))
			require.Equal(t, 2, stored)
			require.Equal(t, 2, factors)
		})
	}
}

type resetStartupOperationRepo struct {
	operations.Repo
	claims         chan string
	resume         chan struct{}
	genericSuccess atomic.Int64
}

func (r *resetStartupOperationRepo) ClaimForExecution(ctx context.Context, id string) (bool, error) {
	select {
	case r.claims <- id:
	case <-ctx.Done():
		return false, ctx.Err()
	}
	select {
	case <-r.resume:
		return r.Repo.(interface {
			ClaimForExecution(context.Context, string) (bool, error)
		}).ClaimForExecution(ctx, id)
	case <-ctx.Done():
		return false, ctx.Err()
	}
}

func (r *resetStartupOperationRepo) MarkDone(ctx context.Context, id string, response *anypb.Any) error {
	r.genericSuccess.Add(1)
	return r.Repo.MarkDone(ctx, id, response)
}

func (r *resetStartupOperationRepo) releaseClaim(t *testing.T, id string) {
	t.Helper()
	select {
	case claimed := <-r.claims:
		r.resume <- struct{}{}
		require.Equal(t, id, claimed)
	case <-time.After(5 * time.Second):
		t.Fatal("operation worker did not claim the reset")
	}
}
