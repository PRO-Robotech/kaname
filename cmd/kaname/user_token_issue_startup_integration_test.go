// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"testing"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/corelib/pgtest"
	authorizeapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/authorize"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/config"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/modulecatalog"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/migrations"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/service"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestUserTokenStartupAdmissionAndPublishedGeneration(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	for _, mode := range []string{"static", "published"} {
		t.Run(mode, func(t *testing.T) {
			ctx, owner, _, logger := bootRolesOnLiveBase(t)
			t.Setenv(catalogSnapshotRefreshKnob, "30000")
			user, _ := fullStartupSeedPerson(t, ctx, owner, "token startup issuer")
			seed, err := owner.Begin(ctx)
			require.NoError(t, err)
			defer func() { _ = seed.Rollback(context.Background()) }()
			tuples := []service.RelationTuple{{User: "user:" + user, Relation: "subject", Object: "iam_user:" + user}}
			if mode == "published" {
				_, _, err = kanamepg.NewClusterAdminGrantWriter(owner).Grant(ctx, seed, domain.GrantSubjectTypeUser, domain.SubjectID(user), user)
				require.NoError(t, err)
				tuples = append(tuples, service.RelationTuple{User: "user:" + user, Relation: "system_admin", Object: "cluster:" + domain.ClusterSingletonID})
			}
			require.NoError(t, kanamepg.NewFGAOutboxEmitter().EmitWriteTx(ctx, seed, tuples))
			require.NoError(t, seed.Commit(ctx))
			_, bundle := fullStartupTestBundle(t, ctx, owner)
			bootstrap := kanamepg.New(owner, nil)
			var revision int64
			var digest string
			if mode == "published" {
				first, err := bootstrap.BootstrapCatalogPublication(ctx, bundle, nil)
				require.NoError(t, err)
				revision, digest = first.Revision, first.Digest
			} else {
				require.NoError(t, bootstrap.StageFullAuthorityBundle(ctx, bundle))
				require.NoError(t, bootstrap.ActivateFullAuthorityBundle(ctx, bundle))
			}
			runtime := fullStartupRuntimePool(t, ctx, owner)
			primary := kanamepg.New(runtime, nil)
			cfg := fullStartupCompositionConfig(t)
			cfg.Repository.Postgres.ReplicaBudget = 1
			cfg.AuthorityProtocol = config.AuthorityProtocolConfig{Participation: "participant", FullSemantics: true}
			ops := operations.NewRepo(runtime, "kaname")
			svcs := &services{userTokensHandler: buildUserTokensHandler(runtime, ops, cfg, kanamepg.NewSharedClock(runtime), logger)}
			original := svcs.userTokensHandler
			require.NoError(t, svcs.wireUserTokenIssueAdmission(ctx, primary, nil, nil, nil, nil))
			unsigned := operations.WithPrincipal(ctx, operations.Principal{Type: "user", ID: user})
			unsignedResult, err := svcs.userTokensHandler.Issue(unsigned, &iamv1.IssueUserTokenRequest{
				UserId: user, TtlSeconds: 3600, CredentialKind: iamv1.CredentialKind_CREDENTIAL_KIND_SECRET,
			})
			require.Nil(t, unsignedResult)
			require.Equal(t, codes.Unavailable, status.Code(err))
			if mode == "static" {
				_, err = owner.Exec(ctx, `ALTER TABLE kaname.user_oauth_clients ENABLE TRIGGER authority_user_token_issue`)
				require.NoError(t, err)
				require.Error(t, svcs.wireUserTokenIssueAdmission(ctx, primary, nil, nil, nil, nil))
				_, err = owner.Exec(ctx, `ALTER TABLE kaname.user_oauth_clients DISABLE TRIGGER authority_user_token_issue`)
				require.NoError(t, err)
				require.NoError(t, svcs.wireUserTokenIssueAdmission(ctx, primary, nil, nil, nil, nil))
			}
			ctx, profile, err := prepareFullStartup(ctx, cfg, runtime, logger)
			require.NoError(t, err)
			require.NotNil(t, profile)
			call := operations.WithPrincipal(ctx, operations.Principal{Type: "user", ID: user})
			request := &iamv1.IssueUserTokenRequest{UserId: user, TtlSeconds: 3600, CredentialKind: iamv1.CredentialKind_CREDENTIAL_KIND_SECRET}
			require.NoError(t, svcs.wireUserTokenIssueAdmission(ctx, primary, profile, nil, nil, nil))
			signedBeforeEnrollment := svcs.userTokensHandler
			before, err := signedBeforeEnrollment.Issue(call, request)
			require.Nil(t, before)
			require.Equal(t, codes.Unavailable, status.Code(err))
			svcs.userTokensHandler = original
			login, password := fullStartupRestrictedLogin(t, ctx, owner)
			const configure = `SELECT kaname.authority_role_actor_login_configure_v1($1::regrole,$2::regrole)`
			_, err = owner.Exec(ctx, configure, runtime.Config().ConnConfig.User, login)
			require.NoError(t, err)
			id := bundle.Identity()
			_, err = owner.Exec(ctx, `SELECT kaname.authority_user_token_issue_install_v1($1::regrole,$2::regrole,$3,$4,$5,$6,$7)`,
				runtime.Config().ConnConfig.User, login, id.ModelID, id.CatalogID, id.ProjectorVersion, revision, digest)
			require.NoError(t, err)
			require.Error(t, svcs.wireUserTokenIssueAdmission(ctx, primary, nil, nil, nil, nil))
			require.Error(t, svcs.wireUserTokenIssueAdmission(ctx, primary, profile, nil, nil, nil))
			require.Same(t, original, svcs.userTokensHandler)
			denied, err := original.Issue(call, request)
			require.NoError(t, err)
			require.NotNil(t, denied.GetError())
			require.Nil(t, denied.GetResponse())

			const passwordEnv = "KANAME_TEST_TOKEN_STARTUP_ROLE_PASSWORD"
			t.Setenv(passwordEnv, password)
			cfg.Repository.Postgres.RoleWriter = config.RoleWriterConfig{User: login, PasswordFromEnv: passwordEnv, MaxConns: 2}
			seat, role, err := prepareRolePolicyPool(ctx, cfg, runtime, profile)
			require.NoError(t, err)
			t.Cleanup(seat.Close)
			require.NoError(t, svcs.wireUserTokenIssueAdmission(ctx, primary, profile, role, seat, nil))
			require.NotSame(t, original, svcs.userTokensHandler)
			issue := func() {
				t.Helper()
				run := func(call context.Context, _ any) (any, error) {
					op, err := svcs.userTokensHandler.Issue(call, request)
					require.NoError(t, err)
					require.True(t, op.GetDone())
					require.Nil(t, op.GetError())
					var response iamv1.IssueUserTokenResponse
					require.NoError(t, op.GetResponse().UnmarshalTo(&response))
					require.NotEmpty(t, response.GetSecret())
					return op, nil
				}
				if mode == "static" {
					_, err := run(call, request)
					require.NoError(t, err)
					return
				}
				pin, err := authorizeapp.PublicationUnary(profile.publication.store)
				require.NoError(t, err)
				_, err = pin(call, request, &grpc.UnaryServerInfo{FullMethod: iamv1.UserTokenService_Issue_FullMethodName}, run)
				require.NoError(t, err)
			}
			issue()
			expected := 1
			if mode == "published" {
				generation := profile.publication
				old, err := generation.store.Pin(call)
				require.NoError(t, err)
				plan, err := modulecatalog.PlanCatalogPublication(old, generation.writers, "erp", []byte(replicaPublicationDocument), 8192)
				require.NoError(t, err)
				_, err = modulecatalog.ApplyCatalogPublication(old, generation.writers, "erp", []byte(replicaPublicationDocument), 8192, plan.StateToken)
				require.NoError(t, err)
				next, err := bootstrap.LoadPublicationAuthorityBundle(ctx)
				require.NoError(t, err)
				require.Equal(t, revision+1, next.Revision)
				advanced, err := bootstrap.AdvanceNextCatalogPublication(ctx, next)
				require.NoError(t, err)
				require.True(t, advanced)
				require.NoError(t, generation.store.Refresh(ctx))
				rejected, err := svcs.userTokensHandler.Issue(old, request)
				require.NoError(t, err)
				require.EqualValues(t, codes.Unavailable, rejected.GetError().GetCode())
				require.Nil(t, rejected.GetResponse())
				issue()
				expected++
			}
			var credentials, events int
			require.NoError(t, owner.QueryRow(ctx, `SELECT
 (SELECT count(*) FROM kaname.user_oauth_clients WHERE user_id=$1),
 (SELECT count(*) FROM kaname.audit_outbox WHERE event_type='iam.user_token.issued' AND event_payload->>'user_id'=$1)`, user).Scan(&credentials, &events))
			require.Equal(t, expected, credentials)
			require.Equal(t, credentials, events)
		})
	}
}

// Exercise the installed and pre-delivery schemas using the migration embedded
// in the release. Authority checks run as the ordinary LOGIN.
func TestUserTokenStartupRequiresMigratedCredentialGuard(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	const (
		preDeliveryVersion      = 20261121160000
		registryDeliveryVersion = 20261130153500
	)

	// Build the historical release directly so later irreversible migrations
	// are outside the downgrade path.
	ctx := context.Background()
	dsn := pgtest.NewEmptyDB(t)
	migrationConfig, err := pgx.ParseConfig(dsn)
	require.NoError(t, err)
	db := stdlib.OpenDB(*migrationConfig)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	provider, err := goose.NewProvider(goose.DialectPostgres, db, migrations.FS, goose.WithTableName("public.goose_db_version"))
	require.NoError(t, err)
	_, err = provider.UpTo(ctx, registryDeliveryVersion)
	require.NoError(t, err)

	owner := poolOn(t, dsn)
	// This predecessor predates the operation and suspension functions.
	// Use only its own runtime grants to isolate the missing credential guard.
	username, password := fullStartupRestrictedLogin(t, ctx, owner)
	_, err = owner.Exec(ctx, "SELECT kaname.authority_protocol_grant_runtime($1::regrole)", username)
	require.NoError(t, err)
	runtime := fullStartupConnect(t, ctx, owner, username, password)
	primary := kanamepg.New(runtime, nil)
	svcs := &services{}

	// Match the two-column readiness privilege from authority-runtime-role.sql.
	login := pgx.Identifier{runtime.Config().ConnConfig.User}.Sanitize()
	_, err = owner.Exec(ctx, "GRANT SELECT (version_id,is_applied) ON public.goose_db_version TO "+login)
	require.NoError(t, err)
	var version int64
	var canReadID bool
	require.NoError(t, runtime.QueryRow(ctx, `SELECT max(version_id) FILTER (WHERE is_applied),
 has_column_privilege(current_user,'public.goose_db_version','id','SELECT') FROM public.goose_db_version`).Scan(&version, &canReadID))
	require.EqualValues(t, registryDeliveryVersion, version)
	require.False(t, canReadID)
	require.NoError(t, svcs.wireUserTokenIssueAdmission(ctx, primary, nil, nil, nil, nil))

	const prewait = "kaname.authority_user_token_issue_prewait_v1(text,text,kaname.user_oauth_clients,text,text,text,text,bigint,text)"
	_, err = owner.Exec(ctx, "GRANT EXECUTE ON FUNCTION "+prewait+" TO "+login)
	require.NoError(t, err)
	require.Error(t, svcs.wireUserTokenIssueAdmission(ctx, primary, nil, nil, nil, nil))
	_, err = provider.DownTo(ctx, preDeliveryVersion)
	require.NoError(t, err)
	var canPrepare bool
	require.NoError(t, runtime.QueryRow(ctx,
		"SELECT COALESCE(has_function_privilege(current_user,to_regprocedure($1),'EXECUTE'),false)",
		prewait).Scan(&canPrepare))
	require.False(t, canPrepare)
	require.Error(t, svcs.wireUserTokenIssueAdmission(ctx, primary, nil, nil, nil, nil))
	_, err = provider.UpTo(ctx, registryDeliveryVersion)
	require.NoError(t, err)
	require.NoError(t, svcs.wireUserTokenIssueAdmission(ctx, primary, nil, nil, nil, nil))
}
