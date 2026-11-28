// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"testing"

	"github.com/PRO-Robotech/corelib/operations"
	accountapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/account"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/config"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/PRO-Robotech/kaname/internal/catalog"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/observability/metrics"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestProjectCreateGen1StartupEnrolledExecutor(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	ctx, owner, _, logger := bootRolesOnLiveBase(t)
	actor, _ := fullStartupSeedPerson(t, ctx, owner, "project startup owner")
	caller := operations.WithPrincipal(ctx, operations.Principal{Type: "user", ID: actor})
	privileged := kanamepg.New(owner, nil)
	operations.Start()
	ownerOps := operations.NewRepo(owner, "kaname")
	accountOp, err := accountapp.NewCreateAccountUseCase(privileged, ownerOps).
		Execute(caller, domain.Account{Name: "project-startup-account"})
	require.NoError(t, err)
	account := new(iamv1.CreateAccountMetadata)
	require.NoError(t, fullStartupAwait(t, ctx, ownerOps, accountOp.ID).Metadata.UnmarshalTo(account))
	require.NotEmpty(t, account.GetAccountId())

	model, bundle := fullStartupTestBundle(t, ctx, owner)
	halves, err := kanamepg.NewCatalogRepo(owner).ReadCatalogHalves(ctx)
	require.NoError(t, err)
	facts, err := catalog.NewFacts(halves)
	require.NoError(t, err)
	require.NoError(t, seed.SyncAllSystemRoleSelectorsWithFacts(ctx, owner, facts))
	census, err := seed.ReseedSystemRoleVerbs(ctx, privileged, owner, facts, nil)
	require.NoError(t, err)
	require.True(t, census.Completed)
	require.NoError(t, privileged.StageAuthorityBundle(ctx, bundle))

	runtime := fullStartupRuntimePool(t, ctx, owner)
	runtimeName := runtime.Config().ConnConfig.User
	login, password := fullStartupRestrictedLogin(t, ctx, owner)
	_, err = owner.Exec(ctx, `SELECT kaname.authority_role_actor_login_configure_v1($1::regrole,$2::regrole)`, runtimeName, login)
	require.NoError(t, err)

	cfg := fullStartupCompositionConfig(t)
	cfg.Repository.Postgres.ReplicaBudget = 1
	cfg.AuthorityProtocol = config.AuthorityProtocolConfig{Participation: "participant"}
	const passwordEnv = "KANAME_TEST_PROJECT_GEN1_WRITER_PASSWORD"
	t.Setenv(passwordEnv, password)
	cfg.Repository.Postgres.RoleWriter = config.RoleWriterConfig{User: login, PasswordFromEnv: passwordEnv, MaxConns: 2}
	startup, full, err := prepareFullStartup(ctx, cfg, runtime, logger)
	require.NoError(t, err)
	require.Nil(t, full)
	seat, fullWriters, err := prepareRolePolicyPool(startup, cfg, runtime, full)
	require.NoError(t, err)
	require.Nil(t, fullWriters)
	require.NotNil(t, seat)
	t.Cleanup(seat.Close)

	primary := kanamepg.New(runtime, nil)
	staged, err := loadGroupParticipationBundle(startup, cfg.AuthorityProtocol, primary, model)
	require.NoError(t, err)
	ops := operations.NewRepo(runtime, "kaname")
	svcs := buildServices(runtime, nil, ops, primary, primary, catalog.Fixed{F: facts}, nil,
		kanamepg.NewCatalogRepo(runtime), metrics.NewRegistry(), cfg, testModuleRoster(), nil, logger, model.plans)
	require.NoError(t, svcs.wireGen1ProjectCreation(primary, seat, staged))
	objects, err := kanamepg.NewResourceObjectParticipant(startup, primary, staged)
	require.NoError(t, err)
	reconciler, err := objects.NewObjectReconciler(logger)
	require.NoError(t, err)
	require.NoError(t, svcs.bindingReconciler.WithObjectReconciler(reconciler))

	counts := func(t *testing.T) (out [2]int) {
		t.Helper()
		require.NoError(t, owner.QueryRow(ctx, `SELECT
			(SELECT count(*) FROM ONLY kaname.projects WHERE account_id=$1),
			(SELECT count(*) FROM ONLY kaname.operations WHERE account_id=$1)`, account.GetAccountId()).
			Scan(&out[0], &out[1]))
		return out
	}
	request := func(name string) *iamv1.CreateProjectRequest {
		return &iamv1.CreateProjectRequest{AccountId: account.GetAccountId(), Name: name}
	}
	refuse := func(t *testing.T, name string) {
		t.Helper()
		before := counts(t)
		op, err := svcs.projectHandler.Create(caller, request(name))
		require.Equal(t, codes.Unavailable, status.Code(err), "%v", err)
		require.Nil(t, op)
		require.Equal(t, before, counts(t))
	}

	refuse(t, "before-enrollment")
	require.NoError(t, pgx.BeginFunc(ctx, owner, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT kaname.authority_protocol_drain()`); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `SELECT kaname.authority_account_create_install_v1($1::regrole,$2::regrole)`, runtimeName, login); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `SELECT kaname.authority_project_create_gen1_install_v1($1::regrole,$2::regrole)`, runtimeName, login)
		return err
	}))

	for _, phase := range []string{"prepared", "active"} {
		t.Run(phase, func(t *testing.T) {
			if phase == "active" {
				require.NoError(t, privileged.ActivateAuthorityBundle(ctx, bundle))
			}

			before := counts(t)
			op, err := svcs.projectHandler.Create(caller, request("enrolled-"+phase))
			require.NoError(t, err)
			require.NotNil(t, op)
			result := fullStartupAwait(t, ctx, ops, op.GetId())
			project := new(iamv1.Project)
			require.NoError(t, result.Response.UnmarshalTo(project))
			require.Equal(t, "enrolled-"+phase, project.GetName())
			require.Equal(t, account.GetAccountId(), project.GetAccountId())
			require.NotEmpty(t, project.GetId())
			require.Equal(t, [2]int{before[0] + 1, before[1] + 1}, counts(t))
		})
	}

	_, err = owner.Exec(ctx, `REVOKE EXECUTE ON FUNCTION
		kaname.authority_project_create_gen1_ready_v1(oid,text) FROM `+pgx.Identifier{login}.Sanitize())
	require.NoError(t, err)
	refuse(t, "revoked-seat")

	for _, tc := range []struct {
		name string
		seat *pgxpool.Pool
	}{
		{name: "missing-seat"},
		{name: "runtime-as-seat", seat: runtime},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.NoError(t, svcs.wireGen1ProjectCreation(primary, tc.seat, staged))
			refuse(t, tc.name)
		})
	}
}
