// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"log/slog"
	"testing"

	"github.com/stretchr/testify/require"

	bindingapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding"
	groupapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/group"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/config"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
)

func TestBindingMetadataRoleWriterStartupRequiresEnrollment(t *testing.T) {
	ctx, owner, _, _ := bootRolesOnLiveBase(t)
	model, bundle := fullStartupTestBundle(t, ctx, owner)
	ownerRepo := kanamepg.New(owner, nil)
	require.NoError(t, ownerRepo.PrepareAuthorityBundle(ctx, bundle))

	primary := fullStartupRuntimePool(t, ctx, owner)
	primaryRepo := kanamepg.New(primary, nil)
	bindingHandler := bindingapp.NewHandler(bindingapp.NewCreateAccessBindingUseCase(primaryRepo, nil, nil),
		nil, nil, nil, nil, nil, nil)
	groupHandler := groupapp.NewHandler(nil, groupapp.NewUpdateGroupUseCase(primaryRepo, nil), nil, nil, nil, nil, nil, nil)
	cfg := fullStartupCompositionConfig(t)
	cfg.AuthorityProtocol = config.AuthorityProtocolConfig{Participation: "legacy"}

	seat, fullWriters, err := prepareRolePolicyPool(ctx, cfg, primary, nil)
	require.NoError(t, err)
	require.Nil(t, seat)
	require.Nil(t, fullWriters)
	writer, err := prepareEnrolledBindingMetadata(ctx, primaryRepo, seat, nil, model)
	require.NoError(t, err)
	require.Nil(t, writer)
	require.NoError(t, wireGen1BindingCreation(ctx, bindingHandler, nil))
	require.NoError(t, wireGen1GroupMetadata(ctx, groupHandler, primaryRepo, nil, nil))

	login, password := fullStartupRestrictedLogin(t, ctx, owner)
	_, err = owner.Exec(ctx, `SELECT kaname.authority_role_actor_login_configure_v1($1::regrole,$2::regrole)`, primary.Config().ConnConfig.User, login)
	require.NoError(t, err)
	const passwordEnv = "KANAME_TEST_BINDING_METADATA_ROLE_PASSWORD"
	t.Setenv(passwordEnv, password)
	cfg.Repository.Postgres.RoleWriter = config.RoleWriterConfig{User: login, PasswordFromEnv: passwordEnv, MaxConns: 2}
	seat, fullWriters, err = prepareRolePolicyPool(ctx, cfg, primary, nil)
	require.NoError(t, err)
	require.NotNil(t, seat)
	t.Cleanup(seat.Close)
	require.Nil(t, fullWriters)
	writer, err = prepareEnrolledBindingMetadata(ctx, primaryRepo, seat, nil, model)
	require.ErrorContains(t, err, "binding metadata role-writer enrollment")
	require.Nil(t, writer)

	install, err := owner.Begin(ctx)
	require.NoError(t, err)
	defer func() { _ = install.Rollback(ctx) }()
	_, err = install.Exec(ctx, `SELECT kaname.authority_protocol_drain()`)
	require.NoError(t, err)
	_, err = install.Exec(ctx, `SELECT kaname.authority_binding_gen1_metadata_install_v1()`)
	require.NoError(t, err)
	require.NoError(t, install.Commit(ctx))
	writer, err = prepareEnrolledBindingMetadata(ctx, primaryRepo, seat, nil, model)
	require.NoError(t, err)
	require.NotNil(t, writer)
	require.ErrorContains(t, wireGen1GroupMetadata(ctx, groupHandler, primaryRepo, writer, nil), "group metadata enrollment")

	groupInstall, err := owner.Begin(ctx)
	require.NoError(t, err)
	defer func() { _ = groupInstall.Rollback(ctx) }()
	_, err = groupInstall.Exec(ctx, `SELECT kaname.authority_protocol_drain()`)
	require.NoError(t, err)
	_, err = groupInstall.Exec(ctx, `SELECT kaname.authority_group_gen1_metadata_install_v1()`)
	require.NoError(t, err)
	require.NoError(t, groupInstall.Commit(ctx))

	for _, participation := range []string{"legacy", "participant"} {
		t.Run(participation, func(t *testing.T) {
			if participation == "participant" {
				require.NoError(t, ownerRepo.ActivateAuthorityBundle(ctx, bundle))
			}
			cfg.AuthorityProtocol.Participation = participation
			runCtx, profile, err := prepareFullStartup(ctx, cfg, primary, slog.Default())
			require.NoError(t, err)
			require.Nil(t, profile)
			writer, err := prepareEnrolledBindingMetadata(runCtx, primaryRepo, seat, profile, model)
			require.NoError(t, err)
			require.NotNil(t, writer)
			require.NoError(t, wireGen1BindingCreation(runCtx, bindingHandler, writer))
			require.NoError(t, wireGen1GroupMetadata(runCtx, groupHandler, primaryRepo, writer, profile))
		})
	}
}
