// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"testing"

	roleapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/role"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/config"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
)

func TestGen1RoleMutationStartupEnrollment(t *testing.T) {
	ctx, owner, _, _ := bootRolesOnLiveBase(t)
	model, bundle := fullStartupTestBundle(t, ctx, owner)
	require.NoError(t, kanamepg.New(owner, nil).PrepareAuthorityBundle(ctx, bundle))
	primary := fullStartupRuntimePool(t, ctx, owner)
	repo := kanamepg.New(primary, nil)
	handler := roleapp.NewHandler(roleapp.NewCreateRoleUseCase(repo, nil, nil),
		roleapp.NewUpdateRoleUseCase(repo, nil, nil), nil, nil, nil)
	require.NoError(t, wireGen1RoleMutations(ctx, handler, repo, nil, nil))

	login, password := fullStartupRestrictedLogin(t, ctx, owner)
	_, err := owner.Exec(ctx, `SELECT kaname.authority_role_actor_login_configure_v1($1::regrole,$2::regrole)`,
		primary.Config().ConnConfig.User, login)
	require.NoError(t, err)
	const passwordEnv = "KANAME_TEST_ROLE_GEN1_WRITER_PASSWORD"
	t.Setenv(passwordEnv, password)
	cfg := fullStartupCompositionConfig(t)
	cfg.AuthorityProtocol = config.AuthorityProtocolConfig{Participation: "participant"}
	cfg.Repository.Postgres.RoleWriter = config.RoleWriterConfig{User: login, PasswordFromEnv: passwordEnv, MaxConns: 2}
	pool, fullWriters, err := prepareRolePolicyPool(ctx, cfg, primary, nil)
	require.NoError(t, err)
	require.NotNil(t, pool)
	t.Cleanup(pool.Close)
	require.Nil(t, fullWriters)

	install, err := owner.Begin(ctx)
	require.NoError(t, err)
	defer func() { _ = install.Rollback(ctx) }()
	_, err = install.Exec(ctx, `SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_binding_gen1_metadata_install_v1();
SELECT kaname.authority_role_gen1_install_v1()`)
	require.NoError(t, err)
	require.NoError(t, install.Commit(ctx))
	require.ErrorIs(t, wireGen1RoleMutations(ctx, handler, repo, nil, nil), kaname.ErrSemanticIdentityUnavailable)

	seat, err := prepareEnrolledBindingMetadata(ctx, repo, pool, nil, model)
	require.NoError(t, err)
	require.NoError(t, wireGen1RoleMutations(ctx, handler, repo, seat, nil))

	// The activation bit survives lost execution privileges. No worker may
	// fall back to the primary writer during a seat outage.
	_, err = owner.Exec(ctx, `REVOKE EXECUTE ON FUNCTION
kaname._authority_role_gen1_apply_v1(jsonb,jsonb,oid,text,timestamptz) FROM `+pgx.Identifier{login}.Sanitize())
	require.NoError(t, err)
	require.ErrorIs(t, wireGen1RoleMutations(ctx, handler, repo, seat, nil), kaname.ErrSemanticIdentityUnavailable)
	require.ErrorIs(t, wireGen1RoleMutations(ctx, handler, repo, nil, nil), kaname.ErrSemanticIdentityUnavailable)
}
