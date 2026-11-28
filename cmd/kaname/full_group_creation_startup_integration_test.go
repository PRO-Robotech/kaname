// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"testing"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/config"
	"github.com/PRO-Robotech/kaname/internal/catalog"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/observability/metrics"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/service"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/stretchr/testify/require"
)

// The database rejects ordinary runtime inserts after enrollment. Success
// therefore exercises the production handler and the physical writer selected
// by each startup mode, including publication resolution in the worker.
func TestFullStartupGroupCreationUsesEnrolledCommand(t *testing.T) {
	for _, mode := range []string{"static", "published"} {
		t.Run(mode, func(t *testing.T) {
			cfg := fullStartupCompositionConfig(t)
			cfg.Repository.Postgres.ReplicaBudget = 1
			cfg.AuthorityProtocol = config.AuthorityProtocolConfig{Participation: "participant", FullSemantics: true}
			ctx, owner, _, logger := bootRolesOnLiveBase(t)
			uid, account := fullStartupSeedPerson(t, ctx, owner, "group-command-owner")
			_, err := owner.Exec(ctx, `INSERT INTO kaname.memberships(id,user_id,account_id,state)
                VALUES(kaname.membership_mirror_id($1,$2),$1,$2,'ACTIVE') ON CONFLICT(user_id,account_id) DO UPDATE SET state='ACTIVE'`, uid, account)
			require.NoError(t, err)
			admin := kanamepg.New(owner, nil)
			seed, err := admin.Writer(ctx)
			require.NoError(t, err)
			defer func() { _ = seed.Rollback(ctx) }()
			require.NoError(t, seed.EmitFGARelationWrite(ctx, []service.RelationTuple{
				{User: "cluster:" + domain.ClusterSingletonID, Relation: "cluster", Object: "account:" + account},
				{User: "user:" + uid, Relation: "owner", Object: "account:" + account},
			}))
			require.NoError(t, seed.Commit(ctx))
			_, bundle := fullStartupTestBundle(t, ctx, owner)
			if mode == "published" {
				_, err = admin.BootstrapCatalogPublication(ctx, bundle, nil)
				require.NoError(t, err)
			} else {
				require.NoError(t, admin.StageFullAuthorityBundle(ctx, bundle))
				require.NoError(t, admin.ActivateFullAuthorityBundle(ctx, bundle))
			}
			runtime := fullStartupRuntimePool(t, ctx, owner)
			login, password := fullStartupRestrictedLogin(t, ctx, owner)
			ordinary := runtime.Config().ConnConfig.User
			tx, err := owner.Begin(ctx)
			require.NoError(t, err)
			defer func() { _ = tx.Rollback(ctx) }()
			// configure obtains the owner drain and grants the finite role profile.
			_, err = tx.Exec(ctx, `SELECT kaname.authority_role_actor_login_configure_v1($1::regrole,$2::regrole)`, ordinary, login)
			require.NoError(t, err)
			_, err = tx.Exec(ctx, `SELECT kaname.authority_group_create_install_v1($1::regrole,$2::regrole)`, ordinary, login)
			require.NoError(t, err)
			require.NoError(t, tx.Commit(ctx))
			const env = "KANAME_TEST_GROUP_CREATION_ROLE_PASSWORD"
			t.Setenv(env, password)
			cfg.Repository.Postgres.RoleWriter = config.RoleWriterConfig{User: login, PasswordFromEnv: env, MaxConns: 2}
			ctx, profile, err := prepareFullStartup(ctx, cfg, runtime, logger)
			require.NoError(t, err)
			require.Equal(t, mode == "published", profile.publication != nil)
			pool, roles, err := prepareRolePolicyPool(ctx, cfg, runtime, profile)
			require.NoError(t, err)
			require.NotNil(t, pool)
			t.Cleanup(pool.Close)
			halves, err := kanamepg.NewCatalogRepo(runtime).ReadCatalogHalves(ctx)
			require.NoError(t, err)
			facts, err := catalog.NewFacts(halves)
			require.NoError(t, err)
			ops := operations.NewRepo(runtime, "kaname")
			operations.Start()
			svcs := buildServices(runtime, nil, ops, profile.primary, profile.primary, catalog.Fixed{F: facts}, nil,
				kanamepg.NewCatalogRepo(runtime), metrics.NewRegistry(), cfg, testModuleRoster(), nil, logger, profile.model.plans)
			var dependencies []*kanamepg.RolePolicyWriters
			if roles != nil {
				dependencies = append(dependencies, roles)
			}
			_, err = wireFullStartupServices(ctx, profile, profile.primary, svcs, runtime, dependencies...)
			require.NoError(t, err)
			who := operations.WithPrincipal(ctx, operations.Principal{Type: "user", ID: uid})
			op, err := svcs.groupHandler.Create(who, &iamv1.CreateGroupRequest{AccountId: account, Name: "startup-group-command"})
			require.NoError(t, err)
			done := fullStartupAwait(t, ctx, ops, op.GetId())
			group := new(iamv1.Group)
			require.NoError(t, done.Response.UnmarshalTo(group))
			require.Equal(t, account, group.GetAccountId())
			var audits int
			require.NoError(t, runtime.QueryRow(ctx, `SELECT count(*) FROM kaname.audit_outbox WHERE event_type='iam.group.created'
                AND tenant_account_id=$1 AND event_payload->>'resource_id'=$2 AND event_payload->>'actor'=$3`, account, group.GetId(), uid).Scan(&audits))
			require.Equal(t, 1, audits)
		})
	}
}
