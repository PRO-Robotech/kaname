// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/config"
	kanameseed "github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/PRO-Robotech/kaname/internal/catalog"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/observability/metrics"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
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
			operator, _ := fullStartupSeedPerson(t, ctx, owner, "group-command-operator")
			adminGrant, err := owner.Begin(ctx)
			require.NoError(t, err)
			defer func() { _ = adminGrant.Rollback(ctx) }()
			_, granted, err := kanamepg.NewClusterAdminGrantWriter(owner).Grant(
				ctx, adminGrant, domain.GrantSubjectTypeUser, domain.SubjectID(operator), operator)
			require.NoError(t, err)
			require.True(t, granted)
			require.NoError(t, kanamepg.NewFGAOutboxEmitter().EmitWriteTx(ctx, adminGrant, []service.RelationTuple{
				{User: "user:" + operator, Relation: "system_admin", Object: "cluster:" + domain.ClusterSingletonID},
			}))
			require.NoError(t, adminGrant.Commit(ctx))
			_, err = owner.Exec(ctx, `INSERT INTO kaname.memberships(id,user_id,account_id,state)
                VALUES(kaname.membership_mirror_id($1,$2),$1,$2,'ACTIVE') ON CONFLICT(user_id,account_id) DO UPDATE SET state='ACTIVE'`, uid, account)
			require.NoError(t, err)
			admin := kanamepg.New(owner, nil)
			seed, err := admin.Writer(ctx)
			require.NoError(t, err)
			defer func() { _ = seed.Rollback(ctx) }()
			machine, err := seed.ServiceAccountsW().Insert(ctx, domain.ServiceAccount{
				ID: domain.ServiceAccountID(ids.NewID(domain.PrefixServiceAccount)), AccountID: domain.AccountID(account),
				Name: "startup-group-machine", CreatedBy: domain.Subject{Type: domain.SubjectTypeUser, ID: domain.SubjectID(uid)},
			})
			require.NoError(t, err)
			require.True(t, machine.Enabled)
			require.NoError(t, seed.EmitFGARelationWrite(ctx, []service.RelationTuple{
				{User: "cluster:" + domain.ClusterSingletonID, Relation: "cluster", Object: "account:" + account},
				{User: "user:" + uid, Relation: "owner", Object: "account:" + account},
				{User: "account:" + account, Relation: "account", Object: "iam_service_account:" + string(machine.ID)},
			}))
			require.NoError(t, seed.Commit(ctx))
			_, bundle := fullStartupTestBundle(t, ctx, owner)
			seedHalves, err := kanamepg.NewCatalogRepo(owner).ReadCatalogHalves(ctx)
			require.NoError(t, err)
			seedFacts, err := catalog.NewFacts(seedHalves)
			require.NoError(t, err)
			require.NoError(t, kanameseed.SyncAllSystemRoleSelectorsWithFacts(ctx, owner, seedFacts))
			census, err := kanameseed.ReseedSystemRoleVerbs(ctx, admin, owner, seedFacts, nil)
			require.NoError(t, err)
			require.True(t, census.Completed)
			adminRoleID := domain.SystemRoleID("admin")
			var projected bool
			require.NoError(t, owner.QueryRow(ctx, `SELECT EXISTS(
 SELECT FROM kaname.role_verb WHERE role_id=$1 AND object_type='iam.group' AND verb='get')
 AND NOT EXISTS(SELECT FROM kaname.role_selector_verbs_pending WHERE role_id=$1)`, adminRoleID).Scan(&projected))
			require.True(t, projected, "the built-in admin role has its group projection before activation")
			if mode == "published" {
				_, err = admin.BootstrapCatalogPublication(ctx, bundle, nil)
				require.NoError(t, err)
			} else {
				require.NoError(t, admin.StageFullAuthorityBundle(ctx, bundle))
				require.NoError(t, admin.ActivateFullAuthorityBundle(ctx, bundle))
			}
			trace := &fullStartupDiagnostic{started: time.Now()}
			ctx = context.WithValue(ctx, fullStartupDiagnosticScope{}, trace)
			t.Cleanup(func() { trace.report(t) })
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

			t.Run("service-account-admin", func(t *testing.T) {
				machineID := string(machine.ID)
				operatorCtx := operations.WithPrincipal(ctx, operations.Principal{Type: "user", ID: operator})
				binding, err := svcs.accessBindingHandler.Create(operatorCtx, &iamv1.CreateAccessBindingRequest{
					RoleId: string(adminRoleID), ScopeType: "iam.account", ScopeId: account,
					Subjects: []*iamv1.Subject{{Type: iamv1.SubjectType_SUBJECT_TYPE_SERVICE_ACCOUNT, Id: machineID}},
					Target:   &iamv1.AccessTarget{Target: &iamv1.AccessTarget_AllInScope{AllInScope: &iamv1.AccessTargetAllInScope{}}},
				})
				require.NoError(t, err)
				fullStartupAwait(t, ctx, ops, binding.GetId())
				var metadata iamv1.CreateAccessBindingMetadata
				require.NoError(t, binding.GetMetadata().UnmarshalTo(&metadata))
				require.NotEmpty(t, metadata.GetAccessBindingId())
				require.NoError(t, svcs.bindingReconciler.ReconcileBinding(ctx, domain.AccessBindingID(metadata.GetAccessBindingId())))
				asker := relverdict.NewAsker(runtime)
				subject := "service_account:" + machineID
				allowed, err := asker.Allowed(ctx, subject, "account", account, "editor", nil)
				require.NoError(t, err)
				require.True(t, allowed)
				allowed, err = asker.Allowed(ctx, subject, "cluster", domain.ClusterSingletonID, "system_admin", nil)
				require.NoError(t, err)
				require.False(t, allowed)

				principal := operations.Principal{Type: string(domain.SubjectTypeServiceAccount), ID: machineID}
				const name = "startup-machine-group"
				op, err := svcs.groupHandler.Create(operations.WithPrincipal(ctx, principal), &iamv1.CreateGroupRequest{AccountId: account, Name: name})
				require.NoError(t, err)
				done := fullStartupAwait(t, ctx, ops, op.GetId())
				require.Equal(t, principal, done.Principal)
				var group iamv1.Group
				require.NoError(t, done.Response.UnmarshalTo(&group))
				require.Equal(t, account, group.GetAccountId())
				require.Equal(t, name, group.GetName())
				var committed bool
				require.NoError(t, runtime.QueryRow(ctx, `SELECT EXISTS(
 SELECT FROM ONLY kaname.groups g
 JOIN ONLY kaname.audit_outbox a ON a.tenant_account_id=g.account_id AND a.event_type='iam.group.created'
   AND a.event_payload->>'resource_id'=g.id AND a.event_payload->>'actor'=$4 AND a.xmin=g.xmin
 JOIN ONLY kaname.resource_reconcile_outbox q ON q.object_type='iam.group' AND q.object_id=g.id AND q.xmin=g.xmin
 WHERE g.id=$1 AND g.account_id=$2 AND g.name=$3
)`, group.GetId(), account, name, machineID).Scan(&committed))
				require.True(t, committed)
			})
		})
	}
}
