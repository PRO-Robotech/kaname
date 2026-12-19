// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"log/slog"
	"net"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/corelib/operations"
	authorizeapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/authorize"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/config"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/catalog"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	"github.com/PRO-Robotech/kaname/internal/moduleidentity"
	"github.com/PRO-Robotech/kaname/internal/observability/metrics"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/service"
	"github.com/PRO-Robotech/kaname/internal/testsupport/bindingset"
	"github.com/PRO-Robotech/kaname/internal/testsupport/registrationscene"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func TestFullStartupProtectedRegisterResource(t *testing.T) {
	for _, mode := range []string{"static", "published"} {
		t.Run(mode, func(t *testing.T) { runFullStartupProtectedRegistration(t, mode, false) })
	}
}

// Enrolled sources can predate startup. Exercise the gRPC registration itself
// independently of a new Apply delegation through AccessBinding.Create.
func TestFullStartupProtectedRegisterResourceWithExistingApply(t *testing.T) {
	for _, mode := range []string{"static", "published"} {
		t.Run(mode, func(t *testing.T) { runFullStartupProtectedRegistration(t, mode, true) })
	}
}

func TestFullStartupRegistrationUsesDeclaredServiceForm(t *testing.T) {
	// An installation can rename the certificate account while the service in
	// the grant, the SQL certificate and both audit outcomes remains vpc.
	const account = "team-vpc-node"
	roster, err := moduleidentity.ServiceForm("team-{service}-node").ParseWithIssuers(
		[]string{"kacho/" + account + "=module-writer"}, nil)
	require.NoError(t, err)
	runProtectedRegistrationWithRoster(t, "published", true, roster, account)
}

func runFullStartupProtectedRegistration(t *testing.T, mode string, existingApply bool) {
	t.Helper()
	runProtectedRegistrationWithRoster(t, mode, existingApply, testModuleRoster(), moduleidentity.AccountPrefix+"vpc")
}

func runProtectedRegistrationWithRoster(t *testing.T, mode string, existingApply bool, roster moduleidentity.Roster, account string) {
	t.Helper()
	cfg := fullStartupCompositionConfig(t)
	cfg.AuthN.TrustDomainName = "kacho.cloud"
	cfg.Repository.Postgres.ReplicaBudget = 1
	cfg.AuthorityProtocol = config.AuthorityProtocolConfig{Participation: "participant", FullSemantics: true}
	ctx, owner, _, logger := bootRolesOnLiveBase(t)
	scene := registrationscene.Seed(t, ctx, owner)
	vpc := authzguard.ServiceAccountIDForService("vpc")
	ownerID := seedStartupRegistrationRoster(t, ctx, owner, scene, roster, map[string]string{"vpc": vpc}, true)
	privileged := kanamepg.New(owner, nil)
	declaration, err := privileged.AddAccessLabelValues(ctx, kanamepg.AccessLabelDeclaration{
		Account: scene.Account, Project: scene.Project, Module: "vpc", Resource: "network", Key: "team", Values: []string{"protected"},
	})
	require.NoError(t, err)
	initial := kanamepg.InitialAccessLabelApply{Account: scene.Account, Project: scene.Project,
		DefinitionID: domain.AccessLabelDefinitionID(declaration.ID), ExpectedRevision: declaration.Revision}
	_, bundle := fullStartupTestBundle(t, ctx, owner)
	if existingApply {
		seedStartupRegistrationApply(t, ctx, owner, bundle, scene.Project, vpc, declaration.ID)
		_, err := privileged.AddAccessLabelValues(ctx, kanamepg.AccessLabelDeclaration{
			Account: scene.Account, Project: scene.Project, Module: "vpc", Resource: "network",
			Key: "classification", Values: []string{"internal"},
		})
		require.NoError(t, err)
	}
	var issued kanamepg.InitialAccessLabelApplyResult
	if mode == "published" {
		publication, err := privileged.BootstrapCatalogPublication(ctx, bundle, nil)
		require.NoError(t, err)
		if !existingApply {
			issued, err = privileged.IssueInitialPublishedAccessLabelApply(ctx, initial, publication)
			require.NoError(t, err)
		}
	} else {
		require.NoError(t, privileged.StageFullAuthorityBundle(ctx, bundle))
		require.NoError(t, privileged.ActivateFullAuthorityBundle(ctx, bundle))
		if !existingApply {
			issued, err = privileged.IssueInitialAccessLabelApply(ctx, initial, bundle)
			require.NoError(t, err)
		}
	}
	trace := &fullStartupDiagnostic{started: time.Now()}
	ctx = context.WithValue(ctx, fullStartupDiagnosticScope{}, trace)
	t.Cleanup(func() { trace.report(t) })
	ctx, runtime, profile, svcs, ops, _ := wireStartupRegistrationForRoster(t, ctx, cfg, owner, logger, roster)
	require.Equal(t, mode == "published", profile.publication != nil)

	if !existingApply {
		// Первичный Apply получает владелец аккаунта. Его реальная выдача модулю
		// должна попасть в снимок решения RegisterResource.
		grant, err := svcs.accessBindingHandler.Create(operations.WithPrincipal(ctx, operations.Principal{Type: "user", ID: ownerID}),
			&iamv1.CreateAccessBindingRequest{RoleId: string(issued.RoleID), ScopeType: domain.ScopeTypeProjectDotted, ScopeId: scene.Project,
				Subjects: []*iamv1.Subject{{Type: iamv1.SubjectType_SUBJECT_TYPE_SERVICE_ACCOUNT, Id: vpc}},
				Target:   &iamv1.AccessTarget{Target: &iamv1.AccessTarget_AllInScope{AllInScope: &iamv1.AccessTargetAllInScope{}}}})
		require.NoError(t, err)
		fullStartupAwait(t, ctx, ops, grant.GetId())
		var exactGrant bool
		require.NoError(t, owner.QueryRow(ctx, `SELECT EXISTS(
  SELECT FROM kaname.access_bindings b JOIN kaname.access_binding_subjects s ON s.binding_id=b.id
  WHERE b.role_id=$1 AND b.resource_type='project' AND b.resource_id=$2
    AND b.status='ACTIVE' AND b.revoked_at IS NULL AND b.grant_capability_version=1
    AND s.subject_type='service_account' AND s.subject_id=$3 AND s.resource_type='project' AND s.resource_id=$2
)`, issued.RoleID, scene.Project, vpc).Scan(&exactGrant))
		require.True(t, exactGrant, "AccessBinding.Create must persist the exact Apply grant before registration")
	}

	client := startupModuleRegistrationClient(t, cfg, svcs, runtime, profile, roster, account)
	id := ids.NewID("net")
	version := time.Now().UTC().Truncate(time.Microsecond)
	req := &iamv1.RegisterResourceRequest{SubjectId: "project:" + scene.Project, Relation: "project", Object: "vpc_network:" + id,
		ParentProjectId: scene.Project, ParentAccountId: scene.Account, ParentChain: scene.ProjectChain(), SourceVersion: timestamppb.New(version),
		Labels: map[string]string{"team": "ordinary"}, AccessLabels: map[string]string{"team": "protected"}}
	if existingApply {
		t.Run("missing_apply", func(t *testing.T) {
			denied := proto.CloneOf(req)
			rejectedID := ids.NewID("net")
			denied.Object = "vpc_network:" + rejectedID
			denied.AccessLabels = map[string]string{"classification": "internal"}
			response, err := client.RegisterResource(ctx, denied)
			require.Equal(t, codes.PermissionDenied, status.Code(err), "module lacks Apply for this declared key")
			require.Nil(t, response)
			var absent bool
			require.NoError(t, owner.QueryRow(ctx, `SELECT
			 NOT EXISTS(SELECT FROM kaname.resource_mirror WHERE object_type='vpc.network' AND object_id=$1)
			 AND NOT EXISTS(SELECT FROM kaname.resource_registration_scope WHERE object_type='vpc_network' AND object_id=$1)
			 AND NOT EXISTS(SELECT FROM kaname.relation_fact WHERE object_type='vpc_network' AND object_id=$1)
			 AND NOT EXISTS(SELECT FROM kaname.resource_reconcile_outbox WHERE object_type='vpc.network' AND object_id=$1)
			 AND NOT EXISTS(SELECT FROM kaname.audit_outbox WHERE event_type='iam.resource_registration.registered'
			  AND event_payload#>>'{object,id}'=$1 AND event_payload->>'outcome'='registered')`, rejectedID).Scan(&absent))
			require.True(t, absent)
			var refusals int
			require.NoError(t, owner.QueryRow(ctx, `SELECT count(*) FROM kaname.audit_outbox
             WHERE event_type='iam.resource_registration.registered' AND event_payload#>>'{object,id}'=$1
             AND event_payload->>'outcome'='permission_denied' AND event_payload->>'module'='vpc'
             AND event_payload->>'actor'=$2`, rejectedID, "service_account:"+vpc).Scan(&refusals))
			require.Equal(t, 1, refusals)
		})
	}
	response, err := client.RegisterResource(ctx, req)
	require.NoError(t, err)
	require.NotNil(t, response)
	assertCommitted := func() {
		t.Helper()
		var exact bool
		require.NoError(t, owner.QueryRow(ctx, `SELECT m.labels='{"team":"ordinary"}'::jsonb
AND m.access_labels='{"team":"protected"}'::jsonb AND m.parent_project_id=$2 AND m.parent_account_id=$3 AND m.source_version=$4
AND EXISTS(SELECT FROM kaname.resource_registration_scope WHERE object_type='vpc_network' AND object_id=m.object_id AND project_id=$2 AND account_id=$3)
AND EXISTS(SELECT FROM kaname.relation_fact WHERE object_type='vpc_network' AND object_id=m.object_id AND relation='project' AND subject=$5 AND source_version=$4)
AND (SELECT count(*) FROM kaname.audit_outbox WHERE event_type='iam.resource_registration.registered' AND tenant_account_id=$3
 AND event_payload#>>'{object,id}'=m.object_id AND event_payload->>'outcome'='registered' AND event_payload->>'actor'=$6 AND event_payload->>'module'='vpc')=1
FROM kaname.resource_mirror m WHERE m.object_type='vpc.network' AND m.object_id=$1`,
			id, scene.Project, scene.Account, version, req.SubjectId, "service_account:"+vpc).Scan(&exact))
		require.True(t, exact)
	}
	assertCommitted()
	rejected := proto.CloneOf(req)
	updatedVersion := version.Add(time.Second)
	rejected.SourceVersion = timestamppb.New(updatedVersion)
	rejected.Labels["team"] = "replacement"
	response, err = client.RegisterResource(ctx, rejected)
	require.Error(t, err)
	require.Nil(t, response)
	assertCommitted()

	if !existingApply {
		return
	}
	t.Run("ordinary_update_and_replay", func(t *testing.T) {
		update := proto.CloneOf(req)
		update.SourceVersion = timestamppb.New(updatedVersion)
		update.Labels["team"] = "updated"
		update.AccessLabels = nil
		reply, err := client.RegisterResource(ctx, update)
		require.NoError(t, err)
		require.NotNil(t, reply)

		var labels, accessLabels map[string]string
		var storedVersion time.Time
		require.NoError(t, owner.QueryRow(ctx, `SELECT labels, access_labels, source_version
FROM kaname.resource_mirror WHERE object_type='vpc.network' AND object_id=$1`,
			id).Scan(&labels, &accessLabels, &storedVersion))
		require.Equal(t, map[string]string{"team": "updated"}, labels)
		require.Equal(t, map[string]string{"team": "protected"}, accessLabels)
		require.True(t, storedVersion.Equal(updatedVersion), "stored source version: %s", storedVersion)
		committed := ordinaryRegistrationSnapshot(t, ctx, owner, id)

		// Protobuf map fields omit both empty and nil maps on the wire.
		for _, tc := range []struct {
			name         string
			accessLabels map[string]string
		}{
			{name: "omitted_access_labels"},
			{name: "empty_access_labels", accessLabels: map[string]string{}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				for _, previous := range []*iamv1.RegisterResourceRequest{update, req} {
					replay := proto.CloneOf(previous)
					replay.AccessLabels = tc.accessLabels
					reply, err := client.RegisterResource(ctx, replay)
					require.NoError(t, err, "source version %s", replay.SourceVersion.AsTime())
					require.NotNil(t, reply)
					require.JSONEq(t, committed, ordinaryRegistrationSnapshot(t, ctx, owner, id),
						"replay at source version %s", replay.SourceVersion.AsTime())
				}
			})
		}
	})
}

func wireStartupRegistration(t *testing.T, ctx context.Context, cfg config.Config, owner *pgxpool.Pool, logger *slog.Logger) (
	context.Context, *pgxpool.Pool, *fullStartupProfile, *services, operations.Repo, *resourceStartupQueryTrace,
) {
	t.Helper()
	return wireStartupRegistrationForRoster(t, ctx, cfg, owner, logger, testModuleRoster())
}

func wireStartupRegistrationForRoster(t *testing.T, ctx context.Context, cfg config.Config, owner *pgxpool.Pool, logger *slog.Logger, roster moduleidentity.Roster) (
	context.Context, *pgxpool.Pool, *fullStartupProfile, *services, operations.Repo, *resourceStartupQueryTrace,
) {
	t.Helper()
	runtime := fullStartupRuntimePool(t, ctx, owner)
	runtime, trace := resourceStartupObservedPool(t, ctx, runtime)
	login, password := fullStartupRestrictedLogin(t, ctx, owner)
	_, err := owner.Exec(ctx, "SELECT kaname.authority_role_actor_login_configure_v1($1::regrole,$2::regrole)", runtime.Config().ConnConfig.User, login)
	require.NoError(t, err)
	const passwordEnv = "KANAME_TEST_FIRST_REGISTRATION_ROLE_PASSWORD"
	t.Setenv(passwordEnv, password)
	cfg.Repository.Postgres.RoleWriter = config.RoleWriterConfig{User: login, PasswordFromEnv: passwordEnv, MaxConns: 2}
	ctx, profile, err := prepareFullStartup(ctx, cfg, runtime, logger)
	require.NoError(t, err)
	require.NotNil(t, profile)
	pool, writers, err := prepareRolePolicyPool(ctx, cfg, runtime, profile)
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
		kanamepg.NewCatalogRepo(runtime), metrics.NewRegistry(), cfg, roster, nil, logger, profile.model.plans)
	var dependencies []*kanamepg.RolePolicyWriters
	if writers != nil {
		dependencies = append(dependencies, writers)
	}
	_, err = wireFullStartupServices(ctx, profile, profile.primary, svcs, runtime, dependencies...)
	require.NoError(t, err)
	return ctx, runtime, profile, svcs, ops, trace
}

// A pre-cutover database owner fixture installs the same role, binding and
// exact Apply projection as the registration writer integration tests.
func seedStartupRegistrationApply(t *testing.T, ctx context.Context, pool *pgxpool.Pool, bundle *granteffect.Bundle, project, module, definition string) {
	t.Helper()
	role := domain.Role{
		ID: domain.RoleID(ids.NewID(domain.PrefixRole)), ProjectID: domain.ProjectID(project), Name: "startup_registration_apply",
		Rules: domain.Rules{{Module: "iam", Resources: []string{"accessLabel"}, Verbs: []string{"apply"}, ResourceNames: []string{definition}}},
	}
	ordinary, caps, err := domain.SplitGrantCapabilityRules(role.Rules)
	require.NoError(t, err)
	require.Len(t, caps, 1)
	role.Permissions, err = domain.CompileRules(ordinary)
	require.NoError(t, err)
	projection, err := bundle.Projection(role)
	require.NoError(t, err)
	writer, err := kanamepg.New(pool, nil).Writer(ctx)
	require.NoError(t, err)
	defer func() { _ = writer.Rollback(context.WithoutCancel(ctx)) }()
	_, err = writer.RolesW().Insert(ctx, role)
	require.NoError(t, err)
	require.NoError(t, writer.RolesW().ReplaceRuleSelectors(ctx, role.ID, projection.Selectors))
	require.NoError(t, writer.RolesW().ReplaceRoleVerbs(ctx, role.ID, projection.Verbs))
	subject := domain.Subject{Type: domain.SubjectTypeServiceAccount, ID: domain.SubjectID(module)}
	binding, err := bindingset.Insert(ctx, writer.AccessBindingsW(), domain.AccessBinding{
		ID: domain.AccessBindingID(ids.NewID(domain.PrefixAccessBinding)), RoleID: role.ID, Scope: domain.ScopeProject,
		ResourceType: "project", ResourceID: project, Target: domain.AccessTarget{AllInScope: true},
		Subjects: []domain.Subject{subject}, SubjectType: subject.Type, SubjectID: subject.ID, Status: domain.AccessBindingStatusActive,
	})
	require.NoError(t, err)
	require.NoError(t, writer.Commit(ctx))

	tx, err := pool.Begin(ctx)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	tag, err := tx.Exec(ctx, `UPDATE kaname.access_bindings SET grant_capability_version=1 WHERE id=$1`, binding.ID)
	require.NoError(t, err)
	require.EqualValues(t, 1, tag.RowsAffected())
	_, err = tx.Exec(ctx, `ALTER TABLE kaname.authority_role_access_label_rule DISABLE TRIGGER authority_role_access_label_rule_closed`)
	require.NoError(t, err)
	_, err = tx.Exec(ctx, `INSERT INTO kaname.authority_role_access_label_rule(role_id,rule_fp,definition_id) VALUES($1,$2,$3::uuid)`, role.ID, caps[0].RuleFP, caps[0].DefinitionID)
	require.NoError(t, err)
	_, err = tx.Exec(ctx, `ALTER TABLE kaname.authority_role_access_label_rule ENABLE TRIGGER authority_role_access_label_rule_closed`)
	require.NoError(t, err)
	require.NoError(t, tx.Commit(ctx))
}

func seedStartupRegistrationAuthorities(t *testing.T, ctx context.Context, pool *pgxpool.Pool, scene registrationscene.Scene, vpc string, clusterAdmin bool) string {
	t.Helper()
	return seedStartupRegistrationRoster(t, ctx, pool, scene, testModuleRoster(), map[string]string{"vpc": vpc}, clusterAdmin)
}

func seedStartupRegistrationRoster(t *testing.T, ctx context.Context, pool *pgxpool.Pool, scene registrationscene.Scene, roster moduleidentity.Roster, moduleAccounts map[string]string, clusterAdmin bool) string {
	t.Helper()
	var ownerID string
	require.NoError(t, pool.QueryRow(ctx, "SELECT owner_user_id FROM kaname.accounts WHERE id=$1", scene.Account).Scan(&ownerID))
	_, err := pool.Exec(ctx, `INSERT INTO kaname.memberships(id,user_id,account_id,state)
VALUES(kaname.membership_mirror_id($1,$2),$1,$2,'ACTIVE') ON CONFLICT(user_id,account_id) DO UPDATE SET state='ACTIVE'`, ownerID, scene.Account)
	require.NoError(t, err)
	w, err := kanamepg.New(pool, nil).Writer(ctx)
	require.NoError(t, err)
	defer func() { _ = w.Rollback(ctx) }()
	var assignments []domain.RegistrationAccountWriter
	for _, module := range roster.Identities() {
		accountID, ok := moduleAccounts[module.Service]
		if !ok {
			continue
		}
		_, err = w.ServiceAccountsW().Insert(ctx, domain.ServiceAccount{
			ID: domain.ServiceAccountID(accountID), AccountID: domain.AccountID(scene.Account), Name: domain.SvcAccountName(module.Account),
		})
		require.NoError(t, err)
		assignments = append(assignments, domain.RegistrationAccountWriter{
			AssignmentID: "startup-protected-" + module.Service, AccountID: scene.Account, Module: module.Service,
		})
	}
	require.Len(t, assignments, len(moduleAccounts), "each installed writer must have a roster identity")
	project := domain.Project{ID: domain.ProjectID(scene.Project), AccountID: domain.AccountID(scene.Account)}
	account := domain.Account{ID: project.AccountID, OwnerUserID: domain.UserID(ownerID)}
	var tuples []service.RelationTuple
	for _, f := range append(project.StructuralFacts(), account.StructuralFacts()...) {
		tuples = append(tuples, service.RelationTuple{User: f.User, Relation: f.Relation, Object: f.Object})
	}
	require.NoError(t, w.EmitFGARelationWrite(ctx, tuples))
	require.NoError(t, w.Commit(ctx))
	if clusterAdmin {
		tx, err := pool.Begin(ctx)
		require.NoError(t, err)
		defer func() { _ = tx.Rollback(ctx) }()
		adminWriter := kanamepg.NewClusterAdminGrantWriter(pool)
		emitter := kanamepg.NewFGAOutboxEmitter()
		for _, assignment := range assignments {
			accountID := moduleAccounts[assignment.Module]
			_, created, err := adminWriter.Grant(ctx, tx, domain.GrantSubjectTypeServiceAccount, domain.SubjectID(accountID), ownerID)
			require.NoError(t, err)
			require.True(t, created)
			require.NoError(t, emitter.EmitWriteTx(ctx, tx, []service.RelationTuple{{
				User: "service_account:" + accountID, Relation: "system_admin", Object: "cluster:" + domain.ClusterSingletonID,
			}}))
		}
		require.NoError(t, tx.Commit(ctx))
	}
	require.NoError(t, seed.ApplyRegistrationAccountWriters(ctx, kanamepg.NewRegistrationAccountWriterStore(pool), roster,
		seed.RegistrationWriterPlan{Assignments: assignments}))
	return ownerID
}

func startupVPCRegistrationClient(t *testing.T, cfg config.Config, svcs *services, pool *pgxpool.Pool, profile *fullStartupProfile, observers ...grpc.UnaryServerInterceptor) iamv1.InternalIAMServiceClient {
	t.Helper()
	return startupModuleRegistrationClient(t, cfg, svcs, pool, profile, testModuleRoster(), "kacho-vpc", observers...)
}

func startupModuleRegistrationClient(t *testing.T, cfg config.Config, svcs *services, pool *pgxpool.Pool,
	profile *fullStartupProfile, roster moduleidentity.Roster, serviceAccount string, observers ...grpc.UnaryServerInterceptor,
) iamv1.InternalIAMServiceClient {
	t.Helper()
	serverTLS, clientTLS := secondLockTLS(t, "spiffe://kacho.cloud/ns/kacho/sa/"+serviceAccount)
	chain := identityUnary(cfg)
	if profile != nil && profile.publication != nil {
		pin, err := authorizeapp.PublicationUnary(profile.publication.store)
		require.NoError(t, err)
		chain = append(chain, pin)
	}
	chain = append(chain, authzguard.NewCallerPolicy(true, authzguard.GatewayFrontedInternalRPCs()).WithModuleRoster(roster).Unary())
	chain = append(chain, observers...)
	server := grpc.NewServer(grpc.Creds(credentials.NewTLS(serverTLS)), grpc.ChainUnaryInterceptor(chain...))
	registerInternalServices(server, svcs, pool, cfg, nil)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(server.Stop)
	conn, err := grpc.NewClient(listener.Addr().String(), grpc.WithTransportCredentials(credentials.NewTLS(clientTLS)))
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	return iamv1.NewInternalIAMServiceClient(conn)
}
