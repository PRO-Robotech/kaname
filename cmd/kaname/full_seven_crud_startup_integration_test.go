// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import (
	"context"
	"testing"
	"time"

	operationpb "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/operations"
	authorizeapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/authorize"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/config"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/catalog"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/observability/metrics"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
)

// Все семь public actions получают порты из production buildServices → wireFullStartupServices.
func TestFullStartupAllSevenCRUDHandlersUsePreparedProductionPorts(t *testing.T) {
	startup := prepareFullCRUDStartup(t, false, fullCRUDStartupOptions{})
	ctx, ops, svcs, runtime := startup.ctx, startup.ops, startup.services, startup.runtime
	as := startup.actorContext
	account := startup.createAccount(t)
	projectOp, err := svcs.projectHandler.Create(as(), &iamv1.CreateProjectRequest{AccountId: account.GetAccountId(), Name: "startup-seven-project"})
	require.NoError(t, err)
	fullStartupAwait(t, ctx, ops, projectOp.GetId())
	var project iamv1.CreateProjectMetadata
	require.NoError(t, projectOp.GetMetadata().UnmarshalTo(&project))
	require.NotEmpty(t, project.GetProjectId())
	sa := startup.createServiceAccount(t, account.GetAccountId())
	roleOp, err := svcs.roleHandler.Create(as(), &iamv1.CreateRoleRequest{Name: "startup_seven_role", DefinitionTier: &iamv1.DefinitionTier{TierType: "iam.account", TierId: account.GetAccountId()}, Rules: []*iamv1.Rule{{Module: "iam", Resources: []string{"account"}, Verbs: []string{"get"}}}})
	require.NoError(t, err)
	fullStartupAwait(t, ctx, ops, roleOp.GetId())
	var role iamv1.CreateRoleMetadata
	require.NoError(t, roleOp.GetMetadata().UnmarshalTo(&role))
	require.NotEmpty(t, role.GetRoleId())
	var saved int
	require.NoError(t, runtime.QueryRow(ctx, `SELECT
 (SELECT count(*) FROM kaname.accounts WHERE id=$1 AND owner_user_id=$5)+
 (SELECT count(*) FROM kaname.projects WHERE id=$2 AND account_id=$1)+
 (SELECT count(*) FROM kaname.service_accounts WHERE id=$3 AND account_id=$1)+
 (SELECT count(*) FROM kaname.roles WHERE id=$4 AND account_id=$1)`, account.GetAccountId(), project.GetProjectId(), sa.GetId(), role.GetRoleId(), startup.actor).Scan(&saved))
	require.Equal(t, 4, saved)
	roleDeleted, err := svcs.roleHandler.Delete(as(), &iamv1.DeleteRoleRequest{RoleId: role.GetRoleId()})
	require.NoError(t, err)
	fullStartupAwait(t, ctx, ops, roleDeleted.GetId())
	saDeleted, err := svcs.serviceAccountHandler.Delete(as(), &iamv1.DeleteServiceAccountRequest{ServiceAccountId: sa.GetId()})
	require.NoError(t, err)
	fullStartupAwait(t, ctx, ops, saDeleted.GetId())
	for _, id := range []string{project.GetProjectId(), account.GetDefaultProjectId()} {
		deleted, e := svcs.projectHandler.Delete(as(), &iamv1.DeleteProjectRequest{ProjectId: id})
		require.NoError(t, e)
		fullStartupAwait(t, ctx, ops, deleted.GetId())
	}
	deleted, err := svcs.accountHandler.Delete(as(), &iamv1.DeleteAccountRequest{AccountId: account.GetAccountId()})
	require.NoError(t, err)
	fullStartupAwait(t, ctx, ops, deleted.GetId())
	require.NoError(t, runtime.QueryRow(ctx, `SELECT
 (SELECT count(*) FROM kaname.accounts WHERE id=$1)+
 (SELECT count(*) FROM kaname.projects WHERE id IN ($2,$5))+
 (SELECT count(*) FROM kaname.service_accounts WHERE id=$3)+
 (SELECT count(*) FROM kaname.roles WHERE id=$4)+
 (SELECT count(*) FROM kaname.access_bindings WHERE resource_id=$1 OR role_id=$4)`, account.GetAccountId(), project.GetProjectId(), sa.GetId(), role.GetRoleId(), account.GetDefaultProjectId()).Scan(&saved))
	require.Zero(t, saved)
	// Удаления не уничтожают человека; source actor остаётся реальным.
	var person bool
	require.NoError(t, runtime.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM kaname.users WHERE id=$1)`, startup.actor).Scan(&person))
	require.True(t, person)
}

func TestPublishedFullStartupServiceAccountCreateUsesEnrolledCommand(t *testing.T) {
	t.Setenv(catalogSnapshotRefreshKnob, "30000")
	startup := prepareFullCRUDStartup(t, true, fullCRUDStartupOptions{})
	account := startup.createAccount(t)
	startup.createServiceAccount(t, account.GetAccountId())
}

func TestPublishedFullStartupProjectCreateUsesHeldGrant(t *testing.T) {
	t.Setenv(catalogSnapshotRefreshKnob, "30000")
	startup := prepareFullCRUDStartup(t, true, fullCRUDStartupOptions{})
	account := startup.createAccount(t)
	const name = "startup-published-project"
	op, err := startup.services.projectHandler.Create(startup.actorContext(), &iamv1.CreateProjectRequest{
		AccountId: account.GetAccountId(), Name: name,
	})
	require.NoError(t, err)
	fullStartupAwait(t, startup.ctx, startup.ops, op.GetId())
	metadata := new(iamv1.CreateProjectMetadata)
	require.NoError(t, op.GetMetadata().UnmarshalTo(metadata))
	require.NotEmpty(t, metadata.GetProjectId())
	var savedName string
	require.NoError(t, startup.runtime.QueryRow(startup.ctx,
		`SELECT name FROM kaname.projects WHERE id=$1 AND account_id=$2`,
		metadata.GetProjectId(), account.GetAccountId()).Scan(&savedName))
	require.Equal(t, name, savedName)
}

type fullCRUDStartupFixture struct {
	ctx      context.Context
	actor    string
	owner    *kanamepg.Repository
	runtime  *pgxpool.Pool
	ops      operations.FullRepo
	services *services
	profile  *fullStartupProfile
}

type fullCRUDStartupOptions struct {
	publicOperations bool
	seed             func(context.Context, *pgxpool.Pool, string, string)
	enroll           func(context.Context, pgx.Tx, string, string) error
}

func prepareFullCRUDStartup(t *testing.T, published bool, options fullCRUDStartupOptions) fullCRUDStartupFixture {
	t.Helper()
	cfg := fullStartupCompositionConfig(t)
	cfg.Repository.Postgres.ReplicaBudget = 1
	cfg.AuthorityProtocol = config.AuthorityProtocolConfig{Participation: "participant", FullSemantics: true}
	ctx, owner, _, logger := bootRolesOnLiveBase(t)
	actor, account := fullStartupSeedPerson(t, ctx, owner, "seven-crud-owner")
	if options.seed != nil {
		options.seed(ctx, owner, actor, account)
	}
	_, bundle := fullStartupTestBundle(t, ctx, owner)
	privileged := kanamepg.New(owner, nil)
	halves, err := kanamepg.NewCatalogRepo(owner).ReadCatalogHalves(ctx)
	require.NoError(t, err)
	facts, err := catalog.NewFacts(halves)
	require.NoError(t, err)
	// The migration queues the built-in owner's selector. The signed Create
	// consumes the exact projection of the wildcard binding from Account.Create.
	require.NoError(t, seed.SyncAllSystemRoleSelectorsWithFacts(ctx, owner, facts))
	census, err := seed.ReseedSystemRoleVerbs(ctx, privileged, owner, facts, nil)
	require.NoError(t, err)
	require.True(t, census.Completed)
	require.Positive(t, census.Reseeded)
	var pending bool
	require.NoError(t, owner.QueryRow(ctx, `SELECT EXISTS(
 SELECT FROM kaname.role_selector_verbs_pending WHERE role_id=$1)`, domain.OwnerRoleID).Scan(&pending))
	require.False(t, pending, "the account owner role must have a resolved projection")
	if published {
		_, err := privileged.BootstrapCatalogPublication(ctx, bundle, nil)
		require.NoError(t, err)
	} else {
		require.NoError(t, privileged.StageFullAuthorityBundle(ctx, bundle))
		require.NoError(t, privileged.ActivateFullAuthorityBundle(ctx, bundle))
	}
	trace := &fullStartupDiagnostic{started: time.Now()}
	ctx = context.WithValue(ctx, fullStartupDiagnosticScope{}, trace)
	t.Cleanup(func() { trace.report(t) })
	runtime := fullStartupRuntimePool(t, ctx, owner)
	ordinary := runtime.Config().ConnConfig.User
	login, password := fullStartupRestrictedLogin(t, ctx, owner)
	require.NoError(t, pgx.BeginFunc(ctx, owner, func(tx pgx.Tx) error {
		// Owner configuration takes the drain and enrolls the restricted pair.
		if _, err := tx.Exec(ctx, `SELECT kaname.authority_role_actor_login_configure_v1($1::regrole,$2::regrole)`, ordinary, login); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `SELECT kaname.authority_sa_create_install_v1($1::regrole,$2::regrole)`, ordinary, login); err != nil {
			return err
		}
		return nil
	}))
	if options.enroll != nil {
		// Additional writers take their own authority drain, which requires a fresh transaction.
		require.NoError(t, pgx.BeginFunc(ctx, owner, func(tx pgx.Tx) error {
			return options.enroll(ctx, tx, ordinary, login)
		}))
	}
	const passwordEnv = "KANAME_TEST_SEVEN_CRUD_ROLE_PASSWORD"
	t.Setenv(passwordEnv, password)
	cfg.Repository.Postgres.RoleWriter = config.RoleWriterConfig{User: login, PasswordFromEnv: passwordEnv, MaxConns: 2}

	ctx, profile, err := prepareFullStartup(ctx, cfg, runtime, logger)
	require.NoError(t, err)
	require.NotNil(t, profile)
	require.Equal(t, published, profile.publication != nil)
	active, err := profile.primary.ServiceAccountCreationActive(ctx)
	require.NoError(t, err)
	require.True(t, active)
	seat, writers, err := prepareRolePolicyPool(ctx, cfg, runtime, profile)
	require.NoError(t, err)
	require.NotNil(t, seat)
	t.Cleanup(seat.Close)
	var seatLogin string
	require.NoError(t, seat.QueryRow(ctx, `SELECT session_user::text WHERE current_user=session_user`).Scan(&seatLogin))
	require.Equal(t, login, seatLogin)
	require.NotEqual(t, ordinary, seatLogin)

	catalogRepo := kanamepg.NewCatalogRepo(runtime)
	var rows catalog.RowSource = catalogRepo
	if profile.publication != nil {
		rows = profile.publication.rows
	}
	halves, err = rows.ReadCatalogHalves(ctx)
	require.NoError(t, err)
	facts, err = catalog.NewFacts(halves)
	require.NoError(t, err)
	var ops operations.FullRepo = operations.NewRepo(runtime, "kaname")
	if options.publicOperations {
		public, err := kanamepg.NewOperationRepo(runtime, shared.NewTerminalRefusalRepo(ops))
		require.NoError(t, err)
		require.NoError(t, public.RequireOperationAccountGate(ctx))
		ops = public
	}
	operations.Start()
	svcs := buildServices(runtime, nil, ops, profile.primary, profile.primary, catalog.Fixed{F: facts}, nil,
		catalogRepo, metrics.NewRegistry(), cfg, testModuleRoster(), nil, logger, profile.model.plans)
	var dependencies []*kanamepg.RolePolicyWriters
	if writers != nil {
		dependencies = append(dependencies, writers)
	}
	_, err = wireFullStartupServices(ctx, profile, profile.primary, svcs, runtime, dependencies...)
	require.NoError(t, err)
	return fullCRUDStartupFixture{ctx: ctx, actor: actor, owner: privileged, runtime: runtime, ops: ops, services: svcs, profile: profile}
}

func (f fullCRUDStartupFixture) actorContext() context.Context {
	return operations.WithPrincipal(f.ctx, operations.Principal{Type: "user", ID: f.actor})
}

func (f fullCRUDStartupFixture) createAccount(t *testing.T) *iamv1.CreateAccountMetadata {
	t.Helper()
	created, err := f.services.accountHandler.Create(f.actorContext(), &iamv1.CreateAccountRequest{Name: "startup-seven-account"})
	require.NoError(t, err)
	fullStartupAwait(t, f.ctx, f.ops, created.GetId())
	account := new(iamv1.CreateAccountMetadata)
	require.NoError(t, created.GetMetadata().UnmarshalTo(account))
	require.NotEmpty(t, account.GetAccountId())
	require.NotEmpty(t, account.GetDefaultProjectId())
	f.requireAccountOwnerProjection(t, account.GetAccountId())
	return account
}

func (f fullCRUDStartupFixture) requireAccountOwnerProjection(t *testing.T, account string) {
	t.Helper()
	ownerRole := domain.RoleID(domain.OwnerRoleID)
	var binding, facts int
	require.NoError(t, f.runtime.QueryRow(f.ctx, `SELECT
 (SELECT count(*) FROM kaname.access_bindings b
  JOIN kaname.access_binding_subjects s ON s.binding_id=b.id
  WHERE b.resource_type='account' AND b.resource_id=$1 AND b.role_id=$2 AND b.status='ACTIVE'
   AND b.expires_at IS NULL AND b.revoked_at IS NULL AND b.target='{"allInScope":true}'::jsonb
   AND s.subject_type='user' AND s.subject_id=$3),
 (SELECT count(*) FROM kaname.relation_fact WHERE object_type='account' AND object_id=$1
  AND condition_name='' AND condition_params='{}'::jsonb
  AND ((relation='owner' AND subject='user:'||$3) OR (relation='cluster' AND subject='cluster:'||$4)))`,
		account, ownerRole, f.actor, domain.ClusterSingletonID).Scan(&binding, &facts))
	require.Equal(t, 1, binding)
	require.Equal(t, 2, facts)

	read := kaname.SemanticReadIntent{
		Actor:  domain.Subject{Type: domain.SubjectTypeUser, ID: domain.SubjectID(f.actor)},
		Roles:  []domain.RoleID{ownerRole},
		Native: []kaname.SemanticNativeQuestion{{Relation: "admin", Object: "account:" + account}},
	}
	bundle := f.profile.bundle
	w, err := f.profile.primary.PlannedSemanticAuthorityWriter(f.ctx, kaname.AuthorityFencePlan{Mode: kaname.AuthorityFenceGlobal}, bundle, read)
	require.NoError(t, err)
	defer func() { require.NoError(t, w.Rollback(context.WithoutCancel(f.ctx))) }()
	role, err := w.Roles().Get(f.ctx, ownerRole)
	require.NoError(t, err)
	want, err := bundle.Projection(role)
	require.NoError(t, err)
	require.NotEmpty(t, want.Verbs)
	got, _, err := w.(kaname.SemanticSourceReader).RoleProjectionCheckpoint(f.ctx, ownerRole)
	require.NoError(t, err, "the real Account.Create owner binding must expose an exact stored checkpoint")
	require.Equal(t, want.Checkpoint, got)
}

func (f fullCRUDStartupFixture) createServiceAccount(t *testing.T, account string) *iamv1.ServiceAccount {
	t.Helper()
	req := &iamv1.CreateServiceAccountRequest{AccountId: account, Name: "startup-seven-sa"}
	create := f.services.serviceAccountHandler.Create
	if f.profile.publication != nil {
		pin, err := authorizeapp.PublicationUnary(f.profile.publication.store)
		require.NoError(t, err)
		create = func(ctx context.Context, req *iamv1.CreateServiceAccountRequest) (*operationpb.Operation, error) {
			result, err := pin(ctx, req, &grpc.UnaryServerInfo{FullMethod: iamv1.ServiceAccountService_Create_FullMethodName},
				func(pinned context.Context, _ any) (any, error) {
					return f.services.serviceAccountHandler.Create(pinned, req)
				})
			if err != nil {
				return nil, err
			}
			return result.(*operationpb.Operation), nil
		}
	}
	op, err := create(f.actorContext(), req)
	require.NoError(t, err)
	done := fullStartupAwait(t, f.ctx, f.ops, op.GetId())
	require.Equal(t, f.actor, done.CreatedBy)
	require.Equal(t, operations.Principal{Type: "user", ID: f.actor}, done.Principal)
	var metadata iamv1.CreateServiceAccountMetadata
	require.NoError(t, op.GetMetadata().UnmarshalTo(&metadata))
	require.Equal(t, account, metadata.GetAccountId())
	require.NotEmpty(t, metadata.GetServiceAccountId())
	sa := new(iamv1.ServiceAccount)
	require.NotNil(t, done.Response)
	require.NoError(t, done.Response.UnmarshalTo(sa))
	require.Equal(t, metadata.GetServiceAccountId(), sa.GetId())
	require.Equal(t, account, sa.GetAccountId())
	require.Equal(t, req.GetName(), sa.GetName())
	require.True(t, sa.GetEnabled())
	// The enrolled guard requires the command even for empty access labels.
	var rows, audits, facts, reconcile int
	require.NoError(t, f.runtime.QueryRow(f.ctx, `SELECT
 (SELECT count(*) FROM kaname.service_accounts WHERE id=$1 AND account_id=$2 AND name=$3
   AND created_by_type='user' AND created_by_id=$4 AND enabled AND access_labels='{}'::jsonb),
 (SELECT count(*) FROM kaname.audit_outbox WHERE event_type='iam.service_account.created' AND tenant_account_id=$2
   AND event_payload->>'resource_id'=$1 AND event_payload->>'actor'=$4),
 (SELECT count(*) FROM kaname.relation_fact WHERE object_type='iam_service_account' AND object_id=$1
   AND relation='account' AND subject='account:'||$2),
 (SELECT count(*) FROM kaname.resource_reconcile_outbox WHERE object_type='iam.serviceAccount' AND object_id=$1 AND event_type='mirror.upsert')`,
		sa.GetId(), account, req.GetName(), f.actor).Scan(&rows, &audits, &facts, &reconcile))
	require.Equal(t, [4]int{1, 1, 1, 1}, [4]int{rows, audits, facts, reconcile})
	return sa
}
