// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/corelib/operations"
	authorizeapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/authorize"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/config"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/callerorigin"
	"github.com/PRO-Robotech/kaname/internal/catalog"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	"github.com/PRO-Robotech/kaname/internal/moduleidentity"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/service"
	"github.com/PRO-Robotech/kaname/internal/testsupport/bindingset"
	"github.com/PRO-Robotech/kaname/internal/testsupport/registrationscene"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/fieldmaskpb"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// Registry's nested parent path has its own AL-08 native test. This test covers
// the other live external label feeds through their project pointer.
func TestFullExternalAccessLabelCatalog(t *testing.T) {
	for _, mode := range []string{"static", "published"} {
		t.Run(mode, func(t *testing.T) { runFullExternalAccessLabelCatalog(t, mode == "published") })
	}
}

func runFullExternalAccessLabelCatalog(t *testing.T, published bool) {
	t.Helper()
	ctx, owner, _, logger := bootRolesOnLiveBase(t)
	scene := registrationscene.Seed(t, ctx, owner)
	moduleServices := map[string]string{"compute": "compute", "loadbalancer": "nlb", "storage": "storage", "vpc": "vpc"}
	roster, err := moduleidentity.Parse([]string{
		"kacho/kacho-compute=module-writer", "kacho/kacho-nlb=module-writer",
		"kacho/kacho-storage=module-writer", "kacho/kacho-vpc=module-writer",
	})
	require.NoError(t, err)
	moduleAccounts := make(map[string]string, len(moduleServices))
	for _, svc := range moduleServices {
		moduleAccounts[svc] = authzguard.ServiceAccountIDForService(svc)
	}
	actor := seedStartupRegistrationRoster(t, ctx, owner, scene, roster, moduleAccounts, true)
	seedExternalMetadataAdministrator(t, ctx, owner, actor)
	halves, err := kanamepg.NewCatalogRepo(owner).ReadCatalogHalves(ctx)
	require.NoError(t, err)
	resources := externalProjectLabelCatalog(t, halves.Live)
	privileged := kanamepg.New(owner, nil)
	initials := make([]kanamepg.InitialAccessLabelApply, 0, len(resources))
	for _, resource := range resources {
		declared, err := privileged.AddAccessLabelValues(ctx, kanamepg.AccessLabelDeclaration{
			Account: scene.Account, Project: scene.Project, Module: resource.Module, Resource: resource.Resource,
			Key: "team", Values: []string{"before", "after"},
		})
		require.NoError(t, err)
		initials = append(initials, kanamepg.InitialAccessLabelApply{
			Account: scene.Account, Project: scene.Project,
			DefinitionID: domain.AccessLabelDefinitionID(declared.ID), ExpectedRevision: declared.Revision,
		})
		_, err = privileged.AddAccessLabelValues(ctx, kanamepg.AccessLabelDeclaration{
			Account: scene.Account, Project: scene.Project, Module: resource.Module, Resource: resource.Resource,
			Key: "restricted", Values: []string{"yes"},
		})
		require.NoError(t, err)
	}
	_, bundle := fullStartupTestBundle(t, ctx, owner)
	selectedReader := seedExternalMetadataReader(t, ctx, owner, bundle, scene, resources)
	var issueApply func(kanamepg.InitialAccessLabelApply) (kanamepg.InitialAccessLabelApplyResult, error)
	if published {
		publication, err := privileged.BootstrapCatalogPublication(ctx, bundle, nil)
		require.NoError(t, err)
		issueApply = func(initial kanamepg.InitialAccessLabelApply) (kanamepg.InitialAccessLabelApplyResult, error) {
			return privileged.IssueInitialPublishedAccessLabelApply(ctx, initial, publication)
		}
	} else {
		require.NoError(t, privileged.StageFullAuthorityBundle(ctx, bundle))
		require.NoError(t, privileged.ActivateFullAuthorityBundle(ctx, bundle))
		issueApply = func(initial kanamepg.InitialAccessLabelApply) (kanamepg.InitialAccessLabelApplyResult, error) {
			return privileged.IssueInitialAccessLabelApply(ctx, initial, bundle)
		}
	}
	cfg := fullStartupCompositionConfig(t)
	cfg.AuthN.TrustDomainName = "kacho.cloud"
	cfg.Repository.Postgres.ReplicaBudget = 1
	cfg.AuthorityProtocol = config.AuthorityProtocolConfig{Participation: "participant", FullSemantics: true}
	ctx, runtime, profile, svcs, ops, _ := wireStartupRegistrationForRoster(t, ctx, cfg, owner, logger, roster)
	require.Equal(t, published, profile.publication != nil)
	permissions, err := seed.LoadPermissionRegistry(ctx, logger)
	require.NoError(t, err)
	var metadata resourceMetadataUpdateInstaller
	if published {
		metadata = profile.publication.writers
		refreshCtx, cancel := context.WithCancel(ctx)
		refreshDone := make(chan error, 1)
		go func() {
			refreshDone <- runPublishedAuthorization(refreshCtx, profile.publication.store, profile.publication.poll, logger)
		}()
		t.Cleanup(func() {
			cancel()
			select {
			case err := <-refreshDone:
				require.NoError(t, err)
			case <-time.After(5 * time.Second):
				t.Error("published authorization refresh worker did not stop")
			}
		})
	} else {
		metadata, err = kanamepg.NewMetadataMutationWriters(ctx, profile.primary, profile.bundle)
		require.NoError(t, err)
	}
	require.NoError(t, svcs.wireResourceMetadataUpdate(ctx, permissions, metadata, operations.NewRepo(runtime, "kaname")))

	clients := make(map[string]iamv1.InternalIAMServiceClient, len(moduleServices))
	for module, svc := range moduleServices {
		clients[module] = startupModuleRegistrationClient(t, cfg, svcs, runtime, profile, roster, "kacho-"+svc)
	}
	actorCtx := externalLabelPrincipal(ctx, "user", actor)
	readerCtx := externalLabelPrincipal(ctx, "service_account", selectedReader)
	var pin grpc.UnaryServerInterceptor
	if published {
		pin, err = authorizeapp.PublicationUnary(profile.publication.store)
		require.NoError(t, err)
	}
	call := func(ctx context.Context, method string, req any, handler grpc.UnaryHandler) (any, error) {
		if pin == nil {
			return handler(ctx, req)
		}
		return pin(ctx, req, &grpc.UnaryServerInfo{FullMethod: method}, handler)
	}
	for i, resource := range resources {
		dotted := resource.Module + "." + resource.Resource
		t.Run(dotted, func(t *testing.T) {
			grant, err := issueApply(initials[i])
			require.NoError(t, err)
			module := moduleAccounts[moduleServices[resource.Module]]
			op, err := svcs.accessBindingHandler.Create(actorCtx, &iamv1.CreateAccessBindingRequest{
				RoleId: string(grant.RoleID), ScopeType: domain.ScopeTypeProjectDotted, ScopeId: scene.Project,
				Subjects: []*iamv1.Subject{{Type: iamv1.SubjectType_SUBJECT_TYPE_SERVICE_ACCOUNT, Id: module}},
				Target:   &iamv1.AccessTarget{Target: &iamv1.AccessTarget_AllInScope{AllInScope: &iamv1.AccessTargetAllInScope{}}},
			})
			require.NoError(t, err)
			fullStartupAwait(t, ctx, ops, op.GetId())

			id := ids.NewID("rmt")
			registration := &iamv1.RegisterResourceRequest{
				Object: resource.ObjectType + ":" + id, SubjectId: "project:" + scene.Project,
				Relation: "project", ParentProjectId: scene.Project, ParentAccountId: scene.Account,
				ParentChain: scene.ProjectChain(), SourceVersion: timestamppb.Now(),
				Labels:       map[string]string{"team": "before", "display": "ordinary"},
				AccessLabels: map[string]string{"restricted": "yes"},
			}
			client := clients[resource.Module]
			reply, err := client.RegisterResource(ctx, registration)
			require.Equal(t, codes.PermissionDenied, status.Code(err), "%s", err)
			require.Nil(t, reply)
			var noPartialRegistration bool
			require.NoError(t, owner.QueryRow(ctx, `SELECT
 NOT EXISTS(SELECT FROM kaname.resource_mirror WHERE object_type=$1 AND object_id=$3)
 AND NOT EXISTS(SELECT FROM kaname.resource_registration_scope WHERE object_type=$2 AND object_id=$3)
 AND NOT EXISTS(SELECT FROM kaname.relation_fact WHERE object_type=$2 AND object_id=$3)`,
				dotted, resource.ObjectType, id).Scan(&noPartialRegistration))
			require.True(t, noPartialRegistration)
			registration.AccessLabels = map[string]string{"team": "before"}
			reply, err = client.RegisterResource(ctx, registration)
			require.NoError(t, err)
			require.NotNil(t, reply)

			get := &iamv1.GetResourceMetadataRequest{ResourceType: dotted, ResourceId: id}
			read := func(as context.Context) (*iamv1.ResourceMetadata, error) {
				response, err := call(as, iamv1.ResourceMetadataService_Get_FullMethodName, get, func(ctx context.Context, message any) (any, error) {
					return svcs.resourceMetadata.Get(ctx, message.(*iamv1.GetResourceMetadataRequest))
				})
				if err != nil {
					return nil, err
				}
				return response.(*iamv1.ResourceMetadata), nil
			}
			write := func(labels map[string]string) error {
				request := &iamv1.UpdateResourceMetadataRequest{ResourceType: dotted, ResourceId: id, Patch: &iamv1.ResourceMetadataPatch{
					UpdateMask: &fieldmaskpb.FieldMask{Paths: []string{"access_labels"}}, AccessLabels: labels,
				}}
				_, err := call(actorCtx, iamv1.ResourceMetadataService_Update_FullMethodName, request, func(ctx context.Context, message any) (any, error) {
					return svcs.resourceMetadata.Update(ctx, message.(*iamv1.UpdateResourceMetadataRequest))
				})
				return err
			}
			before, err := read(actorCtx)
			require.NoError(t, err)
			require.Equal(t, registration.Labels, before.GetLabels())
			require.Equal(t, registration.AccessLabels, before.GetAccessLabels())
			require.Eventually(t, func() bool {
				seen, err := read(readerCtx)
				return err == nil && seen.GetAccessLabels()["team"] == "before"
			}, 15*time.Second, 50*time.Millisecond, "protected selector must provide real metadata read")

			require.Equal(t, codes.PermissionDenied, status.Code(write(map[string]string{"restricted": "yes"})))
			unchanged, err := read(actorCtx)
			require.NoError(t, err)
			require.Equal(t, before.GetLabels(), unchanged.GetLabels())
			require.Equal(t, before.GetAccessLabels(), unchanged.GetAccessLabels())
			require.NoError(t, write(map[string]string{"team": "after"}))
			changed, err := read(actorCtx)
			require.NoError(t, err)
			require.Equal(t, before.GetLabels(), changed.GetLabels(), "ordinary selector remains equal to before")
			require.Equal(t, map[string]string{"team": "after"}, changed.GetAccessLabels())
			seen, err := read(readerCtx)
			require.Nil(t, seen, "stale protected read must close as soon as the writer acknowledges the update")
			require.Contains(t, []codes.Code{codes.PermissionDenied, codes.Unavailable}, status.Code(err))
			require.NoError(t, write(nil))
			cleared, err := read(actorCtx)
			require.NoError(t, err)
			require.Equal(t, before.GetLabels(), cleared.GetLabels())
			require.Empty(t, cleared.GetAccessLabels())
		})
	}
}

func externalProjectLabelCatalog(t *testing.T, rows catalog.Rows) []catalog.ResourceRow {
	t.Helper()
	var resources []catalog.ResourceRow
	counts := make(map[string]int)
	for _, resource := range rows.Resources {
		if resource.Module == "iam" || resource.Module == "registry" ||
			!domain.IsLabelSelectableType(resource.Module+"."+resource.Resource) {
			continue
		}
		require.Equal(t, []string{"project"}, resource.ParentTypes)
		require.Equal(t, []string{"project"}, resource.ParentNames)
		counts[resource.Module]++
		resources = append(resources, resource)
	}
	require.Equal(t, map[string]int{"compute": 3, "loadbalancer": 3, "storage": 3, "vpc": 8}, counts)
	return resources
}

func externalLabelPrincipal(ctx context.Context, typ, id string) context.Context {
	ctx = operations.WithPrincipal(ctx, operations.Principal{Type: typ, ID: id})
	return callerorigin.WithAssurance(callerorigin.With(ctx, callerorigin.PresentedCredential), "1")
}

func seedExternalMetadataAdministrator(t *testing.T, ctx context.Context, pool *pgxpool.Pool, actor string) {
	t.Helper()
	tx, err := pool.Begin(ctx)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	_, created, err := kanamepg.NewClusterAdminGrantWriter(pool).Grant(ctx, tx, domain.GrantSubjectTypeUser, domain.SubjectID(actor), actor)
	require.NoError(t, err)
	require.True(t, created)
	require.NoError(t, kanamepg.NewFGAOutboxEmitter().EmitWriteTx(ctx, tx, []service.RelationTuple{{
		User: "user:" + actor, Relation: "system_admin", Object: "cluster:" + domain.ClusterSingletonID,
	}}))
	require.NoError(t, tx.Commit(ctx))
}

func seedExternalMetadataReader(t *testing.T, ctx context.Context, pool *pgxpool.Pool, bundle *granteffect.Bundle,
	scene registrationscene.Scene, resources []catalog.ResourceRow) string {
	t.Helper()
	writer, err := kanamepg.New(pool, nil).Writer(ctx)
	require.NoError(t, err)
	defer func() { _ = writer.Rollback(context.WithoutCancel(ctx)) }()
	id := ids.NewID(domain.PrefixServiceAccount)
	_, err = writer.ServiceAccountsW().Insert(ctx, domain.ServiceAccount{
		ID: domain.ServiceAccountID(id), AccountID: domain.AccountID(scene.Account), Name: "startup-external-label-reader",
	})
	require.NoError(t, err)
	role := domain.Role{ID: domain.RoleID(ids.NewID(domain.PrefixRole)), ProjectID: domain.ProjectID(scene.Project), Name: "startup_external_label_reader"}
	for _, resource := range resources {
		role.Rules = append(role.Rules, domain.Rule{
			Module: resource.Module, Resources: []string{resource.Resource}, Verbs: []string{"get"},
			MatchAccessLabels: map[string]string{"team": "before"},
		})
	}
	role.Permissions, err = domain.CompileRules(role.Rules)
	require.NoError(t, err)
	projection, err := bundle.Projection(role)
	require.NoError(t, err)
	_, err = writer.RolesW().Insert(ctx, role)
	require.NoError(t, err)
	require.NoError(t, writer.RolesW().ReplaceRuleSelectors(ctx, role.ID, projection.Selectors))
	require.NoError(t, writer.RolesW().ReplaceRoleVerbs(ctx, role.ID, projection.Verbs))
	require.NoError(t, writer.RolesW().ReplaceRuleRefs(ctx, role.ID, domain.RuleRefsOf(role.Rules)))
	require.NotEmpty(t, projection.Selectors)
	subject := domain.Subject{Type: domain.SubjectTypeServiceAccount, ID: domain.SubjectID(id)}
	_, err = bindingset.Insert(ctx, writer.AccessBindingsW(), domain.AccessBinding{
		ID: domain.AccessBindingID(ids.NewID(domain.PrefixAccessBinding)), RoleID: role.ID, Scope: domain.ScopeProject,
		ResourceType: "project", ResourceID: scene.Project, Target: domain.AccessTarget{AllInScope: true},
		Subjects: []domain.Subject{subject}, SubjectType: subject.Type, SubjectID: subject.ID, Status: domain.AccessBindingStatusActive,
	})
	require.NoError(t, err)
	require.NoError(t, writer.Commit(ctx))
	return id
}
