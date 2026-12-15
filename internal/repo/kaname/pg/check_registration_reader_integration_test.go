// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"log/slog"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/timestamppb"

	bindingapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding"
	internaliam "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/internal_iam"
	"github.com/PRO-Robotech/kaname/internal/authzcascade"
	"github.com/PRO-Robotech/kaname/internal/authzsnapshot"
	"github.com/PRO-Robotech/kaname/internal/catalog"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/moduleidentity"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/personmarks"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	"github.com/PRO-Robotech/kaname/internal/testsupport/moduleroster"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

func TestCheckRegistrationReaderRequiresLiveExactProjectGrant(t *testing.T) {
	const confirmed = iamv1.CheckRegistrationOutcome_CHECK_REGISTRATION_OUTCOME_CONFIRMED
	const mismatch = iamv1.CheckRegistrationOutcome_CHECK_REGISTRATION_OUTCOME_MISSING_OR_MISMATCH
	const network = "reader-registered-network"
	const vpcPrincipal = "kacho-vpc-registration-reader"
	const registryPrincipal = "kacho-registry-registration-reader"
	vpcID := domain.SeededServiceAccountID(vpcPrincipal)
	registryID := domain.SeededServiceAccountID(registryPrincipal)
	var ownerID, neighborID string
	roleID := domain.SystemRoleID("iam.project.view")
	f := setupResourcePublicFixtureBeforeActivation(t, 4, [2][]string{}, true, func(f resourcePublicFixture) {
		r := f.r
		seedRegistrationReaderPrincipals(t, r, roleID, vpcPrincipal, registryPrincipal)
		r.a = f.scenes[0].Account
		ownerID = bindingPublicOwner(t, r)
		neighbor := seedMetadataActualProject(t, r, "registration-reader-neighbor")
		neighborID = string(neighbor.ID)
		groupLifecycleBinding(t, r, r.a, ownerID, "registration_reader_revoke", domain.Rule{
			Module: "iam", Resources: []string{"accessBinding"}, Verbs: []string{"get", "delete"},
		})
	})
	scene := f.scenes[0]
	version := time.Unix(time.Now().Unix()-1, 123456000).UTC()
	resourcePublicRequireNoError(t, f.uc.Register(f.ctx, f.request(0, network, version)))

	r := bindingFunctionalRequestRig(t, f.r, context.WithoutCancel(f.r.ctx))
	published, err := lifecycleOwner(r).BootstrapCatalogPublication(r.ctx, r.bundle, nil)
	require.NoError(t, err)
	publication, err := kanamepg.NewCatalogRepo(r.runtime).LoadActivePublication(r.ctx)
	require.NoError(t, err)
	contract, err := kanamepg.NewPublishedFullWriterContract(r.ctx, r.repo, published)
	require.NoError(t, err)
	r.repo, err = r.repo.WithFullWriterContract(contract)
	require.NoError(t, err)
	r.bundle = published.Bundle
	ctx, err := authzsnapshot.WithContext(contract.Context(r.ctx), &publication)
	require.NoError(t, err)
	r.ctx = ctx

	ca := moduleroster.NewCA(t, "registration-reader-ca")
	roster, err := moduleidentity.ParseWithIssuers([]string{
		"reader/kacho-vpc=registration-reader@internal#" + string(vpcID),
		"reader/kacho-registry=registration-reader@internal#" + string(registryID),
	}, moduleidentity.IssuerSet{"internal": {ca.Cert()}})
	require.NoError(t, err)
	peerContext := func(service string) context.Context {
		t.Helper()
		peer := ca.PeerContext(t, "spiffe://"+moduleroster.DomainName+"/ns/reader/sa/kacho-"+service)
		pinned, err := authzsnapshot.WithContext(peer, &publication)
		require.NoError(t, err)
		withDeadline, cancel := context.WithTimeout(pinned, 30*time.Second)
		t.Cleanup(cancel)
		return withDeadline
	}
	vpcCtx, registryCtx := peerContext("vpc"), peerContext("registry")
	reader := internaliam.NewHandler(nil, nil).WithModuleRoster(roster).
		WithRegistrationReader(kanamepg.NewRegistrationSnapshotReader(r.runtime))
	projectQuery := func(id string) *iamv1.CheckRegistrationRequest {
		return &iamv1.CheckRegistrationRequest{
			Object: "project:" + id, ProjectId: id, TraceId: "registration-reader-project-grant",
			ModelRevision: publication.Revision, ModelDigest: publication.Digest,
		}
	}
	networkQuery := &iamv1.CheckRegistrationRequest{
		Object: "vpc_network:" + network, AccountId: scene.Account, ProjectId: scene.Project,
		Ancestors: scene.ProjectChain(), SourceVersion: timestamppb.New(version),
		TraceId: "registration-reader-module", ModelRevision: publication.Revision, ModelDigest: publication.Digest,
	}
	check := func(peer context.Context, request *iamv1.CheckRegistrationRequest, want iamv1.CheckRegistrationOutcome) {
		t.Helper()
		reply, err := reader.CheckRegistration(peer, request)
		require.NoError(t, err)
		require.Equal(t, want, reply.GetOutcome(), request.GetObject())
		if want == confirmed {
			require.NotNil(t, reply.GetSnapshot())
			require.Equal(t, scene.Account, reply.GetSnapshot().GetAccountId())
			require.Equal(t, request.GetProjectId(), reply.GetSnapshot().GetProjectId())
		} else {
			require.Nil(t, reply.GetSnapshot())
		}
	}
	check(vpcCtx, projectQuery(scene.Project), mismatch)
	check(registryCtx, projectQuery(scene.Project), mismatch)

	ops := operations.NewRepo(r.runtime, "kaname")
	writers, err := kanamepg.NewGrantPolicyWriters(r.ctx, r.repo, r.bundle)
	require.NoError(t, err)
	stages := withdrawalParticipant(t, r, nil)
	asker := relverdict.NewPreparedAsker(r.runtime, publication.Plans)
	relations := authzcascade.WrapAdmitted(asker, personmarks.New(r.runtime))
	create := bindingapp.NewCreateAccessBindingUseCase(r.repo, ops, catalog.Fixed{F: publication.Facts}).
		WithBindingDecisions(writers).WithRegisteredKeys(kanamepg.NewRegisteredKeys(r.runtime))
	revoke := bindingapp.NewRevokeAccessBindingUseCase(r.repo, ops).
		WithBindingWithdrawal(stages).WithRelationStore(relations, slog.Default())
	bindings := bindingapp.NewHandler(create, nil, nil, nil, nil, nil, nil).WithRevoke(revoke)
	grantor := declarerCtx(r.ctx, ownerID)
	grant := func(recipient domain.ServiceAccountID, target *iamv1.AccessTarget) domain.AccessBindingID {
		t.Helper()
		admission, failure := kaname.WithBindingCreateFailure(grantor)
		op, err := bindings.Create(admission, &iamv1.CreateAccessBindingRequest{
			SubjectType: "service_account", SubjectId: string(recipient), RoleId: string(roleID),
			ScopeType: "iam.project", ScopeId: scene.Project, Target: target,
		})
		if err != nil {
			require.NoError(t, err, "native Project grant admission: %+v", *failure)
		}
		result := awaitOperation(t, r.ctx, ops, op.GetId())
		require.Nil(t, result.Error)
		var binding iamv1.AccessBinding
		require.NoError(t, result.Response.UnmarshalTo(&binding))
		id := domain.AccessBindingID(binding.GetId())
		// The native worker projects the committed role and target before reads.
		require.NoError(t, stages.ReconcileStagedBinding(r.ctx, id, false, nil))
		return id
	}
	exact := &iamv1.AccessTarget{Target: &iamv1.AccessTarget_Resources{
		Resources: &iamv1.AccessTargetResources{Resources: []*iamv1.ResourceRef{{Type: "iam.project", Id: scene.Project}}},
	}}
	vpcGrant := grant(vpcID, exact)
	grant(registryID, exact)
	check(vpcCtx, projectQuery(scene.Project), confirmed)
	check(registryCtx, projectQuery(scene.Project), confirmed)
	check(vpcCtx, projectQuery(neighborID), mismatch)
	check(vpcCtx, networkQuery, confirmed)
	check(registryCtx, networkQuery, mismatch)

	broadGrant := grant(vpcID, &iamv1.AccessTarget{Target: &iamv1.AccessTarget_AllInScope{
		AllInScope: &iamv1.AccessTargetAllInScope{},
	}})
	require.NotEqual(t, vpcGrant, broadGrant)

	// Run the normal object reconciler that projects the owner's v_delete before Revoke.
	runner, err := kanamepg.NewResourceDecisionRunner(r.ctx, r.repo, r.bundle, f.gate)
	require.NoError(t, err)
	objects, err := runner.NewObjectReconciler(slog.Default())
	require.NoError(t, err)
	require.NoError(t, objects.ReconcileObjectForwardNoStale(r.ctx, "iam.accessBinding", string(vpcGrant)))
	op, err := bindings.Revoke(grantor, &iamv1.RevokeAccessBindingRequest{AccessBindingId: string(vpcGrant)})
	require.NoError(t, err)
	require.Nil(t, awaitOperation(t, r.ctx, ops, op.GetId()).Error)
	allowed, err := asker.Allowed(r.ctx, "service_account:"+string(vpcID), "project", scene.Project, "v_get", nil)
	require.NoError(t, err)
	require.True(t, allowed, "the surviving allInScope Project grant still supplies v_get")
	check(vpcCtx, projectQuery(scene.Project), mismatch)
	check(vpcCtx, networkQuery, mismatch)
	check(registryCtx, projectQuery(scene.Project), confirmed)
}

func seedRegistrationReaderPrincipals(t *testing.T, r protocolRig, roleID domain.RoleID, names ...domain.SvcAccountName) {
	t.Helper()
	installer, err := lifecycleOwner(r).Writer(r.ctx)
	require.NoError(t, err)
	defer policyFixtureRollback(installer)
	for _, name := range names {
		_, err = installer.ServiceAccountsW().Insert(r.ctx, domain.ServiceAccount{
			ID: domain.SeededServiceAccountID(name), AccountID: domain.AccountID(r.b), Name: name,
		})
		require.NoError(t, err)
	}
	role := domain.Role{ID: roleID, ClusterID: domain.ClusterSingletonID, Name: "iam.project.view",
		IsSystem: true, Description: "Read Project",
		Rules: domain.Rules{{Module: "iam", Resources: []string{"project"}, Verbs: []string{"list", "get"}}}}
	role.Permissions, err = domain.CompileRules(role.Rules)
	require.NoError(t, err)
	projection, err := r.bundle.Projection(role)
	require.NoError(t, err)
	_, _, err = installer.RolesW().UpsertSystemRole(r.ctx, role)
	require.NoError(t, err)
	require.NoError(t, installer.RolesW().ReplaceRuleSelectors(r.ctx, role.ID, projection.Selectors))
	require.NoError(t, installer.RolesW().ReplaceRoleVerbs(r.ctx, role.ID, projection.Verbs))
	require.NoError(t, installer.RolesW().ReplaceRuleRefs(r.ctx, role.ID, domain.RuleRefsOf(role.Rules)))
	require.NoError(t, installer.Commit(r.ctx))
}
