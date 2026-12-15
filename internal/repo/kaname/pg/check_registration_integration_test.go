// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"log/slog"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/corelib/operations"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	bindingapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding"
	internaliam "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/internal_iam"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/PRO-Robotech/kaname/internal/authzcascade"
	"github.com/PRO-Robotech/kaname/internal/authzsnapshot"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/moduleidentity"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/personmarks"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	"github.com/PRO-Robotech/kaname/internal/testsupport/bindingset"
	"github.com/PRO-Robotech/kaname/internal/testsupport/moduleroster"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

func TestCheckRegistrationNativePrimarySnapshot(t *testing.T) {
	const objectID = "registered-network"
	const confirmed = iamv1.CheckRegistrationOutcome_CHECK_REGISTRATION_OUTCOME_CONFIRMED
	const mismatch = iamv1.CheckRegistrationOutcome_CHECK_REGISTRATION_OUTCOME_MISSING_OR_MISMATCH
	f := newResourcePublicFixtureWithRegistrationGrant(t, 2)
	version := time.Unix(time.Now().Unix()-1, 123456000).UTC()
	resourcePublicRequireNoError(t, f.uc.Register(f.ctx, f.request(0, objectID, version)))
	resourcePublicRequireNoError(t, f.uc.Register(f.ctx, f.request(0, objectID, version.Add(time.Second))))
	owner := lifecycleOwner(f.r)
	a, b := f.scenes[0], f.scenes[1]
	readerID, roleID := installRegistrationReaderFixture(t, f.r)
	installer, err := owner.Writer(f.ctx)
	require.NoError(t, err)
	defer policyFixtureRollback(installer)
	_, err = bindingset.Insert(f.ctx, installer.AccessBindingsW(), domain.AccessBinding{
		ID: domain.AccessBindingID(ids.NewID(domain.PrefixAccessBinding)), RoleID: roleID,
		SubjectType: domain.SubjectTypeServiceAccount, SubjectID: domain.SubjectID(readerID),
		ResourceType: "project", ResourceID: a.Project, Scope: domain.ScopeProject, Status: domain.AccessBindingStatusActive,
		Target: domain.AccessTarget{Resources: []domain.ResourceRef{{Type: "iam.project", ID: a.Project}}},
	})
	require.NoError(t, err)
	require.NoError(t, installer.Commit(f.ctx))
	published, err := owner.BootstrapCatalogPublication(f.ctx, f.r.bundle, nil)
	require.NoError(t, err)
	contract, err := kanamepg.NewPublishedFullWriterContract(f.ctx, f.r.repo, published)
	require.NoError(t, err)
	publication, err := kanamepg.NewCatalogRepo(f.r.runtime).LoadActivePublication(f.ctx)
	require.NoError(t, err)
	ctx, err := authzsnapshot.WithContext(f.ctx, &publication)
	require.NoError(t, err)
	reader := kanamepg.NewRegistrationSnapshotReader(f.r.runtime)
	h := internaliam.NewHandler(nil, nil).WithModuleRoster(f.roster).WithRegistrationReader(reader)

	query := &iamv1.CheckRegistrationRequest{Object: "vpc_network:" + objectID, ProjectId: a.Project, AccountId: a.Account,
		Ancestors: a.ProjectChain(), SourceVersion: timestamppb.New(version.Add(time.Second)),
		TraceId: "native-registration-proof", ModelRevision: publication.Revision, ModelDigest: publication.Digest}
	project := &iamv1.CheckRegistrationRequest{Object: "project:" + a.Project, ProjectId: a.Project,
		TraceId: query.TraceId, ModelRevision: query.ModelRevision, ModelDigest: query.ModelDigest}
	read := func(request *iamv1.CheckRegistrationRequest, outcome iamv1.CheckRegistrationOutcome) *iamv1.RegistrationSnapshot {
		t.Helper()
		response, err := h.CheckRegistration(ctx, request)
		require.NoError(t, err)
		require.Equal(t, outcome, response.GetOutcome())
		if outcome != confirmed {
			require.Nil(t, response.GetSnapshot())
		}
		return response.GetSnapshot()
	}
	before := resourcePublicCounts(t, f.r)
	snapshot := read(query, confirmed)
	require.Equal(t, query.GetAncestors(), snapshot.GetAncestors())
	require.True(t, proto.Equal(query.GetSourceVersion(), snapshot.GetSourceVersion()))
	require.False(t, snapshot.GetHistoryComplete())
	require.Equal(t, a.Account, read(project, confirmed).GetAccountId())
	t.Run("reader catalog ownership", func(t *testing.T) {
		ca := moduleroster.NewCA(t, "catalog-reader-ca")
		entries := []string{
			"reader/kacho-vpc=registration-reader@internal#" + string(readerID),
			"reader/kacho-registry=registration-reader@internal#" + string(readerID),
		}
		roster, err := moduleidentity.ParseWithIssuers(entries, moduleidentity.IssuerSet{"internal": {ca.Cert()}})
		require.NoError(t, err)
		readerHandler := internaliam.NewHandler(nil, nil).WithModuleRoster(roster).WithRegistrationReader(reader)
		for _, tc := range []struct {
			service string
			outcome iamv1.CheckRegistrationOutcome
		}{{"vpc", confirmed}, {"registry", mismatch}} {
			readCtx, err := authzsnapshot.WithContext(ca.PeerContext(t, "spiffe://"+moduleroster.DomainName+"/ns/reader/sa/kacho-"+tc.service), &publication)
			require.NoError(t, err)
			scope, err := readerHandler.CheckRegistration(readCtx, project)
			require.NoError(t, err)
			require.Equal(t, confirmed, scope.GetOutcome(), tc.service)
			result, err := readerHandler.CheckRegistration(readCtx, query)
			require.NoError(t, err)
			require.Equal(t, tc.outcome, result.GetOutcome(), tc.service)
			if tc.outcome == mismatch {
				require.Nil(t, result.GetSnapshot())
			}
		}
	})

	for _, change := range []func(*iamv1.CheckRegistrationRequest){
		func(q *iamv1.CheckRegistrationRequest) { q.SourceVersion = timestamppb.New(version) },
		func(q *iamv1.CheckRegistrationRequest) { q.Object = "vpc_network:never-registered" },
		func(q *iamv1.CheckRegistrationRequest) {
			q.ProjectId, q.AccountId, q.Ancestors = b.Project, b.Account, b.ProjectChain()
		},
		func(q *iamv1.CheckRegistrationRequest) { q.AccountId, q.Ancestors[1] = b.Account, "account:"+b.Account },
		func(q *iamv1.CheckRegistrationRequest) {
			q.Ancestors = append([]string{"vpc_network:unexpected-parent"}, q.Ancestors...)
		},
	} {
		q := proto.CloneOf(query)
		change(q)
		read(q, mismatch)
	}
	staleModel := proto.CloneOf(query)
	staleModel.ModelRevision++
	read(staleModel, iamv1.CheckRegistrationOutcome_CHECK_REGISTRATION_OUTCOME_UNAVAILABLE)

	foreignOwner, err := reader.ReadRegistrationSnapshot(ctx, kaname.RegistrationRead{
		Service: "vpc", Module: "registry", Target: kaname.RegistrationTarget{Type: "vpc_network", ID: objectID},
		AccountID: a.Account, ProjectID: a.Project, Version: query.SourceVersion.AsTime(),
		Ancestors: []kaname.RegistrationTarget{{Type: "project", ID: a.Project}, {Type: "account", ID: a.Account}},
		Model:     kaname.RegistrationModelPin{Revision: publication.Revision, Digest: publication.Digest},
	})
	require.NoError(t, err)
	require.Nil(t, foreignOwner)
	require.Equal(t, before, resourcePublicCounts(t, f.r), "a registration comparison must not write")

	store := kanamepg.NewRegistrationAccountWriterStore(f.r.runtime)
	require.NoError(t, seed.ApplyRegistrationAccountWriters(contract.Context(ctx), store, f.roster, f.writerPlan(false)))
	read(project, mismatch)
	read(query, mismatch)
	read(staleModel, mismatch)
	allowedProject := proto.CloneOf(project)
	allowedProject.ProjectId, allowedProject.Object = b.Project, "project:"+b.Project
	require.Equal(t, b.Account, read(allowedProject, confirmed).GetAccountId())
	require.NoError(t, owner.CloseAuthorityBundle(ctx))
	read(allowedProject, iamv1.CheckRegistrationOutcome_CHECK_REGISTRATION_OUTCOME_UNAVAILABLE)
}

func TestCheckRegistrationReaderRequiresLiveExactProjectGrant(t *testing.T) {
	const confirmed = iamv1.CheckRegistrationOutcome_CHECK_REGISTRATION_OUTCOME_CONFIRMED
	const mismatch = iamv1.CheckRegistrationOutcome_CHECK_REGISTRATION_OUTCOME_MISSING_OR_MISMATCH
	r, owner := writerProtocolRigBeforePreparation(t)
	project := seedMetadataActualProject(t, r, "registration-reader-project")
	neighbor := seedMetadataActualProject(t, r, "registration-reader-neighbor")
	grantorID := bindingPublicOwner(t, r)
	groupLifecycleBinding(t, r, r.a, grantorID, "registration_reader_revoke", domain.Rule{
		Module: "iam", Resources: []string{"accessBinding"}, Verbs: []string{"get", "delete"},
	})

	readerID, roleID := installRegistrationReaderFixture(t, r)
	require.NoError(t, owner.PrepareAuthorityBundle(r.ctx, r.bundle))
	require.NoError(t, owner.ActivateAuthorityBundle(r.ctx, r.bundle))
	_, err := owner.BootstrapCatalogPublication(r.ctx, r.bundle, nil)
	require.NoError(t, err)
	publication, err := kanamepg.NewCatalogRepo(r.runtime).LoadActivePublication(r.ctx)
	require.NoError(t, err)

	ca := moduleroster.NewCA(t, "registration-reader-ca")
	roster, err := moduleidentity.ParseWithIssuers([]string{"reader/kacho-vpc=registration-reader@internal#" + string(readerID)},
		moduleidentity.IssuerSet{"internal": {ca.Cert()}})
	require.NoError(t, err)
	readerCtx, err := authzsnapshot.WithContext(ca.PeerContext(t, "spiffe://"+moduleroster.DomainName+"/ns/reader/sa/kacho-vpc"), &publication)
	require.NoError(t, err)
	reader := internaliam.NewHandler(nil, nil).WithModuleRoster(roster).WithRegistrationReader(kanamepg.NewRegistrationSnapshotReader(r.runtime))
	check := func(id domain.ProjectID, want iamv1.CheckRegistrationOutcome) {
		t.Helper()
		reply, err := reader.CheckRegistration(readerCtx, &iamv1.CheckRegistrationRequest{Object: "project:" + string(id), ProjectId: string(id),
			TraceId: "registration-reader-project-grant", ModelRevision: publication.Revision, ModelDigest: publication.Digest})
		require.NoError(t, err)
		require.Equal(t, want, reply.GetOutcome())
		if want == confirmed {
			require.Equal(t, r.a, reply.GetSnapshot().GetAccountId())
			require.Equal(t, string(id), reply.GetSnapshot().GetProjectId())
		} else {
			require.Nil(t, reply.GetSnapshot())
		}
	}
	check(project.ID, mismatch)

	grantorCtx, err := authzsnapshot.WithContext(declarerCtx(r.ctx, grantorID), &publication)
	require.NoError(t, err)
	ops := operations.NewRepo(r.runtime, "kaname")
	writers, err := kanamepg.NewGrantPolicyWriters(r.ctx, r.repo, r.bundle)
	require.NoError(t, err)
	asker := relverdict.NewPreparedAsker(r.runtime, publication.Plans)
	relations := authzcascade.WrapAdmitted(asker, personmarks.New(r.runtime))
	create := bindingapp.NewCreateAccessBindingUseCase(r.repo, ops, rolePolicyCatalog(t, r)).WithBindingDecisions(writers)
	revoke := bindingapp.NewRevokeAccessBindingUseCase(r.repo, ops).WithBindingWithdrawal(withdrawalParticipant(t, r, nil)).WithRelationStore(relations, slog.Default())
	bindings := bindingapp.NewHandler(create, nil, nil, nil, nil, nil, nil).WithRevoke(revoke)
	grant := func(scopeType, scopeID string, target *iamv1.AccessTarget) string {
		t.Helper()
		op, err := bindings.Create(grantorCtx, &iamv1.CreateAccessBindingRequest{SubjectType: "service_account", SubjectId: string(readerID),
			RoleId: string(roleID), ScopeType: scopeType, ScopeId: scopeID, Target: target})
		require.NoError(t, err)
		result := awaitOperation(t, r.ctx, ops, op.GetId())
		require.Nil(t, result.Error)
		var binding iamv1.AccessBinding
		require.NoError(t, result.Response.UnmarshalTo(&binding))
		return binding.GetId()
	}

	grant("iam.account", r.a, &iamv1.AccessTarget{Target: &iamv1.AccessTarget_AllInScope{AllInScope: &iamv1.AccessTargetAllInScope{}}})
	allowed, err := asker.Allowed(r.ctx, "service_account:"+string(readerID), "project", string(project.ID), "v_get", nil)
	require.NoError(t, err)
	require.True(t, allowed, "the broad native grant alone supplies v_get")
	check(project.ID, mismatch)
	check(neighbor.ID, mismatch)
	grant("iam.project", string(project.ID), &iamv1.AccessTarget{Target: &iamv1.AccessTarget_AllInScope{AllInScope: &iamv1.AccessTargetAllInScope{}}})
	check(project.ID, mismatch)

	grantID := grant("iam.project", string(project.ID), &iamv1.AccessTarget{Target: &iamv1.AccessTarget_Resources{
		Resources: &iamv1.AccessTargetResources{Resources: []*iamv1.ResourceRef{{Type: "iam.project", Id: string(project.ID)}}},
	}})
	check(project.ID, confirmed)
	check(neighbor.ID, mismatch)

	op, err := bindings.Revoke(grantorCtx, &iamv1.RevokeAccessBindingRequest{AccessBindingId: grantID})
	require.NoError(t, err)
	require.Nil(t, awaitOperation(t, r.ctx, ops, op.GetId()).Error)
	check(project.ID, mismatch)
	check(neighbor.ID, mismatch)
}

func installRegistrationReaderFixture(t *testing.T, r protocolRig) (domain.ServiceAccountID, domain.RoleID) {
	t.Helper()
	const roleName = "iam.project.view"
	const readerName = "kacho-vpc-registration-reader"
	readerID := domain.SeededServiceAccountID(readerName)
	installer, err := lifecycleOwner(r).Writer(r.ctx)
	require.NoError(t, err)
	defer policyFixtureRollback(installer)
	// The read principal lives outside the tenant's account.
	_, err = installer.ServiceAccountsW().Insert(r.ctx, domain.ServiceAccount{
		ID: readerID, AccountID: domain.AccountID(r.b), Name: readerName,
	})
	require.NoError(t, err)
	role := domain.Role{ID: domain.SystemRoleID(roleName), ClusterID: domain.ClusterID(domain.ClusterSingletonID),
		Name: roleName, IsSystem: true, OwnerModule: "iam",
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
	return readerID, role.ID
}
