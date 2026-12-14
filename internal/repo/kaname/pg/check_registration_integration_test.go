// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	internaliam "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/internal_iam"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/PRO-Robotech/kaname/internal/authzsnapshot"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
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
	const sparseID, withoutEdgesID = "account-edge-only", "no-stored-edges"
	sparse := f.request(0, sparseID, version)
	sparse.ParentChain = sparse.ParentChain[len(sparse.ParentChain)-1:]
	empty := f.request(0, withoutEdgesID, version)
	empty.ParentChain = nil
	resourcePublicRequireNoError(t, f.uc.Register(f.ctx, sparse))
	resourcePublicRequireNoError(t, f.uc.Register(f.ctx, empty))
	owner := lifecycleOwner(f.r)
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

	a, b := f.scenes[0], f.scenes[1]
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
	// The authoritative parent pointer and scope survive abbreviated delivery.
	for _, abbreviated := range []*iamv1.RegisterResourceRequest{sparse, empty} {
		q := proto.CloneOf(query)
		q.Object, q.SourceVersion = abbreviated.Object, abbreviated.SourceVersion
		require.Equal(t, q.GetAncestors(), read(q, confirmed).GetAncestors())
	}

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
	allowedProject := proto.CloneOf(project)
	allowedProject.ProjectId, allowedProject.Object = b.Project, "project:"+b.Project
	require.Equal(t, b.Account, read(allowedProject, confirmed).GetAccountId())
	require.NoError(t, owner.CloseAuthorityBundle(ctx))
	read(allowedProject, iamv1.CheckRegistrationOutcome_CHECK_REGISTRATION_OUTCOME_UNAVAILABLE)
}
