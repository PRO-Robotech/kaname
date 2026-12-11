// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package internal_iam_test

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/PRO-Robotech/corelib/pgtest"
	accessbindingapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding"
	internaliam "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/internal_iam"
	"github.com/PRO-Robotech/kaname/internal/catalog"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/testsupport/iampgtest"
	"github.com/PRO-Robotech/kaname/internal/testsupport/registrationscene"
	"github.com/PRO-Robotech/kaname/internal/testsupport/registrationwriterfixture"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

func TestCheckRegistrationIORIUnregisterRetiresDescendants(t *testing.T) {
	if testing.Short() {
		t.Skip("real PostgreSQL resource withdrawal")
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	pool, err := pgxpool.New(ctx, iampgtest.NewTestPostgres(t))
	require.NoError(t, err)
	pgtest.ClosePoolAtEnd(t, pool)
	scene := registrationscene.Seed(t, ctx, pool)
	// These are the registration coordinates from the Iori v22 catalog. The
	// query uses the ordinary module-writer path with no ChildRegistration rule.
	_, err = pool.Exec(ctx, `INSERT INTO kaname.catalog_module(module) VALUES ('iori');
INSERT INTO kaname.catalog_resource(module,resource,dotted,object_type,permanent_project,parent_names,parent_types)
VALUES ('iori','application','iori.application','iori_application',true,ARRAY['project'],ARRAY['project']),
       ('iori','environment','iori.environment','iori_environment',true,ARRAY['parent'],ARRAY['iori_application']);`)
	require.NoError(t, err)
	halves, err := kanamepg.NewCatalogRepo(pool).ReadCatalogHalves(ctx)
	require.NoError(t, err)
	facts, err := catalog.NewFacts(halves)
	require.NoError(t, err)
	gate := registrationwriterfixture.Authority{Module: "iori"}
	uc := internaliam.NewRegisterResourceUseCase(
		kanamepg.NewFGAOutboxEmitter(), kanamepg.NewResourceMirrorEmitter(), kanamepg.NewRegistrationTxBeginner(pool),
		kanamepg.NewCatalogTypeReader(), kanamepg.NewPublicReadPublisher(),
		accessbindingapp.NewUnregisteredKeyWithdrawal(kanamepg.NewUnregisteredKeyStore(), catalog.Fixed{F: facts}),
		kanamepg.NewRegistrationAudit(), kanamepg.NewRegistrationScopeReader(),
	).WithRegistrationAuthority(gate).WithReconcile(kanamepg.NewReconcileEventEmitter())
	handler := internaliam.NewHandler(nil, nil).WithResourceRegistrar(uc, gate)
	version := time.Now().UTC().Truncate(time.Second)
	const app, env = "iap-00000000000000011", "ien-00000000000000012"
	application := &iamv1.RegisterResourceRequest{Object: "iori_application:" + app, Relation: "project",
		SubjectId: "project:" + scene.Project, ParentProjectId: scene.Project, ParentAccountId: scene.Account,
		SourceVersion: timestamppb.New(version), ParentChain: scene.ProjectChain()}
	environment := &iamv1.RegisterResourceRequest{Object: "iori_environment:" + env, Relation: "parent",
		SubjectId: application.Object, ParentProjectId: scene.Project, ParentAccountId: scene.Account,
		SourceVersion: timestamppb.New(version), ParentChain: append([]string{application.Object}, scene.ProjectChain()...)}
	for _, object := range []*iamv1.RegisterResourceRequest{application, environment, environment} {
		_, err := handler.RegisterResource(ctx, object)
		require.NoError(t, err)
	}
	withdraw := func(cutoff time.Time) {
		t.Helper()
		_, err := handler.UnregisterResource(ctx, &iamv1.UnregisterResourceRequest{Object: application.Object,
			Relation: application.Relation, SubjectId: application.SubjectId, SourceVersion: timestamppb.New(cutoff)})
		require.NoError(t, err)
	}
	withdraw(version.Add(-time.Second))
	var live, retired, mirrors int
	counts := func() {
		t.Helper()
		require.NoError(t, pool.QueryRow(ctx, `SELECT
	   (SELECT count(*) FROM kaname.authority_iori_registration_lifecycle WHERE object_id = ANY($1) AND retired_through IS NULL),
	   (SELECT count(*) FROM kaname.authority_iori_registration_lifecycle WHERE object_id = ANY($1) AND retired_through >= $2),
	   (SELECT count(*) FROM kaname.resource_mirror WHERE object_id = ANY($1))`, []string{app, env}, version).Scan(&live, &retired, &mirrors))
	}
	counts()
	require.Equal(t, []int{2, 0, 2}, []int{live, retired, mirrors}, "stale withdrawal must leave the registry and lifecycle intact")
	withdraw(version.Add(time.Second))
	counts()
	require.Equal(t, []int{0, 2, 0}, []int{live, retired, mirrors}, "native parent withdrawal retires the child in the same transaction")
	_, err = handler.RegisterResource(ctx, application)
	require.Error(t, err, "the native writer cannot create a new incarnation from a delayed register")
	newer := proto.CloneOf(application)
	newer.SourceVersion = timestamppb.New(version.Add(2 * time.Second))
	_, err = handler.RegisterResource(ctx, newer)
	require.Equal(t, codes.FailedPrecondition, status.Code(err))
	require.Equal(t, "resource cannot be registered", status.Convert(err).Message())
	counts()
	require.Equal(t, []int{0, 2, 0}, []int{live, retired, mirrors})
}
