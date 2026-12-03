// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/grpcsrv"
	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/config"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/catalog"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/observability/metrics"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/testsupport/registrationscene"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// Register и Unregister используют production composition с установленным roster.
// Trace фиксирует подписанный вход и finalization при Unregister через mTLS.
func TestResourceStartupCanonicalRegistrationFullAndStaged(t *testing.T) {
	for _, full := range []bool{true, false} {
		name := "STAGED"
		if full {
			name = "FULL"
		}
		t.Run(name, func(t *testing.T) {
			cfg := fullStartupCompositionConfig(t)
			cfg.AuthN.TrustDomainName = "kacho.cloud"
			ctx, owner, _, logger := bootRolesOnLiveBase(t)
			scene := registrationscene.Seed(t, ctx, owner)
			roster := testModuleRoster()
			privileged := kanamepg.New(owner, nil)
			writer, err := privileged.Writer(ctx)
			require.NoError(t, err)
			defer func() { _ = writer.Rollback(ctx) }()
			_, err = writer.ServiceAccountsW().Insert(ctx, domain.ServiceAccount{
				ID:        domain.ServiceAccountID(authzguard.ServiceAccountIDForService("vpc")),
				AccountID: domain.AccountID(scene.Account), Name: "kacho-vpc",
			})
			require.NoError(t, err)
			require.NoError(t, writer.Commit(ctx))
			// Штатный план установки создаёт account-scoped writer. Прямых allow
			// facts и заменителя проверки полномочий в этой пробе нет.
			require.NoError(t, seed.ApplyRegistrationAccountWriters(ctx,
				kanamepg.NewRegistrationAccountWriterStore(owner), roster,
				seed.RegistrationWriterPlan{Assignments: []domain.RegistrationAccountWriter{{
					AssignmentID: "startup-resource-vpc", AccountID: scene.Account, Module: "vpc",
				}}}))
			id := ids.NewID("net")
			req := &iamv1.RegisterResourceRequest{SubjectId: "project:" + scene.Project,
				Relation: "project", Object: "vpc_network:" + id,
				ParentProjectId: scene.Project, ParentAccountId: scene.Account,
				ParentChain: scene.ProjectChain(), SourceVersion: timestamppb.New(time.Now().UTC())}
			var existing [2]*iamv1.RegisterResourceRequest
			registrar := moduleResourceFixtureRegistrar(owner, "vpc")
			for i := range existing {
				existing[i] = proto.CloneOf(req)
				existing[i].Object = "vpc_network:" + ids.NewID("net")
				require.NoError(t, registrar.Register(ctx, existing[i]))
			}
			runtime := fullStartupRuntimePool(t, ctx, owner)
			runtime, queryTrace := resourceStartupObservedPool(t, ctx, runtime)
			model, bundle := fullStartupTestBundle(t, ctx, owner)
			cfg.AuthorityProtocol = config.AuthorityProtocolConfig{Participation: "participant", FullSemantics: full}
			if full {
				require.NoError(t, privileged.StageFullAuthorityBundle(ctx, bundle))
				require.NoError(t, privileged.ActivateFullAuthorityBundle(ctx, bundle))
			} else {
				require.NoError(t, privileged.PrepareAuthorityBundle(ctx, bundle))
				t.Run("prepared_runtime_sql", func(t *testing.T) {
					requireUnsignedRegistrationWritesDenied(t, ctx, runtime, scene, id)
				})
				require.NoError(t, privileged.ActivateAuthorityBundle(ctx, bundle))
			}
			t.Run("active_runtime_sql", func(t *testing.T) {
				requireUnsignedRegistrationWritesDenied(t, ctx, runtime, scene, id)
			})
			ctx, profile, err := prepareFullStartup(ctx, cfg, runtime, logger)
			require.NoError(t, err)
			repo := kanamepg.New(runtime, nil)
			if full {
				require.NotNil(t, profile)
				repo = profile.primary
			} else {
				require.Nil(t, profile)
			}
			halves, err := kanamepg.NewCatalogRepo(runtime).ReadCatalogHalves(ctx)
			require.NoError(t, err)
			facts, err := catalog.NewFacts(halves)
			require.NoError(t, err)
			ops := operations.NewRepo(runtime, "kaname")
			operations.Start()
			svcs := buildServices(runtime, nil, ops, repo, repo, catalog.Fixed{F: facts}, nil,
				kanamepg.NewCatalogRepo(runtime), metrics.NewRegistry(), cfg, roster, nil, logger, model.plans)
			if full {
				_, err = wireFullStartupServices(ctx, profile, repo, svcs, runtime)
				require.NoError(t, err)
			} else {
				// Те же существующие вызовы, что participant && fullStartup == nil в serve.
				handed, err := loadGroupParticipationBundle(ctx, cfg.AuthorityProtocol, repo, model)
				require.NoError(t, err)
				resources, err := kanamepg.NewResourceObjectParticipant(ctx, repo, handed)
				require.NoError(t, err)
				require.NoError(t, svcs.wireGen1ResourceRegistration(ctx, repo, handed, resources, runtime))
				objects, err := resources.NewObjectReconciler(logger)
				require.NoError(t, err)
				require.NoError(t, svcs.bindingReconciler.WithObjectReconciler(objects))
			}
			moduleCtx := grpcsrv.WithCertIdentityIn(ctx, grpcsrv.NewTrustDomain("kacho.cloud"),
				"spiffe://kacho.cloud/ns/kacho/sa/kacho-vpc", true)
			module, err := authzguard.NewRelationWriteGate(nil).WithModuleRoster(roster).Authorize(moduleCtx)
			require.NoError(t, err)
			require.Equal(t, "vpc", module)
			// Метка наблюдения не меняет сертификат, gate, deadline или публичный вызов.
			moduleCtx = context.WithValue(moduleCtx, resourceStartupTraceScope{}, queryTrace)
			protected := proto.Clone(req).(*iamv1.RegisterResourceRequest)
			protected.AccessLabels = map[string]string{"team": "protected"}
			denied, err := svcs.internalIAMHandler.RegisterResource(moduleCtx, protected)
			require.Nil(t, denied)
			require.Equal(t, codes.FailedPrecondition, status.Code(err), "обычный LOGIN не принимает начальные метки")
			var created bool
			require.NoError(t, runtime.QueryRow(ctx, "SELECT EXISTS(SELECT FROM kaname.resource_mirror WHERE object_type='vpc.network' AND object_id=$1)", id).Scan(&created))
			require.False(t, created)

			response, err := svcs.internalIAMHandler.RegisterResource(moduleCtx, req)
			queryTrace.report(t)
			require.Nil(t, response)
			require.Equal(t, codes.FailedPrecondition, status.Code(err), "a new effect needs an enrolled Grant writer")
			require.NoError(t, runtime.QueryRow(ctx, "SELECT EXISTS(SELECT FROM kaname.resource_mirror WHERE object_type='vpc.network' AND object_id=$1)", id).Scan(&created))
			require.False(t, created)
			req = existing[0]
			id = req.Object[len("vpc_network:"):]
			beforeReplay := queryTrace.signedCalls()
			response, err = svcs.internalIAMHandler.RegisterResource(moduleCtx, req)
			require.NoError(t, err, "neutral replay uses the signed registration path in %s", name)
			require.NotNil(t, response)
			afterReplay := queryTrace.signedCalls()
			if full {
				require.Greater(t, afterReplay.enterV3, beforeReplay.enterV3)
			} else {
				require.Greater(t, afterReplay.enterV2, beforeReplay.enterV2)
			}
			require.Greater(t, afterReplay.finalize, beforeReplay.finalize)
			var mirror, retained, fact bool
			require.NoError(t, runtime.QueryRow(ctx, `SELECT
 EXISTS(SELECT 1 FROM kaname.resource_mirror WHERE object_type='vpc.network' AND object_id=$1),
 EXISTS(SELECT 1 FROM kaname.resource_registration_scope WHERE object_type='vpc_network' AND object_id=$1 AND project_id=$2 AND account_id=$3),
 EXISTS(SELECT 1 FROM kaname.relation_fact WHERE object_type='vpc_network' AND object_id=$1 AND relation='project' AND subject=$4)`,
				id, scene.Project, scene.Account, "project:"+scene.Project).Scan(&mirror, &retained, &fact))
			require.True(t, mirror, "успех имеет durable зеркало")
			require.True(t, retained, "сохранена каноническая область")
			require.True(t, fact, "зафиксирован канонический родитель")

			observe := func(ctx context.Context, req any, _ *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
				return handler(context.WithValue(ctx, resourceStartupTraceScope{}, queryTrace), req)
			}
			client := startupVPCRegistrationClient(t, cfg, svcs, runtime, profile, observe)
			before := queryTrace.signedCalls()
			removed, err := client.UnregisterResource(ctx, &iamv1.UnregisterResourceRequest{
				SubjectId: req.SubjectId, Relation: req.Relation, Object: req.Object,
				SourceVersion: timestamppb.New(req.SourceVersion.AsTime().Add(time.Microsecond)),
			})
			require.NoError(t, err, "канонический UnregisterResource через production %s", name)
			require.NotNil(t, removed)
			after := queryTrace.signedCalls()
			require.Greater(t, after.finalize, before.finalize)
			if full {
				require.Greater(t, after.enterV3, before.enterV3)
				require.Equal(t, before.enterV2, after.enterV2)
			} else {
				require.Greater(t, after.enterV2, before.enterV2)
				require.Equal(t, before.enterV3, after.enterV3)
			}
			require.NoError(t, runtime.QueryRow(ctx, `SELECT
 EXISTS(SELECT 1 FROM kaname.resource_mirror WHERE object_type='vpc.network' AND object_id=$1),
 EXISTS(SELECT 1 FROM kaname.resource_registration_scope WHERE object_type='vpc_network' AND object_id=$1 AND project_id=$2 AND account_id=$3),
 EXISTS(SELECT 1 FROM kaname.relation_fact WHERE object_type='vpc_network' AND object_id=$1 AND relation='project' AND subject=$4)`,
				id, scene.Project, scene.Account, "project:"+scene.Project).Scan(&mirror, &retained, &fact))
			require.False(t, mirror)
			require.True(t, retained, "снятие сохраняет каноническую область для поздних событий")
			require.False(t, fact)

			if !full {
				refused := existing[1]
				id := refused.Object[len("vpc_network:"):]
				// Remove the real assignment through the installer before replaying the request.
				require.NoError(t, seed.ApplyRegistrationAccountWriters(ctx,
					kanamepg.NewRegistrationAccountWriterStore(owner), roster, seed.RegistrationWriterPlan{}))
				before := queryTrace.signedCalls()
				response, err := client.UnregisterResource(ctx, &iamv1.UnregisterResourceRequest{
					SubjectId: refused.SubjectId, Relation: refused.Relation, Object: refused.Object,
					SourceVersion: timestamppb.New(refused.SourceVersion.AsTime().Add(time.Microsecond)),
				})
				require.Nil(t, response)
				require.Equal(t, codes.PermissionDenied, status.Code(err))
				after := queryTrace.signedCalls()
				require.Greater(t, after.enterV2, before.enterV2)
				require.Greater(t, after.finalize, before.finalize)
				var auditCount int
				require.NoError(t, owner.QueryRow(ctx, `SELECT
 EXISTS(SELECT FROM kaname.resource_mirror WHERE object_type='vpc.network' AND object_id=$1),
 (SELECT count(*) FROM kaname.audit_outbox WHERE event_type='iam.resource_registration.unregistered'
  AND event_payload#>>'{object,id}'=$1 AND event_payload->>'outcome'='permission_denied'
  AND event_payload->>'actor'=$2)`, id, "service_account:"+authzguard.ServiceAccountIDForService("vpc")).Scan(&mirror, &auditCount))
				require.True(t, mirror)
				require.Equal(t, 1, auditCount)
			}
		})
	}
}

// Keep the runtime's original SQL privileges in the control. The protected
// state must refuse the write even in Gen1 PREPARED, with no Grant login pair.
func requireUnsignedRegistrationWritesDenied(t *testing.T, ctx context.Context, runtime *pgxpool.Pool, scene registrationscene.Scene, id string) {
	t.Helper()
	for _, probe := range []struct {
		table string
		sql   string
		args  []any
	}{
		{"resource_registration_command", `INSERT INTO kaname.resource_registration_command
 (dotted_type,object_id,parent_project_id,parent_account_id,source_version,parent_chain)
 VALUES('vpc.network',$1,$2,$3,now(),$4)`, []any{id, scene.Project, scene.Account, scene.ProjectChain()}},
		{"resource_mirror", `INSERT INTO kaname.resource_mirror(object_type,object_id,parent_project_id,parent_account_id)
 VALUES('vpc.network',$1,$2,$3)`, []any{id, scene.Project, scene.Account}},
		{"resource_parent_edge", `INSERT INTO kaname.resource_parent_edge(object_type,object_id,parent_type,parent_id,depth)
 VALUES('vpc_network',$1,'project',$2,1)`, []any{id, scene.Project}},
		{"resource_registration_scope", `INSERT INTO kaname.resource_registration_scope(object_type,object_id,project_id,account_id)
 VALUES('vpc_network',$1,$2,$3)`, []any{id, scene.Project, scene.Account}},
		{"object_project_binding", `INSERT INTO kaname.object_project_binding(object_type,object_id,project_id)
 VALUES('vpc_network',$1,$2)`, []any{id, scene.Project}},
		{"producer_source_receipt", `INSERT INTO kaname.producer_source_receipt
 (kind,module,catalog_type,object_type,object_id,relation,subject_type,subject_id,scopes,source_version,versionless,active)
 VALUES('registration_owner','vpc','vpc.network','vpc_network',$1,'owner','service_account',$2,
 jsonb_build_array(jsonb_build_object('project_id',$3::text,'account_id',$4::text)),now(),false,true)`,
			[]any{id, authzguard.ServiceAccountIDForService("vpc"), scene.Project, scene.Account}},
		{"resource_registration_pointer", `INSERT INTO kaname.resource_registration_pointer
 (module,object_type,object_id,relation,subject,source_version)
 VALUES('vpc','vpc_network',$1,'reader',$2,now())`, []any{id, "service_account:" + authzguard.ServiceAccountIDForService("vpc")}},
		{"resource_registration_retirement", `INSERT INTO kaname.resource_registration_retirement
 (object_type,object_id,relation,subject,delete_through)
 VALUES('vpc_network',$1,'project',$2,now())`, []any{id, "project:" + scene.Project}},
	} {
		t.Run(probe.table, func(t *testing.T) {
			var canInsert bool
			require.NoError(t, runtime.QueryRow(ctx, `SELECT has_table_privilege(current_user,'kaname.'||$1,'INSERT')`, probe.table).Scan(&canInsert))
			require.True(t, canInsert)
			tx, err := runtime.Begin(ctx)
			require.NoError(t, err)
			defer func() { _ = tx.Rollback(ctx) }()
			_, err = tx.Exec(ctx, probe.sql, probe.args...)
			var pgErr *pgconn.PgError
			require.ErrorAs(t, err, &pgErr)
			require.Equal(t, "42501", pgErr.Code)
			require.Regexp(t, "^(registration .* requires a signed write program|authority transaction attestation required)$", pgErr.Message)
		})
	}
}
