// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding/reconcile"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/internal_iam"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/config"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/modulecatalog"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/catalog"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	"github.com/PRO-Robotech/kaname/internal/moduleidentity"
	"github.com/PRO-Robotech/kaname/internal/observability/metrics"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	"github.com/PRO-Robotech/kaname/internal/service"
	"github.com/PRO-Robotech/kaname/internal/testsupport/bindingset"
	"github.com/PRO-Robotech/kaname/internal/testsupport/registrationscene"
	"github.com/PRO-Robotech/kaname/internal/testsupport/registrationwriterfixture"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func TestRegistryPublicationHeldGrantThroughMTLS(t *testing.T) {
	for _, mode := range []string{"prepared", "active", "static", "published"} {
		t.Run(mode, func(t *testing.T) {
			testRegistryPublicationHeldGrant(t, mode)
		})
	}
}

func testRegistryPublicationHeldGrant(t *testing.T, mode string) {
	t.Helper()
	ctx, owner, _, logger := bootRolesOnLiveBase(t)
	scene := registrationscene.Seed(t, ctx, owner)
	roster := seedStartupRegistryWriter(t, ctx, owner, scene.Account)
	twin := scene
	twin.Project = ids.NewID(domain.PrefixProject)
	_, err := owner.Exec(ctx, `INSERT INTO kaname.projects(id,account_id,name) VALUES($1,$2,'registry-publication-twin')`,
		twin.Project, twin.Account)
	require.NoError(t, err)
	var ownerID string
	require.NoError(t, owner.QueryRow(ctx, `SELECT owner_user_id FROM kaname.accounts WHERE id=$1`, scene.Account).Scan(&ownerID))
	seedRegistryPublicationHierarchy(t, ctx, owner, scene, twin, ownerID)

	// Use the delivered Registry declaration for the repository owner writer.
	// Both FULL startup modes confirm the catalog against those same bytes.
	cfg := fullStartupCompositionConfig(t)
	cfg.AuthN.TrustDomainName = "kacho.cloud"
	cfg.AuthorityProtocol = config.AuthorityProtocolConfig{Participation: "participant"}
	cfg.Manifests = config.ManifestsConfig{Dir: t.TempDir(), Required: true}
	document, err := os.ReadFile(filepath.Join("..", "..", "tests", "authz-fixtures", "registry-own-stand-fixture.yaml"))
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(cfg.Manifests.Dir, "registry.manifest.yaml"), document, 0600))
	manifests, _, err := loadDeliveredManifests(logger, cfg.Manifests)
	require.NoError(t, err)
	require.Len(t, manifests, 1)
	require.Equal(t, "registry", manifests[0].Module)
	applier := modulecatalog.NewApplier(kanamepg.NewCatalogWriteRepo(owner))
	applied, _, err := applyDeliveredManifests(ctx, logger, applier, manifests)
	require.NoError(t, err)
	require.Equal(t, manifests, applied)

	model, err := prepareComposedModel(logger, applied)
	require.NoError(t, err)
	rows := kanamepg.NewCatalogRepo(owner)
	halves, err := rows.ReadCatalogHalves(ctx)
	require.NoError(t, err)
	bundle, err := granteffect.NewBundle(ctx, model.text, halves, granteffect.ProjectorVersion, model.report.KeyTerms...)
	require.NoError(t, err)
	facts, err := catalog.NewFacts(halves)
	require.NoError(t, err)
	seedRegistryFixtureGrant(t, ctx, owner, scene, bundle, facts, logger, domain.ScopeProject)

	version := time.Now().UTC().Truncate(time.Microsecond)
	allowed := seedRegistryPublicationObject(t, ctx, owner, scene, version)
	denied := seedRegistryPublicationObject(t, ctx, owner, twin, version)
	retained := seedRegistryPublicationObject(t, ctx, owner, twin, version)
	independent := seedRegistryPublicationObject(t, ctx, owner, scene, version)
	// The historical source is exactly the same, so the issuer may advance
	// just its watermark with the installation grant in the adjacent project.
	raw := moduleResourceFixtureRegistrar(owner, "registry")
	rootID, _, _ := strings.Cut(allowed, "/")
	ownerRegistration := &iamv1.RegisterResourceRequest{
		SubjectId: "user:" + ownerID, Relation: "owner", Object: "registry_repository:" + allowed,
		ParentProjectId: scene.Project, ParentAccountId: scene.Account,
		ParentChain:   append([]string{"registry_registry:" + rootID}, scene.ProjectChain()...),
		SourceVersion: timestamppb.New(version.Add(time.Microsecond)),
	}
	require.NoError(t, raw.Register(ctx, ownerRegistration))
	// A held owner receipt is a second durable producer on this coordinate.
	// The publication program must leave even its physical row untouched.
	beforeOwner := registryPublicationOwnerReceipt(t, ctx, owner, allowed, ownerID)
	for _, id := range []string{retained, independent} {
		require.NoError(t, raw.Register(ctx, &iamv1.RegisterResourceRequest{
			SubjectId: domain.PublicationSubject, Relation: domain.PublicationRelation, Object: "registry_repository:" + id,
			SourceVersion: timestamppb.New(version),
		}))
	}

	privileged := kanamepg.New(owner, nil)
	var runtime *pgxpool.Pool
	var profile *fullStartupProfile
	var svcs *services
	var trace *resourceStartupQueryTrace
	switch mode {
	case "prepared", "active":
		require.NoError(t, privileged.PrepareAuthorityBundle(ctx, bundle))
		if mode == "active" {
			require.NoError(t, privileged.ActivateAuthorityBundle(ctx, bundle))
		}
		ctx, runtime, svcs, trace = wireGen1RegistryPublication(t, ctx, cfg, owner, roster, model, logger)
	case "static", "published":
		cfg.AuthorityProtocol.FullSemantics = true
		if mode == "published" {
			part, err := modulecatalog.NewBaselinePublishedPart(applied[0].Module, document)
			require.NoError(t, err)
			_, err = privileged.BootstrapCatalogPublication(ctx, bundle, []modulecatalog.PublishedPart{part})
			require.NoError(t, err)
		} else {
			require.NoError(t, privileged.StageFullAuthorityBundle(ctx, bundle))
			require.NoError(t, privileged.ActivateFullAuthorityBundle(ctx, bundle))
		}
		ctx, runtime, profile, svcs, _, trace = wireStartupRegistrationForRoster(t, ctx, cfg, owner, logger, roster)
	}
	require.Equal(t, mode == "published", profile != nil && profile.publication != nil)
	client := startupModuleRegistrationClient(t, cfg, svcs, runtime, profile, roster, "kacho-registry", trace.observeResourceRPC)
	beforeCatalog := registryPublicationCatalogSnapshot(t, ctx, owner)
	asker := relverdict.NewAsker(runtime)
	native := func(subject, relation, typ, id string, want bool) {
		t.Helper()
		got, err := asker.Allowed(ctx, subject, typ, id, relation, nil)
		require.NoError(t, err)
		require.Equal(t, want, got, "%s %s on %s:%s", subject, relation, typ, id)
	}
	actor := "service_account:" + authzguard.ServiceAccountIDForService("registry")
	native(actor, authzguard.RelationWriteRelation, "account", scene.Account, true)
	native(actor, "admin", "project", scene.Project, true)
	native(actor, "admin", "project", twin.Project, false)

	// Ordinary runtime possesses the registration gate but none of the
	// protected publication executor entry points.
	requirePublicationSQLClosedForRuntime(t, ctx, runtime)

	request := &iamv1.RegisterResourceRequest{
		SubjectId: domain.PublicationSubject, Relation: domain.PublicationRelation,
		ParentProjectId: scene.Project, ParentAccountId: scene.Account, ParentChain: scene.ProjectChain(),
		SourceVersion: timestamppb.New(version.Add(time.Microsecond)),
	}
	invoke := func(id string, code codes.Code) {
		t.Helper()
		request.Object = "registry_repository:" + id
		before := trace.signedCalls()
		result, err := client.RegisterResource(ctx, request)
		after := trace.signedCalls()
		if status.Code(err) != code || (code == codes.PermissionDenied &&
			(after.publicationClock <= before.publicationClock || after.publicationApply != before.publicationApply)) {
			trace.report(t)
		}
		require.Equal(t, code, status.Code(err), "%v", err)
		if code == codes.OK {
			require.NotNil(t, result)
		} else {
			require.Nil(t, result)
			// The RPC reports only a public status. Prove the signed clock
			// was reached and the denied operation never entered apply.
			require.Greater(t, after.publicationClock, before.publicationClock)
			require.Equal(t, before.publicationApply, after.publicationApply)
		}
	}
	snapshot := func(id string) registryPublicationState { return registryPublicationSnapshot(t, ctx, owner, id) }
	auditCount := func() int {
		t.Helper()
		var n int
		require.NoError(t, owner.QueryRow(ctx, "SELECT count(*) FROM kaname.audit_outbox").Scan(&n))
		return n
	}
	requireRefusal := func(id string) {
		t.Helper()
		before, count := snapshot(id), auditCount()
		invoke(id, codes.PermissionDenied)
		after := snapshot(id)
		require.JSONEq(t, before.effects, after.effects)
		require.Equal(t, count+1, auditCount(), "one audit for the refused request")
		for eventID, row := range before.audits {
			require.Equal(t, row, after.audits[eventID], "previous audit %s", eventID)
			delete(after.audits, eventID)
		}
		require.Len(t, after.audits, 1)
		var audit struct {
			EventType string          `json:"event_type"`
			Tenant    string          `json:"tenant_account_id"`
			Payload   json.RawMessage `json:"event_payload"`
		}
		for _, row := range after.audits {
			require.NoError(t, json.Unmarshal(row, &audit))
		}
		require.Equal(t, internal_iam.AuditEventResourceRegistered, audit.EventType)
		require.Equal(t, twin.Account, audit.Tenant)
		parentID, _, ok := strings.Cut(id, "/")
		require.True(t, ok)
		// The audit attributes the denied request to the stored twin hierarchy.
		wantPayload, err := json.Marshal(map[string]any{
			"actor": actor, "module": "registry", "outcome": "permission_denied",
			"object":   map[string]string{"type": "registry.repositories", "id": id},
			"relation": request.Relation, "subject": request.SubjectId,
			"source_version": request.SourceVersion.AsTime().Format(time.RFC3339Nano),
			"parent":         map[string]string{"type": "registry_registry", "id": parentID},
			"parent_chain":   append([]string{"registry_registry:" + parentID}, twin.ProjectChain()...),
		})
		require.NoError(t, err)
		require.JSONEq(t, string(wantPayload), string(audit.Payload))
	}
	requireRefusal(denied)
	afterDeny := trace.signedCalls()
	native(domain.PublicationSubject, domain.PublicationRelation, "registry_repository", denied, false)

	invoke(allowed, codes.OK)
	afterApply := trace.signedCalls()
	require.Greater(t, afterApply.publicationPrepare, afterDeny.publicationPrepare)
	require.Greater(t, afterApply.publicationApply, afterDeny.publicationApply)
	committed := snapshot(allowed)
	invoke(allowed, codes.OK)
	require.Equal(t, afterApply.publicationApply, trace.signedCalls().publicationApply)
	require.Equal(t, committed, snapshot(allowed), "equal owner version has no side effects")
	request.SubjectId = domain.SpeakerAuthenticated
	refused, err := client.RegisterResource(ctx, request)
	request.SubjectId = domain.PublicationSubject
	require.Equal(t, codes.PermissionDenied, status.Code(err), "%v", err)
	require.Nil(t, refused)
	require.Equal(t, afterApply.publicationApply, trace.signedCalls().publicationApply)
	require.JSONEq(t, committed.effects, snapshot(allowed).effects)
	native(domain.PublicationSubject, domain.PublicationRelation, "registry_repository", allowed, true)
	require.JSONEq(t, beforeOwner, registryPublicationOwnerReceipt(t, ctx, owner, allowed, ownerID))
	native("user:"+ownerID, "owner", "registry_repository", allowed, true)
	closed, err := client.UnregisterResource(ctx, &iamv1.UnregisterResourceRequest{
		SubjectId: domain.PublicationSubject, Relation: domain.PublicationRelation, Object: ownerRegistration.Object,
		SourceVersion: timestamppb.New(version.Add(2 * time.Microsecond)),
	})
	require.NoError(t, err)
	require.NotNil(t, closed)
	native(domain.PublicationSubject, domain.PublicationRelation, "registry_repository", allowed, false)
	require.JSONEq(t, beforeOwner, registryPublicationOwnerReceipt(t, ctx, owner, allowed, ownerID))

	request.SourceVersion = timestamppb.New(version.Add(2 * time.Microsecond))
	invoke(retained, codes.OK)
	require.Equal(t, afterApply.publicationPrepare, trace.signedCalls().publicationPrepare)
	native(domain.PublicationSubject, domain.PublicationRelation, "registry_repository", retained, true)
	var retainedVersion time.Time
	require.NoError(t, owner.QueryRow(ctx, `SELECT source_version FROM kaname.public_read_publication
 WHERE (object_type,object_id)=('registry_repository',$1)`, retained).Scan(&retainedVersion))
	require.True(t, retainedVersion.Equal(request.SourceVersion.AsTime()), "version-only publish updates the canonical watermark")

	response, err := client.UnregisterResource(ctx, &iamv1.UnregisterResourceRequest{
		SubjectId: domain.PublicationSubject, Relation: domain.PublicationRelation, Object: request.Object,
		SourceVersion: timestamppb.New(version.Add(3 * time.Microsecond)),
	})
	require.NoError(t, err)
	require.NotNil(t, response)
	tombstone := snapshot(retained)
	invoke(retained, codes.OK)
	require.Equal(t, tombstone, snapshot(retained), "stale delivery cannot reopen a tombstone")
	request.SourceVersion = timestamppb.New(version.Add(4 * time.Microsecond))
	requireRefusal(retained)
	native(domain.PublicationSubject, domain.PublicationRelation, "registry_repository", retained, false)

	// Ordinary owner registration still updates its own producer.
	ownerRegistration.SourceVersion = timestamppb.New(version.Add(5 * time.Microsecond))
	updated, err := client.RegisterResource(ctx, ownerRegistration)
	if err != nil {
		trace.report(t)
	}
	require.NoError(t, err)
	require.NotNil(t, updated)
	require.NotEqual(t, beforeOwner, registryPublicationOwnerReceipt(t, ctx, owner, allowed, ownerID))
	native("user:"+ownerID, "owner", "registry_repository", allowed, true)

	request.SourceVersion = timestamppb.New(version.Add(6 * time.Microsecond))
	invoke(allowed, codes.OK)
	native(domain.PublicationSubject, domain.PublicationRelation, "registry_repository", allowed, true)
	native(domain.PublicationSubject, domain.PublicationRelation, "registry_repository", independent, true)
	independentBefore := snapshot(independent)
	assertReceipts := func(active bool) {
		t.Helper()
		var kinds []string
		var exactState bool
		require.NoError(t, owner.QueryRow(ctx, `SELECT array_agg(kind ORDER BY kind), coalesce(bool_and(active=$2),false)
 FROM kaname.producer_source_receipt WHERE (object_type,object_id)=('registry_repository',$1)`,
			allowed, active).Scan(&kinds, &exactState))
		require.Equal(t, []string{domain.PublicationReceipt, domain.RegistrationOwnerReceipt}, kinds)
		require.True(t, exactState, "both receipts must have active=%t", active)
	}
	assertReceipts(true)
	var outboxBefore int64
	require.NoError(t, owner.QueryRow(ctx, `SELECT coalesce(max(id),0) FROM kaname.fga_outbox`).Scan(&outboxBefore))
	signedBefore := trace.signedCalls()
	withdrawAt := version.Add(7 * time.Microsecond)
	withdrawn, err := client.UnregisterResource(ctx, &iamv1.UnregisterResourceRequest{
		SubjectId: "registry_registry:" + rootID, Relation: "parent", Object: ownerRegistration.Object,
		ParentProjectId: scene.Project, SourceVersion: timestamppb.New(withdrawAt),
	})
	if err != nil {
		trace.report(t)
	}
	require.NoError(t, err)
	require.NotNil(t, withdrawn)
	signedAfter := trace.signedCalls()
	require.Greater(t, signedAfter.finalize, signedBefore.finalize)
	if cfg.AuthorityProtocol.FullSemantics {
		require.Greater(t, signedAfter.enterV3, signedBefore.enterV3)
	} else {
		require.Greater(t, signedAfter.enterV2, signedBefore.enterV2)
	}
	require.Equal(t, signedBefore.publicationPrepare, signedAfter.publicationPrepare)
	require.Equal(t, signedBefore.publicationClock, signedAfter.publicationClock)
	require.Equal(t, signedBefore.publicationApply, signedAfter.publicationApply)
	native("user:"+ownerID, "owner", "registry_repository", allowed, false)
	native(domain.PublicationSubject, domain.PublicationRelation, "registry_repository", allowed, false)
	native(domain.PublicationSubject, domain.PublicationRelation, "registry_repository", independent, true)
	native(actor, "admin", "project", scene.Project, true)
	require.Equal(t, independentBefore, snapshot(independent))
	assertReceipts(false)

	var removed, unpublished bool
	require.NoError(t, owner.QueryRow(ctx, `SELECT
 NOT EXISTS(SELECT FROM kaname.resource_mirror WHERE (object_type,object_id)=('registry.repositories',$1)),
 EXISTS(SELECT FROM kaname.public_read_publication
  WHERE (object_type,object_id)=('registry_repository',$1) AND NOT published AND source_version=$2)`,
		allowed, withdrawAt).Scan(&removed, &unpublished))
	require.True(t, removed)
	require.True(t, unpublished)
	var grants, ownerDeletes, publicDeletes int
	require.NoError(t, owner.QueryRow(ctx, `SELECT
 count(*) FILTER (WHERE event_type='fga.tuple.write'),
 count(*) FILTER (WHERE event_type='fga.tuple.delete' AND payload->>'object'=$2
  AND payload->>'relation'='owner' AND payload->>'user'=$3),
 count(*) FILTER (WHERE event_type='fga.tuple.delete' AND payload->>'object'=$2
  AND payload->>'relation'='v_get' AND payload->>'user'=$4)
 FROM kaname.fga_outbox WHERE id>$1`, outboxBefore, ownerRegistration.Object, "user:"+ownerID,
		domain.PublicationSubject).Scan(&grants, &ownerDeletes, &publicDeletes))
	require.Zero(t, grants)
	require.Equal(t, 1, ownerDeletes)
	require.Equal(t, 1, publicDeletes)
	require.JSONEq(t, beforeCatalog, registryPublicationCatalogSnapshot(t, ctx, owner))
}

func requirePublicationSQLClosedForRuntime(t *testing.T, ctx context.Context, runtime *pgxpool.Pool) {
	t.Helper()
	const privileges = `SELECT count(*) FROM unnest(ARRAY[
  'kaname.authority_resource_publication_prepare_v1(jsonb,jsonb,text,text,text,jsonb,jsonb,integer,integer,oid,text)',
  'kaname.authority_resource_publication_clock_v1(jsonb,integer,integer)',
  'kaname.authority_resource_publication_apply_v1(jsonb,timestamptz,text,integer,integer)'
 ]) port WHERE has_function_privilege(current_user,port,'EXECUTE')`
	var accessible int
	require.NoError(t, runtime.QueryRow(ctx, privileges).Scan(&accessible))
	require.Zero(t, accessible)
	for _, query := range []string{
		`SELECT kaname.authority_resource_publication_prepare_v1('{}','[]','','','','{}','{}',100000,4096,0::oid,'')`,
		`SELECT kaname.authority_resource_publication_clock_v1('{}',100000,4096)`,
		`SELECT kaname.authority_resource_publication_apply_v1('{}',transaction_timestamp(),'',100000,4096)`,
	} {
		_, err := runtime.Exec(ctx, query)
		var pgErr *pgconn.PgError
		require.ErrorAs(t, err, &pgErr)
		require.Equal(t, "42501", pgErr.Code)
	}
}

func wireGen1RegistryPublication(t *testing.T, ctx context.Context, cfg config.Config, owner *pgxpool.Pool,
	roster moduleidentity.Roster, model preparedModel, logger *slog.Logger,
) (context.Context, *pgxpool.Pool, *services, *resourceStartupQueryTrace) {
	t.Helper()
	runtime, trace := resourceStartupObservedPool(t, ctx, fullStartupRuntimePool(t, ctx, owner))
	login, password := fullStartupRestrictedLogin(t, ctx, owner)
	_, err := owner.Exec(ctx, `SELECT kaname.authority_role_actor_login_configure_v1($1::regrole,$2::regrole)`,
		runtime.Config().ConnConfig.User, login)
	require.NoError(t, err)
	const passwordEnv = "KANAME_TEST_REGISTRY_PUBLICATION_ROLE_PASSWORD"
	t.Setenv(passwordEnv, password)
	cfg.Repository.Postgres.RoleWriter = config.RoleWriterConfig{User: login, PasswordFromEnv: passwordEnv, MaxConns: 2}
	ctx, profile, err := prepareFullStartup(ctx, cfg, runtime, logger)
	require.NoError(t, err)
	require.Nil(t, profile)
	seat, writers, err := prepareRolePolicyPool(ctx, cfg, runtime, profile)
	require.NoError(t, err)
	require.Nil(t, writers)
	require.NotNil(t, seat)
	t.Cleanup(seat.Close)
	primary := kanamepg.New(runtime, nil)
	handed, err := loadGroupParticipationBundle(ctx, cfg.AuthorityProtocol, primary, model)
	require.NoError(t, err)
	resources, err := kanamepg.NewResourceObjectParticipant(ctx, primary, handed)
	require.NoError(t, err)
	rows := kanamepg.NewCatalogRepo(runtime)
	halves, err := rows.ReadCatalogHalves(ctx)
	require.NoError(t, err)
	facts, err := catalog.NewFacts(halves)
	require.NoError(t, err)
	ops := operations.NewRepo(runtime, "kaname")
	svcs := buildServices(runtime, nil, ops, primary, primary, catalog.Fixed{F: facts}, nil, rows,
		metrics.NewRegistry(), cfg, roster, nil, logger, model.plans)
	require.NoError(t, svcs.wireGen1ResourceRegistration(ctx, primary, handed, resources, runtime, seat))
	objects, err := resources.NewObjectReconciler(logger)
	require.NoError(t, err)
	require.NoError(t, svcs.bindingReconciler.WithObjectReconciler(objects))
	return ctx, runtime, svcs, trace
}

func moduleResourceFixtureRegistrar(owner *pgxpool.Pool, module string) *internal_iam.RegisterResourceUseCase {
	return internal_iam.NewRegisterResourceUseCase(kanamepg.NewFGAOutboxEmitter(), kanamepg.NewResourceMirrorEmitter(),
		kanamepg.NewPoolTxBeginner(owner), kanamepg.NewCatalogTypeReader(), kanamepg.NewPublicReadPublisher(), nil,
		kanamepg.NewRegistrationAudit(), kanamepg.NewRegistrationScopeReader()).
		WithRegistrationAuthority(registrationwriterfixture.Authority{Module: module}).
		WithAccountResolver(kanamepg.NewProjectAccountResolver())
}

func seedRegistryPublicationObject(t *testing.T, ctx context.Context, owner *pgxpool.Pool, scene registrationscene.Scene, version time.Time) string {
	t.Helper()
	registrar := moduleResourceFixtureRegistrar(owner, "registry")
	root := "registry_registry:" + ids.NewID("reg")
	id := root[len("registry_registry:"):] + "/team/app"
	require.NoError(t, registrar.Register(ctx, &iamv1.RegisterResourceRequest{
		SubjectId: "project:" + scene.Project, Relation: "project", Object: root,
		ParentProjectId: scene.Project, ParentAccountId: scene.Account, ParentChain: scene.ProjectChain(),
		SourceVersion: timestamppb.New(version),
	}))
	require.NoError(t, registrar.Register(ctx, &iamv1.RegisterResourceRequest{
		SubjectId: root, Relation: "parent", Object: "registry_repository:" + id, ParentChain: []string{root},
		ParentProjectId: scene.Project, ParentAccountId: scene.Account, SourceVersion: timestamppb.New(version),
	}))
	return id
}

func seedRegistryPublicationHierarchy(t *testing.T, ctx context.Context, owner *pgxpool.Pool, scene, twin registrationscene.Scene, ownerID string) {
	t.Helper()
	// The signed owner registration checks the folded hierarchy alongside its rows.
	account := domain.Account{ID: domain.AccountID(scene.Account), OwnerUserID: domain.UserID(ownerID)}
	facts := account.StructuralFacts()
	for _, p := range []registrationscene.Scene{scene, twin} {
		project := domain.Project{ID: domain.ProjectID(p.Project), AccountID: domain.AccountID(p.Account)}
		facts = append(facts, project.StructuralFacts()...)
	}
	tuples := make([]service.RelationTuple, 0, len(facts))
	for _, fact := range facts {
		tuples = append(tuples, service.RelationTuple{User: fact.User, Relation: fact.Relation, Object: fact.Object})
	}
	writer, err := kanamepg.New(owner, nil).Writer(ctx)
	require.NoError(t, err)
	defer func() { _ = writer.Rollback(ctx) }()
	require.NoError(t, writer.EmitFGARelationWrite(ctx, tuples))
	require.NoError(t, writer.Commit(ctx))
}

func seedRegistryFixtureGrant(t *testing.T, ctx context.Context, owner *pgxpool.Pool, scene registrationscene.Scene,
	bundle *granteffect.Bundle, facts *catalog.Facts, logger *slog.Logger, scope domain.Scope,
) {
	t.Helper()
	role := domain.Role{ID: domain.RoleID(ids.NewID(domain.PrefixRole))}
	typ, scopeID := "project", scene.Project
	if scope == domain.ScopeAccount {
		typ, scopeID = "account", scene.Account
		role.AccountID = domain.AccountID(scopeID)
	} else {
		require.Equal(t, domain.ScopeProject, scope)
		role.ProjectID = domain.ProjectID(scopeID)
	}
	role.Name = domain.RoleName("registry_fixture_" + typ + "_grant")
	role.Rules = domain.Rules{{Module: "iam", Resources: []string{typ}, Verbs: []string{"*"}}}
	var err error
	role.Permissions, err = domain.CompileRules(role.Rules)
	require.NoError(t, err)
	projection, err := bundle.Projection(role)
	require.NoError(t, err)
	w, err := kanamepg.New(owner, nil).Writer(ctx)
	require.NoError(t, err)
	defer func() { _ = w.Rollback(ctx) }()
	_, err = w.RolesW().Insert(ctx, role)
	require.NoError(t, err)
	require.NoError(t, w.RolesW().ReplaceRuleSelectors(ctx, role.ID, projection.Selectors))
	require.NoError(t, w.RolesW().ReplaceRoleVerbs(ctx, role.ID, projection.Verbs))
	require.NoError(t, w.RolesW().ReplaceRuleRefs(ctx, role.ID, domain.RuleRefsOf(role.Rules)))
	actor := domain.Subject{Type: domain.SubjectTypeServiceAccount, ID: domain.SubjectID(authzguard.ServiceAccountIDForService("registry"))}
	binding, err := bindingset.Insert(ctx, w.AccessBindingsW(), domain.AccessBinding{
		ID: domain.AccessBindingID(ids.NewID(domain.PrefixAccessBinding)), RoleID: role.ID, Scope: scope,
		ResourceType: domain.ResourceType(typ), ResourceID: scopeID, Status: domain.AccessBindingStatusActive,
		SubjectType: actor.Type, SubjectID: actor.ID, Subjects: []domain.Subject{actor}, Target: domain.AccessTarget{AllInScope: true},
	})
	require.NoError(t, err)
	require.NoError(t, w.Commit(ctx))
	source := catalog.Fixed{F: facts}
	engine := reconcile.New(kanamepg.NewReconcileAdapter(owner, source), logger, source)
	require.NoError(t, engine.ReconcileBinding(ctx, binding.ID))
}

type registryPublicationState struct {
	effects string
	audits  map[string]json.RawMessage
}

func registryPublicationSnapshot(t *testing.T, ctx context.Context, owner *pgxpool.Pool, id string) registryPublicationState {
	t.Helper()
	var got registryPublicationState
	require.NoError(t, owner.QueryRow(ctx, `SELECT jsonb_build_object(
 'publication',(SELECT to_jsonb(p) FROM kaname.public_read_publication p WHERE (object_type,object_id)=('registry_repository',$1)),
 'mirror',(SELECT to_jsonb(m) FROM kaname.resource_mirror m WHERE (object_type,object_id)=('registry.repositories',$1)),
 'receipt',(SELECT jsonb_agg(to_jsonb(r) ORDER BY r.module,r.relation,r.subject_id) FROM kaname.producer_source_receipt r
  WHERE (object_type,object_id)=('registry_repository',$1)),
 'fact',(SELECT jsonb_agg(to_jsonb(f) ORDER BY f.relation,f.subject) FROM kaname.relation_fact f
  WHERE (object_type,object_id)=('registry_repository',$1)),
 'scope',(SELECT jsonb_agg(to_jsonb(s) ORDER BY s.account_id,s.project_id) FROM kaname.resource_registration_scope s
  WHERE (object_type,object_id)=('registry_repository',$1)),
 'journal',(SELECT jsonb_agg(to_jsonb(a) ORDER BY a.id) FROM kaname.fga_outbox a WHERE a.payload->>'object'='registry_repository:'||$1),
 'reconcile',(SELECT count(*) FROM kaname.resource_reconcile_outbox WHERE (object_type,object_id)=('registry.repositories',$1))
 )::text,
 (SELECT coalesce(jsonb_object_agg(a.id,to_jsonb(a)),'{}'::jsonb) FROM kaname.audit_outbox a
  WHERE a.event_payload#>>'{object,id}'=$1)`, id).Scan(&got.effects, &got.audits))
	return got
}

func registryPublicationOwnerReceipt(t *testing.T, ctx context.Context, owner *pgxpool.Pool, id, subject string) string {
	t.Helper()
	var got string
	require.NoError(t, owner.QueryRow(ctx, `SELECT jsonb_build_array(r.xmin::text,r.ctid::text,to_jsonb(r))::text
 FROM ONLY kaname.producer_source_receipt r
 WHERE (r.kind,r.module,r.object_type,r.object_id,r.relation,r.subject_type,r.subject_id)
       =('registration_owner','registry','registry_repository',$1,'owner','user',$2) AND r.active`,
		id, subject).Scan(&got))
	return got
}

func registryPublicationCatalogSnapshot(t *testing.T, ctx context.Context, owner *pgxpool.Pool) string {
	t.Helper()
	var got string
	require.NoError(t, owner.QueryRow(ctx, `SELECT jsonb_build_object(
 'revision',(SELECT jsonb_agg(to_jsonb(r)) FROM kaname.publication_model_revision r),
 'resources',(SELECT jsonb_agg(to_jsonb(c) ORDER BY c.dotted) FROM kaname.catalog_resource c WHERE c.module='registry'),
 'module',(SELECT to_jsonb(m) FROM kaname.catalog_module m WHERE m.module='registry')
 )::text`).Scan(&got))
	return got
}
