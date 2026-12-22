// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/config"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/modulecatalog"
	"github.com/PRO-Robotech/kaname/internal/authzsnapshot"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	"github.com/PRO-Robotech/kaname/internal/manifest"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/testsupport/publicreadfixture"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const registryPublicationExtension = `
  - name: replication_tasks
    objectType: registry_replication_task
    parents: [project]
    producer: authored
    verbs: [get]
`

type registryPublicationActivation struct {
	revision          int64
	digest, catalogID string
	phase             string
	manualHold        bool
}

type registryDeclarationState struct {
	live, retired []string
	models, parts []string
	activation    registryPublicationActivation
}

// Снимок одним запросом включает исходные байты обеих историй и все колонки
// каталожных строк, включая редакцию модуля и отметки снятых строк.
func readRegistryDeclarationState(t *testing.T, ctx context.Context, pool *pgxpool.Pool) registryDeclarationState {
	t.Helper()
	var state registryDeclarationState
	a := &state.activation
	require.NoError(t, pool.QueryRow(ctx, `
		WITH catalog_rows AS (
			SELECT live, to_jsonb(m)::text AS payload FROM kaname.catalog_module m
			UNION ALL SELECT live, to_jsonb(r)::text FROM kaname.catalog_resource r
			UNION ALL SELECT live, to_jsonb(v)::text FROM kaname.catalog_verb v
		)
		SELECT ARRAY(SELECT payload FROM catalog_rows WHERE live ORDER BY payload COLLATE "C"),
		       ARRAY(SELECT payload FROM catalog_rows WHERE NOT live ORDER BY payload COLLATE "C"),
		       ARRAY(SELECT to_jsonb(m)::text FROM kaname.publication_model_revision m ORDER BY revision),
		       ARRAY(SELECT to_jsonb(p)::text FROM kaname.module_part_revision p ORDER BY module COLLATE "C", revision),
		       a.revision, 'sha256:' || i.model_id, i.catalog_id, i.phase, a.manual_hold
		FROM kaname.authority_publication_activation a
		JOIN kaname.authority_semantic_identity i USING (singleton)
	`).Scan(&state.live, &state.retired, &state.models, &state.parts, &a.revision, &a.digest, &a.catalogID, &a.phase, &a.manualHold))
	return state
}

func assertRegistryPublicationUnchanged(t *testing.T, before, after registryDeclarationState) {
	t.Helper()
	assert.True(t, slices.Equal(before.live, after.live), "live catalog rows changed")
	assert.True(t, slices.Equal(before.retired, after.retired), "retired catalog rows changed")
	assert.True(t, slices.Equal(before.models, after.models), "published model history changed")
	assert.True(t, slices.Equal(before.parts, after.parts), "published part history changed")
	assert.Equal(t, before.activation, after.activation)
}

func registryReplicaHasPublication(ctx context.Context, replica *publicationReplica, revision int64, digest string, extension bool) bool {
	pinned, err := replica.profile.store.Pin(ctx)
	if err != nil {
		return false
	}
	snapshot, ok := authzsnapshot.FromContext(pinned)
	if !ok || snapshot.Revision != revision || snapshot.Digest != digest {
		return false
	}
	response, err := replica.catalog.ListPermissionCatalog(ctx, &iamv1.ListPermissionCatalogRequest{})
	if err != nil {
		return false
	}
	var registries, extensionSeen, extensionWithGet bool
	for _, module := range response.GetModules() {
		if module.GetModule() == "registry" {
			for _, resource := range module.GetResources() {
				switch resource.GetResource() {
				case "registries":
					registries = slices.Contains(resource.GetVerbs(), "get")
				case "replication_tasks":
					extensionSeen = true
					extensionWithGet = slices.Equal(resource.GetVerbs(), []string{"get"})
				}
			}
		}
	}
	return registries && extensionSeen == extension && extensionWithGet == extension
}

func TestCatalogPublicationRegistryDeclarationReplicas(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	t.Setenv(catalogSnapshotRefreshKnob, "15000")
	base, pool, _, logger := bootRolesOnLiveBase(t)
	ctx, cancel := context.WithTimeout(base, 180*time.Second)
	defer cancel()
	operator, reader := seedPublicationReplicaUsers(t, ctx, pool)
	adminCtx := publicationReplicaContext(ctx, operator)
	readerCtx := publicationReplicaContext(ctx, reader)

	initial, err := os.ReadFile("../../tests/authz-fixtures/registry-own-stand-fixture.yaml")
	require.NoError(t, err)
	installed, err := manifest.Load(initial)
	require.NoError(t, err)
	applier := modulecatalog.NewApplier(kanamepg.NewCatalogWriteRepo(pool))
	applied, skipped, err := applyDeliveredManifests(ctx, logger, applier, []*manifest.Manifest{installed})
	require.NoError(t, err)
	require.Empty(t, skipped)
	require.Equal(t, []*manifest.Manifest{installed}, applied)
	model, err := prepareComposedModel(logger, applied)
	require.NoError(t, err)
	halves, err := kanamepg.NewCatalogRepo(pool).ReadCatalogHalves(ctx)
	require.NoError(t, err)
	bundle, err := granteffect.NewBundle(ctx, model.text, halves, granteffect.ProjectorVersion, model.report.KeyTerms...)
	require.NoError(t, err)
	part, err := modulecatalog.NewBaselinePublishedPart("registry", initial)
	require.NoError(t, err)
	require.EqualValues(t, 1, part.Edition.Revision)
	owner := kanamepg.New(pool, nil)
	baseline, err := owner.BootstrapCatalogPublication(ctx, bundle, []modulecatalog.PublishedPart{part})
	require.NoError(t, err)

	current, err := publicreadfixture.WithoutRoles(initial)
	require.NoError(t, err)
	// У двух поставок отличаются только блоки registry. Вычеркивание
	// единственной строки сохраняет номер, записи, роли и посев.
	mountedLegacy, err := publicreadfixture.WithoutKey(initial)
	require.NoError(t, err)
	previous, err := manifest.Load(mountedLegacy, manifest.RequireRevision())
	require.NoError(t, err)
	require.NotNil(t, installed.Seed)
	require.Equal(t, installed.Seed, previous.Seed)
	require.Equal(t, installed.Roles, previous.Roles)
	modern, err := publicreadfixture.WithRevision(append(current, registryPublicationExtension...), 2)
	require.NoError(t, err)
	legacy, err := publicreadfixture.WithoutKey(modern)
	require.NoError(t, err)
	missingRevision, err := publicreadfixture.WithoutRevision(modern)
	require.NoError(t, err)
	stale, err := publicreadfixture.WithRevision(modern, 1)
	require.NoError(t, err)
	require.Equal(t, 1, bytes.Count(modern, []byte("    verbs: [get]\n")))
	conflict := bytes.Replace(modern, []byte("    verbs: [get]\n"), []byte("    verbs: [list]\n"), 1)

	readState := func(t *testing.T) registryDeclarationState {
		t.Helper()
		return readRegistryDeclarationState(t, ctx, pool)
	}
	before := readState(t)
	require.NotEmpty(t, before.live)
	require.NotEmpty(t, before.retired)
	require.Len(t, before.models, 1)
	require.Len(t, before.parts, 1)
	require.Equal(t, registryPublicationActivation{revision: baseline.Revision, digest: baseline.Digest, catalogID: baseline.CatalogID, phase: "active"}, before.activation)

	t.Run("full-startup-mounted-delivery", func(t *testing.T) {
		cfg := config.Config{
			AuthorityProtocol: config.AuthorityProtocolConfig{Participation: "participant", FullSemantics: true},
			Manifests:         config.ManifestsConfig{Dir: t.TempDir(), Required: true, Contract: manifest.ContractCurrent},
		}
		path := filepath.Join(cfg.Manifests.Dir, "registry.manifest.yaml")
		runtime := fullStartupRuntimePool(t, ctx, pool)
		require.NoError(t, os.WriteFile(path, initial, 0600))
		_, startup, err := prepareFullStartup(ctx, cfg, runtime, logger)
		require.NoError(t, err)
		require.NotNil(t, startup)
		require.NotNil(t, startup.publication)
		require.Equal(t, baseline.Revision, startup.publication.snapshot.Revision)
		require.Equal(t, baseline.Digest, startup.publication.snapshot.Digest)
		require.Len(t, startup.manifests, 1, "current delivery is selected for startup seed")
		require.Len(t, startup.documents, 1)
		require.Equal(t, initial, startup.documents[0].Bytes)
		assertRegistryPublicationUnchanged(t, before, readState(t))

		require.NoError(t, os.WriteFile(path, mountedLegacy, 0600))
		_, startup, err = prepareFullStartup(ctx, cfg, runtime, logger)
		t.Logf("startup with the prior registry delivery: %v", err)
		assert.ErrorContains(t, err, "registry_registry")
		assert.ErrorContains(t, err, filepath.Base(path))
		assert.Nil(t, startup)
		assertRegistryPublicationUnchanged(t, before, readState(t))
	})

	type rejectedPublication struct {
		name, reason string
		document     []byte
		code         codes.Code
	}
	plan := func(replica *publicationReplica, document []byte) (*iamv1.PlanCatalogPublicationResponse, error) {
		return replica.publication.PlanPublication(adminCtx, &iamv1.PlanCatalogPublicationRequest{Module: "registry", Document: document})
	}
	request := func(document []byte, token string) *iamv1.ApplyCatalogPublicationRequest {
		return &iamv1.ApplyCatalogPublicationRequest{Module: "registry", Document: document, StateToken: token}
	}
	checkRefusals := func(t *testing.T, replica *publicationReplica, token string, state registryDeclarationState, rejected []rejectedPublication) {
		t.Helper()
		for _, tc := range rejected {
			t.Run(tc.name, func(t *testing.T) {
				planned, err := plan(replica, tc.document)
				t.Logf("PlanPublication: %v", err)
				assert.Equal(t, tc.code, status.Code(err), "PlanPublication: %v", err)
				assert.ErrorContains(t, err, tc.reason, "PlanPublication")
				assert.Nil(t, planned)
				assertRegistryPublicationUnchanged(t, state, readState(t))

				op, err := replica.publication.ApplyPublication(adminCtx, request(tc.document, token))
				t.Logf("ApplyPublication: %v", err)
				assert.Equal(t, tc.code, status.Code(err), "ApplyPublication: %v", err)
				assert.ErrorContains(t, err, tc.reason, "ApplyPublication")
				assert.Nil(t, op)
				assertRegistryPublicationUnchanged(t, state, readState(t))
			})
		}
	}

	var published *iamv1.ApplyCatalogPublicationResponse
	var after registryDeclarationState
	if !t.Run("continuing-replicas", func(t *testing.T) {
		replicas := []*publicationReplica{
			startPublicationReplica(t, ctx, pool, logger, operator, reader),
			startPublicationReplica(t, ctx, pool, logger, operator, reader),
		}
		require.NotSame(t, replicas[0].profile.store, replicas[1].profile.store)
		require.NotSame(t, replicas[0].server, replicas[1].server)
		plans := make([]*iamv1.PlanCatalogPublicationResponse, len(replicas))
		for i, replica := range replicas {
			require.True(t, registryReplicaHasPublication(readerCtx, replica, baseline.Revision, baseline.Digest, false))
			plans[i], err = plan(replica, modern)
			require.NoError(t, err)
			require.NotEmpty(t, plans[i].GetStateToken())
			require.Equal(t, baseline.Revision+1, plans[i].GetModelRevision())
			require.NotEqual(t, baseline.Digest, plans[i].GetModelDigest())
		}
		require.Equal(t, plans[0].GetStateToken(), plans[1].GetStateToken())
		require.Equal(t, plans[0].GetModelDigest(), plans[1].GetModelDigest())
		assertRegistryPublicationUnchanged(t, before, readState(t))

		for i, replica := range replicas {
			t.Run(fmt.Sprintf("replica-%d", i+1), func(t *testing.T) {
				checkRefusals(t, replica, plans[i].GetStateToken(), before, []rejectedPublication{
					{"legacy-registry", "registry_registry", legacy, codes.InvalidArgument},
					{"missing-revision", "revision", missingRevision, codes.InvalidArgument},
				})
			})
		}
		if t.Failed() {
			return
		}

		originalApply := request(modern, plans[0].GetStateToken())
		published = applyReplicaPublication(t, adminCtx, replicas[0], originalApply)
		require.Equal(t, plans[0].GetModelRevision(), published.GetModelRevision())
		require.Equal(t, plans[0].GetModelDigest(), published.GetModelDigest())
		written := readState(t)
		require.Equal(t, before.activation.revision, written.activation.revision)
		require.Len(t, written.models, len(before.models)+1)
		require.Len(t, written.parts, len(before.parts)+1)
		require.True(t, slices.Equal(before.models, written.models[:len(before.models)]))
		require.True(t, slices.Equal(before.parts, written.parts[:len(before.parts)]))
		require.True(t, slices.Equal(before.retired, written.retired))
		require.False(t, slices.Equal(before.live, written.live))
		var stored []byte
		require.NoError(t, pool.QueryRow(ctx, `SELECT document FROM kaname.module_part_revision WHERE module='registry' AND revision=2`).Scan(&stored))
		require.Equal(t, modern, stored)

		activateReplicaPublication(t, ctx, owner, published.GetModelRevision())
		after = readState(t)
		require.Equal(t, published.GetModelRevision(), after.activation.revision)
		require.Equal(t, published.GetModelDigest(), after.activation.digest)
		require.Equal(t, "active", after.activation.phase)
		require.False(t, after.activation.manualHold)
		written.activation = after.activation
		assertRegistryPublicationUnchanged(t, written, after)
		require.Eventually(t, func() bool {
			for _, replica := range replicas {
				if !registryReplicaHasPublication(readerCtx, replica, published.GetModelRevision(), published.GetModelDigest(), true) {
					return false
				}
			}
			return true
		}, catalogSnapshotRefreshPeriod(), 50*time.Millisecond, "both continuing replicas must confirm the new model and catalog")
		t.Logf("both replicas confirmed model %d %s", published.GetModelRevision(), published.GetModelDigest())

		// Вторая реплика принимает повтор исходного запроса с прежним токеном.
		repeatPlan, err := plan(replicas[1], modern)
		require.NoError(t, err)
		require.Equal(t, published.GetModelRevision(), repeatPlan.GetModelRevision())
		require.Equal(t, published.GetModelDigest(), repeatPlan.GetModelDigest())
		require.NotEmpty(t, repeatPlan.GetStateToken())
		require.NotEqual(t, originalApply.GetStateToken(), repeatPlan.GetStateToken())
		repeated := applyReplicaPublication(t, adminCtx, replicas[1], originalApply)
		require.Equal(t, published.GetModelRevision(), repeated.GetModelRevision())
		require.Equal(t, published.GetModelDigest(), repeated.GetModelDigest())
		assertRegistryPublicationUnchanged(t, after, readState(t))
		for i, replica := range replicas {
			t.Run(fmt.Sprintf("replica-%d-after-activation", i+1), func(t *testing.T) {
				checkRefusals(t, replica, repeatPlan.GetStateToken(), after, []rejectedPublication{
					{"stale", "редакция манифеста 1 старше применённой 2", stale, codes.FailedPrecondition},
					{"conflict", "редакция манифеста 2 уже применена с другим содержимым", conflict, codes.FailedPrecondition},
				})
			})
		}
	}) {
		return
	}

	// Обе исходные реплики уже остановлены очисткой подтеста.
	restarted := startPublicationReplica(t, ctx, pool, logger, operator, reader)
	require.True(t, registryReplicaHasPublication(readerCtx, restarted, published.GetModelRevision(), published.GetModelDigest(), true))
	assertRegistryPublicationUnchanged(t, after, readState(t))
	t.Logf("restarted replica confirmed model %d %s", published.GetModelRevision(), published.GetModelDigest())
}
