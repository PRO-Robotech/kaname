// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"

	"github.com/PRO-Robotech/corelib/operations"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/modulecatalog"
	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/authzsnapshot"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
)

func TestResourceMetadataUsesObjectGetAndOneSnapshot(t *testing.T) {
	if testing.Short() {
		t.Skip("требуется PostgreSQL")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	dsn := setupTestDB(t)
	pool, err := pgxpool.New(ctx, dsn)
	require.NoError(t, err)
	defer pool.Close()
	plans, err := authzmodel.Shared()
	require.NoError(t, err)
	tenant := seedVerdictTenant(t, ctx, pool)
	const resourceType = "compute.instance"
	const objectID = "metadata-probe/old:v1"
	const emptyID = "metadata-probe/empty"
	const missingID = "metadata-probe/not-registered"
	granted := "service_account:" + tenant.granted
	bare := "service_account:" + tenant.bare

	// Регистрация создаёт пустую карту защищённых меток. Штатный триггер
	// запрещает заполнить её обычной записью, в том числе в этой фикстуре.
	_, err = pool.Exec(ctx, `INSERT INTO kaname.resource_mirror
		(object_type, object_id, parent_project_id, parent_account_id, labels)
		VALUES ($1, $2, $3, $4, '{"team":"display"}'),
		       ($1, $5, $3, $4, '{}')`, resourceType, objectID, tenant.projectID, tenant.accountID, emptyID)
	require.NoError(t, err)
	_, err = pool.Exec(ctx, `INSERT INTO kaname.relation_fact (object_type, object_id, relation, subject)
		VALUES ('compute_instance', $1, 'v_get', $4), ('compute_instance', $2, 'v_get', $4),
		       ('compute_instance', $3, 'v_get', $4), ('compute_instance', $1, 'v_list', $5)`,
		objectID, emptyID, missingID, granted, bare)
	require.NoError(t, err)

	config, err := pgxpool.ParseConfig(dsn)
	require.NoError(t, err)
	var writerCommitted bool
	var writeErr error
	config.ConnConfig.Tracer = resourceMetadataQueryTracer(func(c context.Context, sql string) {
		// Коммит владельца происходит между решением об объекте и чтением меток.
		if writerCommitted || !strings.HasPrefix(sql, "SELECT m.object_type, m.object_id, m.parent_project_id,") {
			return
		}
		_, writeErr = pool.Exec(c, `UPDATE kaname.resource_mirror SET labels = '{"team":"new"}'
			WHERE object_type = $1 AND object_id = $2`, resourceType, objectID)
		writerCommitted = true
	})
	reader, err := pgxpool.NewWithConfig(ctx, config)
	require.NoError(t, err)
	defer reader.Close()
	repo := kanamepg.NewResourceMetadataRepo(reader, plans)

	for _, c := range []struct{ subject, typ, id string }{
		{bare, resourceType, objectID},
		{granted, "iam.project", tenant.projectID},
		{granted, "unknown.resource", objectID},
	} {
		metadata, err := repo.ReadAuthorizedMirrorMetadata(resourceMetadataMachineCaller(ctx, c.subject), c.subject, c.typ, c.id)
		require.ErrorIs(t, err, iamerr.ErrPermissionDenied)
		require.Equal(t, domain.ResourceMetadata{}, metadata)
	}
	require.False(t, writerCommitted, "отказ не читает содержимое зеркала")

	metadata, err := repo.ReadAuthorizedMirrorMetadata(resourceMetadataMachineCaller(ctx, granted), granted, resourceType, objectID)
	require.NoError(t, err)
	require.True(t, writerCommitted)
	require.NoError(t, writeErr)
	require.Equal(t, domain.ResourceMetadata{
		ResourceType: resourceType, ResourceID: objectID,
		Labels: map[string]string{"team": "display"},
	}, metadata)
	metadata, err = repo.ReadAuthorizedMirrorMetadata(resourceMetadataMachineCaller(ctx, granted), granted, resourceType, objectID)
	require.NoError(t, err)
	require.Equal(t, "new", metadata.Labels["team"])
	require.Empty(t, metadata.AccessLabels)
	metadata, err = repo.ReadAuthorizedMirrorMetadata(resourceMetadataMachineCaller(ctx, granted), granted, resourceType, emptyID)
	require.NoError(t, err)
	require.Empty(t, metadata.Labels)
	require.Empty(t, metadata.AccessLabels)
	metadata, err = repo.ReadAuthorizedMirrorMetadata(resourceMetadataMachineCaller(ctx, granted), granted, resourceType, missingID)
	require.ErrorIs(t, err, iamerr.ErrNotFound)
	require.Equal(t, domain.ResourceMetadata{}, metadata)
}

func TestResourceMetadataUsesActivePublicationPlans(t *testing.T) {
	fixture := newClusterParticipantFixture(t, false)
	rig, owner := fixture.r, lifecycleOwner(fixture.r)
	ctx := rig.ctx
	const resourceType = "erp.contract"
	const modelType = "erp_contract"
	const objectID = "metadata-probe/contract"
	const knownType = "compute.instance"
	const knownID = "metadata-probe/known"

	tenant := seedVerdictTenant(t, ctx, rig.admin)
	granted := "service_account:" + tenant.granted
	bare := "service_account:" + tenant.bare

	// Seed an installed mirror row and the materialized object fact before FULL
	// activation. Restore the protected-label guard inside the same transaction.
	seed, err := rig.admin.Begin(ctx)
	require.NoError(t, err)
	lifecycleRollback(t, seed)
	_, err = seed.Exec(ctx, "ALTER TABLE kaname.resource_mirror DISABLE TRIGGER access_labels_immutable")
	require.NoError(t, err)
	_, err = seed.Exec(ctx, `INSERT INTO kaname.resource_mirror
		(object_type, object_id, parent_project_id, parent_account_id, labels, access_labels)
		VALUES ($1, $2, $3, $4, '{"team":"display"}', '{"team":"readers"}'),
		       ($5, $6, $3, $4, '{"team":"known"}', '{}')`,
		resourceType, objectID, tenant.projectID, tenant.accountID, knownType, knownID)
	require.NoError(t, err)
	_, err = seed.Exec(ctx, "ALTER TABLE kaname.resource_mirror ENABLE TRIGGER access_labels_immutable")
	require.NoError(t, err)
	_, err = seed.Exec(ctx, `INSERT INTO kaname.relation_fact (object_type, object_id, relation, subject)
		VALUES ($1, $2, 'v_get', $3), ($1, $2, 'v_list', $4),
		       ('compute_instance', $5, 'v_get', $3)`, modelType, objectID, granted, bare, knownID)
	require.NoError(t, err)
	require.NoError(t, seed.Commit(ctx))

	fullContractActivate(t, rig)
	initial, err := owner.BootstrapCatalogPublication(ctx, rig.bundle, nil)
	require.NoError(t, err)
	catalog := kanamepg.NewCatalogRepo(rig.runtime)
	startup, err := catalog.LoadActivePublication(ctx)
	require.NoError(t, err)
	require.False(t, startup.Plans.Declares(modelType, "v_get"))
	oldPin, err := authzsnapshot.WithContext(fixture.ctx(), &startup)
	require.NoError(t, err)

	repo := kanamepg.NewResourceMetadataRepo(rig.runtime, startup.Plans)
	got, err := repo.ReadAuthorizedMirrorMetadata(resourceMetadataMachineCaller(oldPin, granted), granted, knownType, knownID)
	require.NoError(t, err)
	require.Equal(t, "known", got.Labels["team"])

	got, err = repo.ReadAuthorizedMirrorMetadata(resourceMetadataMachineCaller(oldPin, granted), granted, resourceType, objectID)
	require.ErrorIs(t, err, iamerr.ErrPermissionDenied)
	require.Equal(t, domain.ResourceMetadata{}, got)

	contract, err := kanamepg.NewPublishedFullWriterContract(oldPin, rig.repo, initial)
	require.NoError(t, err)
	writer, err := kanamepg.NewCatalogWriteRepo(rig.runtime).WithFullWriterContract(contract)
	require.NoError(t, err)
	document := []byte(`apiVersion: iam/v1
module: erp
revision: 1
resources:
  - name: contract
    objectType: erp_contract
    parents: [project]
    producer: authored
    verbs: [get, list]
`)
	const maxBytes = 8192
	plan, err := modulecatalog.PlanCatalogPublication(oldPin, writer, "erp", document, maxBytes)
	require.NoError(t, err)
	_, err = modulecatalog.ApplyCatalogPublication(oldPin, writer, "erp", document, maxBytes, plan.StateToken)
	require.NoError(t, err)
	published, err := owner.LoadPublicationAuthorityBundle(ctx)
	require.NoError(t, err)
	advanced, err := owner.AdvanceNextCatalogPublication(ctx, published)
	require.NoError(t, err)
	require.True(t, advanced)
	current, err := catalog.LoadActivePublication(ctx)
	require.NoError(t, err)
	require.Greater(t, current.Revision, startup.Revision)
	require.True(t, current.Plans.Declares(modelType, "v_get"))
	currentPin, err := authzsnapshot.WithContext(ctx, &current)
	require.NoError(t, err)

	got, err = repo.ReadAuthorizedMirrorMetadata(resourceMetadataMachineCaller(currentPin, granted), granted, resourceType, objectID)
	require.NoError(t, err)
	require.Equal(t, domain.ResourceMetadata{
		ResourceType: resourceType, ResourceID: objectID,
		Labels: map[string]string{"team": "display"}, AccessLabels: map[string]string{"team": "readers"},
	}, got)

	got, err = repo.ReadAuthorizedMirrorMetadata(resourceMetadataMachineCaller(currentPin, bare), bare, resourceType, objectID)
	require.ErrorIs(t, err, iamerr.ErrPermissionDenied)
	require.Equal(t, domain.ResourceMetadata{}, got)

	got, err = repo.ReadAuthorizedMirrorMetadata(resourceMetadataMachineCaller(currentPin, granted), granted, knownType, knownID)
	require.NoError(t, err)
	require.Equal(t, "known", got.Labels["team"])

	got, err = repo.ReadAuthorizedMirrorMetadata(resourceMetadataMachineCaller(oldPin, granted), granted, knownType, knownID)
	require.ErrorIs(t, err, iamerr.ErrUnavailable)
	require.Equal(t, domain.ResourceMetadata{}, got)
}

func resourceMetadataMachineCaller(ctx context.Context, subject string) context.Context {
	return operations.WithPrincipal(ctx, operations.Principal{
		Type: "service_account", ID: strings.TrimPrefix(subject, "service_account:"),
	})
}

type resourceMetadataQueryTracer func(context.Context, string)

func (trace resourceMetadataQueryTracer) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	trace(ctx, data.SQL)
	return ctx
}

func (resourceMetadataQueryTracer) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}
