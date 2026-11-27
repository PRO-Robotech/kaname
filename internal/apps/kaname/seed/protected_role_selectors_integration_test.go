// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package seed_test

import (
	"os"
	"testing"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/moduleroles"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/PRO-Robotech/kaname/internal/catalog"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/manifest"
	"github.com/PRO-Robotech/kaname/internal/manifest/roleexport"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/stretchr/testify/require"
)

func TestSystemRoleBackfillPersistsProtectedSelectorsAcrossPublication(t *testing.T) {
	if testing.Short() {
		t.Skip("нужен Postgres")
	}
	ctx, pool := newReseedPool(t)
	doc, err := os.ReadFile("../../../manifest/testdata/vpc.nested-access-label-fixture.yaml")
	require.NoError(t, err)
	m, err := manifest.Load(doc)
	require.NoError(t, err)

	live, err := kanamepg.NewCatalogRepo(pool).ReadLiveCatalog(ctx)
	require.NoError(t, err)
	facts, err := catalog.NewFacts(catalog.Halves{Live: live})
	require.NoError(t, err)
	reg, err := seed.LoadPermissionRegistry(ctx, nil)
	require.NoError(t, err)
	var entries []roleexport.CatalogEntry
	for _, r := range reg.All() {
		entries = append(entries, roleexport.CatalogEntry{FQN: r.FQN, RequiredRelation: r.RequiredRelation, ScopeObjectType: r.ScopeExtractor.ObjectType})
	}
	actions, _ := roleexport.Attribute(entries)
	rights, err := moduleroles.NewRightsExport(facts, actions)
	require.NoError(t, err)
	applier := moduleroles.NewApplier(moduleroles.NewRepoTxRunner(kanamepg.New(pool, nil)), rights)
	report, err := applier.Apply(ctx, m, moduleroles.BootActorID)
	require.NoError(t, err)
	require.Equal(t, 1, report.Written)
	id := string(domain.SystemRoleID(domain.RoleName(m.Roles[0].ID)))

	// Сначала начальный досев, затем его путь с закреплённым опубликованным
	// каталогом. На втором проходе обе строки уже имеют те же отпечатки.
	for _, pinned := range []*catalog.Facts{nil, facts} {
		require.NoError(t, seed.BackfillOwnerBindingsWithFacts(ctx, pool, pinned))
		var total, parent, child int
		err := pool.QueryRow(ctx, `SELECT count(*),
		          count(*) FILTER (WHERE container_type IS NULL AND object_types=ARRAY['vpc.network']
		            AND arm='access_labels' AND match_access_labels='{"team":"parent"}'::jsonb
		            AND match_labels='{}'::jsonb AND container_match_access_labels='{}'::jsonb),
		          count(*) FILTER (WHERE container_type='vpc.network' AND object_types=ARRAY['vpc.subnet']
		            AND arm='access_labels' AND match_access_labels='{"team":"child"}'::jsonb
		            AND container_arm='access_labels' AND container_match_access_labels='{"team":"parent"}'::jsonb
		            AND match_labels='{}'::jsonb AND container_match_labels='{}'::jsonb)
		        FROM kaname.role_rule_selectors WHERE role_id=$1`, id).Scan(&total, &parent, &child)
		require.NoError(t, err)
		require.Equal(t, 2, total)
		require.Equal(t, 1, parent)
		require.Equal(t, 1, child)
	}
}
