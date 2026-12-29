// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package granteffect

import (
	"encoding/json"
	"testing"

	"github.com/PRO-Robotech/kaname/internal/authzmap"
	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/catalog"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/manifest"
	"github.com/PRO-Robotech/kaname/internal/modelcompose"
	"github.com/stretchr/testify/require"
)

func TestBundleProjectionIncludesTransitiveCatalogRows(t *testing.T) {
	rows := childRegistrationBundleRows()
	rows.Live.Modules = append(rows.Live.Modules, "iam", "other")
	rows.Live.Resources = append(rows.Live.Resources,
		catalog.ResourceRow{Module: "iam", Resource: "project", ObjectType: "project"},
		catalog.ResourceRow{Module: "other", Resource: "unrelated", ObjectType: "other_unrelated"},
	)
	rows.Live.Verbs = append(rows.Live.Verbs,
		catalog.VerbRow{Module: "example", Resource: "container", Verb: "allocate", ContainerParent: "archive_parent", ContainerRelation: "allocator"},
		catalog.VerbRow{Module: "other", Resource: "unrelated", Verb: "get", PerObject: true},
	)
	rows.Retired = catalog.Rows{
		Modules: []string{"unexpected", "retired", "example", "archive", "deep"},
		Resources: []catalog.ResourceRow{
			{Module: "example", Resource: "old", ObjectType: "example_old", ParentTypes: []string{"retired_bridge"}, ParentNames: []string{"parent"}, Writes: []string{"example_relation:user"}},
			{Module: "retired", Resource: "bridge", ObjectType: "retired_bridge", ParentTypes: []string{"example_child", "deep_parent"}, ParentNames: []string{"parent", "root"}},
			// Only the retired bridge reaches this module. The other edge returns to example.
			{Module: "deep", Resource: "parent", ObjectType: "deep_parent"},
			{Module: "archive", Resource: "parent", ObjectType: "archive_parent"},
			{Module: "unexpected", Resource: "unused", ObjectType: "unexpected_unused"},
		},
		Verbs: []catalog.VerbRow{
			{Module: "example", Resource: "old", Verb: "get", ContainerParent: "unexpected_unused"},
			{Module: "retired", Resource: "bridge", Verb: "get"},
		},
	}
	part, err := manifest.LoadWithReferent([]byte(childRegistrationBundleManifest), manifest.ReferentCanon)
	require.NoError(t, err)
	source, report, err := modelcompose.Compose(authzmodel.DSL, []*manifest.Manifest{part})
	require.NoError(t, err)
	bundle, err := NewBundle(t.Context(), source, rows, ProjectorVersion, report.KeyTerms...)
	require.NoError(t, err)

	wantSubset := rows
	wantSubset.Live.Modules = rows.Live.Modules[:2]
	wantSubset.Live.Resources = rows.Live.Resources[:3]
	wantSubset.Live.Verbs = rows.Live.Verbs[:4]
	wantSubset.Retired.Modules = rows.Retired.Modules[1:]
	wantSubset.Retired.Resources = rows.Retired.Resources[:4]
	role := domain.Role{Rules: domain.Rules{{
		Module: "example", Resources: []string{"container"}, Verbs: []string{"get"},
		ResourceNames: []string{"one"},
		Children:      []domain.Rule{{Resources: []string{"child"}, Verbs: []string{"get"}, ResourceNames: []string{"child-one"}}},
	}}}
	want := checkProjectionCatalog(t, bundle, role, wantSubset, []string{"archive", "deep", "example", "iam", "retired"})
	require.Len(t, want.Selectors, 2)
	require.NotNil(t, want.Selectors[1].Container)
	require.Equal(t, []domain.RoleVerb{
		{ObjectType: "example.container", Verb: "get"},
		{ObjectType: "example.child", Verb: "get"},
	}, want.Verbs)

	wildcardSubset := wantSubset
	wildcardSubset.Live = rows.Live
	wildcard := domain.Role{IsSystem: true, Rules: domain.Rules{{Module: "*", Resources: []string{"*"}, Verbs: []string{"*"}}}}
	checkProjectionCatalog(t, bundle, wildcard, wildcardSubset, []string{"archive", "deep", "example", "iam", "other", "retired"})

	// Both the constructor input and the public canonical bytes can be modified
	// while subsequent projections continue to read the admitted catalog.
	rows.Live.Resources[1].ParentTypes[0] = "changed"
	rows.Live.Resources[1].ChildRegistration.MaxChildren = 0
	rows.Retired.Resources[0].Writes[0] = "changed"
	bundle.CanonicalCatalog()[0] = '!'

	for range 8 {
		t.Run("parallel", func(t *testing.T) {
			t.Parallel()
			got, err := bundle.Projection(role)
			require.NoError(t, err)
			require.Equal(t, want, got)
			mutateBundleProjection(got)
			again, err := bundle.Projection(role)
			require.NoError(t, err)
			require.Equal(t, want, again)
		})
	}

	for _, invalid := range []*Bundle{nil, {}} {
		got, err := invalid.Projection(role)
		require.ErrorIs(t, err, ErrInvalidBundle)
		require.Zero(t, got)
	}
}

func checkProjectionCatalog(t *testing.T, bundle *Bundle, role domain.Role, subset catalog.Halves, modules []string) RoleProjection {
	t.Helper()
	raw, err := catalog.CanonicalJSON(subset)
	require.NoError(t, err)
	var want catalog.Halves
	require.NoError(t, json.Unmarshal(raw, &want))
	got, err := bundle.Projection(role)
	require.NoError(t, err)
	require.Equal(t, modules, got.Modules)
	require.Equal(t, want, got.Catalog)
	require.Equal(t, digest(raw), got.Checkpoint.RelevantCatalogID)
	require.Equal(t, bundle.Identity().ModelID, got.Checkpoint.ModelID)
	require.Equal(t, ProjectorVersion, got.Checkpoint.ProjectorVersion)
	return got
}

func mutateBundleProjection(p RoleProjection) {
	p.Modules[0] = "changed"
	for _, rows := range []catalog.Rows{p.Catalog.Live, p.Catalog.Retired} {
		rows.Modules[0] = "changed"
		rows.Verbs[0].Verb = "changed"
		for i := range rows.Resources {
			row := &rows.Resources[i]
			row.ObjectType = "changed"
			for _, field := range [][]string{row.ParentTypes, row.ParentNames, row.Writes} {
				if len(field) != 0 {
					field[0] = "changed"
				}
			}
			if row.ChildRegistration != nil {
				row.ChildRegistration.MaxChildren = 0
			}
		}
	}
	p.Verbs[0].Verb = "changed"
	for _, selector := range p.Selectors {
		selector.ObjectTypes[0] = "changed"
		selector.ResourceNames[0] = "changed"
		selector.Verbs[0] = "changed"
		for _, verbs := range selector.Grants {
			verbs[0] = "changed"
		}
		selector.Grants["changed"] = []string{"changed"}
		if selector.Container != nil {
			selector.Container.Type = "changed"
			selector.Container.ResourceNames[0] = "changed"
		}
	}
}

func BenchmarkBundleProjection(b *testing.B) {
	rows := catalog.Rows{Modules: authzmap.CatalogSeedModules()}
	for _, r := range authzmap.CatalogSeedResources() {
		rows.Resources = append(rows.Resources, catalog.ResourceRow{Module: r.Module, Resource: r.Resource, ObjectType: r.ObjectType})
	}
	for _, v := range authzmap.CatalogSeedVerbs() {
		rows.Verbs = append(rows.Verbs, catalog.VerbRow{Module: v.Module, Resource: v.Resource, Verb: v.Verb, PerObject: v.PerObject})
	}
	bundle, err := NewBundle(b.Context(), authzmodel.DSL, catalog.Halves{Live: rows}, ProjectorVersion)
	require.NoError(b, err)
	for _, tc := range []struct {
		name string
		role domain.Role
	}{
		{"project-get", domain.Role{Rules: domain.Rules{{Module: "iam", Resources: []string{"project"}, Verbs: []string{"get"}}}}},
		{"wildcard", domain.Role{IsSystem: true, Rules: domain.Rules{{Module: "*", Resources: []string{"*"}, Verbs: []string{"*"}}}}},
	} {
		b.Run(tc.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if _, err := bundle.Projection(tc.role); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
