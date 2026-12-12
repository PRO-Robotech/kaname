// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package manifest_test

import (
	"os"
	"strings"
	"testing"

	"github.com/PRO-Robotech/kaname/internal/catalog"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/manifest"
	"github.com/PRO-Robotech/kaname/internal/manifest/roleexport"
	"github.com/stretchr/testify/require"
)

func accessLabelManifestFixture(t *testing.T) string {
	t.Helper()
	doc, err := os.ReadFile("testdata/vpc.nested-access-label-fixture.yaml")
	require.NoError(t, err)
	return string(doc)
}

func TestManifestAccessLabelsSurviveExportAndNestedSelection(t *testing.T) {
	m, err := manifest.Load([]byte(accessLabelManifestFixture(t)))
	require.NoError(t, err)
	exported, faults, _ := roleexport.ExportRoleRules(nil, m, nil)
	require.Empty(t, faults)
	rules := domain.Rules(exported["vpc.protected_reader"])
	require.Len(t, rules, 1)
	selectors := rules.MaterializingSelectors()
	require.Len(t, selectors, 2)
	for i, s := range selectors {
		objectType, team := "vpc.network", "parent"
		if i == 1 {
			objectType, team = "vpc.subnet", "child"
			require.NotNil(t, s.Container)
			require.Equal(t, domain.ArmAccessLabels, s.Container.Arm)
			require.Equal(t, map[string]string{"team": "parent"}, s.Container.MatchAccessLabels)
		}
		object := domain.MirrorObject{ObjectType: objectType, Labels: map[string]string{"team": team}}
		require.Equal(t, domain.ArmAccessLabels, s.Arm)
		require.False(t, s.MatchesObject(object))
		object.AccessLabels = map[string]string{"team": team}
		require.True(t, s.MatchesObject(object))
		delete(object.AccessLabels, "team")
		require.False(t, s.MatchesObject(object))
	}
}

func TestManifestAccessLabelsRefusesMalformedSelectors(t *testing.T) {
	accessLabelRoleManifest := accessLabelManifestFixture(t)
	for _, position := range []struct{ name, value, indent string }{
		{"owner", "parent", "        "}, {"child", "child", "            "},
	} {
		field := position.indent + "matchAccessLabels: "
		for _, tc := range []struct{ name, value, finding string }{
			{"null", "null", "must be a map of strings"},
			{"empty", "{}", "must be non-empty"},
			{"null value", "{team: ok, zone: null}", "values must be strings"},
			{"number", "{team: 12}", "values must be strings"},
			{"ordinary", "{team: ok}\n" + position.indent + "matchLabels: {team: ok}", "cannot combine with matchLabels"},
		} {
			t.Run(position.name+"/"+tc.name, func(t *testing.T) {
				doc := strings.Replace(accessLabelRoleManifest, field+"{team: "+position.value+"}", field+tc.value, 1)
				require.NotEqual(t, accessLabelRoleManifest, doc)
				m, err := manifest.Load([]byte(doc))
				require.Nil(t, m)
				require.ErrorContains(t, err, tc.finding)
			})
		}
	}
}

func TestManifestRegistryNestedAccessLabels(t *testing.T) {
	const original = `        children:
          - resources: [repositories]
            classes: [get, list]
`
	const protected = `        matchAccessLabels: {team: parent}
        children:
          - resources: [repositories]
            classes: [get, list]
            matchAccessLabels: {team: child, track: stable}
`
	doc := ndMutateReader(t, original, protected)
	m, err := manifest.Load(doc)
	require.NoError(t, err)
	exported, faults, _ := roleexport.ExportRoleRules(nil, m, nil)
	require.Empty(t, faults)
	rules := domain.Rules(exported["registry.reader"])
	require.Len(t, rules, 1)
	compiled, err := domain.CompileRules(rules)
	require.NoError(t, err)
	require.Empty(t, compiled)

	selectors := rules.MaterializingSelectors()
	require.Len(t, selectors, 2)
	parent, child := selectors[0], selectors[1]
	require.Equal(t, []string{"registry.registries"}, parent.ObjectTypes)
	require.Equal(t, []string{"registry.repositories"}, child.ObjectTypes)
	require.Equal(t, domain.ArmAccessLabels, parent.Arm)
	require.Equal(t, domain.ArmAccessLabels, child.Arm)
	require.NotNil(t, child.Container)
	require.Equal(t, "registry.registries", child.Container.Type)
	require.Equal(t, domain.ArmAccessLabels, child.Container.Arm)
	require.Equal(t, map[string]string{"team": "parent"}, child.Container.MatchAccessLabels)
	require.Equal(t, map[string]string{"team": "child", "track": "stable"}, child.MatchAccessLabels)

	registry := domain.MirrorObject{ObjectType: "registry.registries", Labels: map[string]string{"team": "parent"}}
	repository := domain.MirrorObject{ObjectType: "registry.repositories", Labels: map[string]string{"team": "child", "track": "stable"}}
	require.False(t, parent.MatchesObject(registry))
	require.False(t, child.MatchesObject(repository))
	registry.AccessLabels = map[string]string{"team": "parent"}
	repository.AccessLabels = map[string]string{"team": "child", "track": "stable", "extra": "kept"}
	require.True(t, parent.MatchesObject(registry))
	require.True(t, child.MatchesObject(repository))
	repository.AccessLabels["track"] = "other"
	require.False(t, child.MatchesObject(repository))
	delete(repository.AccessLabels, "track")
	require.False(t, child.MatchesObject(repository))

	ordinary := strings.Replace(protected, "            matchAccessLabels:", "            matchLabels:", 1)
	doc = ndMutateReader(t, original, ordinary)
	ndRequireFinding(t, doc, "type registry.repositories is not selectable")
}

func TestManifestExternalAccessLabelsUseOwnRegistrationPath(t *testing.T) {
	const role = `roles:
  - id: acme.widget_reader
    description: Read widget parts carrying the approved protected label
    tier: {tierType: iam.cluster, tierId: cluster_root}
    rules:
      - module: acme
        resources: [widgetPart]
        classes: [get]
        matchAccessLabels: {team: blue}
`
	document := acmeOwnParentManifest + role
	m, err := manifest.Load([]byte(document))
	require.NoError(t, err)
	require.Len(t, m.Roles, 1)
	_, err = manifest.Load([]byte(strings.Replace(document, "matchAccessLabels:", "matchLabels:", 1)))
	require.ErrorContains(t, err, "acme.widgetPart is not selectable")
	facts, err := catalog.NewFacts(catalog.Halves{Live: catalog.Rows{
		Modules: []string{"acme"},
		Resources: []catalog.ResourceRow{{Module: "acme", Resource: "widgetPart", ObjectType: "acme_widget_part",
			ParentTypes: []string{"project"}, ParentNames: []string{"project"}}},
		Verbs: []catalog.VerbRow{{Module: "acme", Resource: "widgetPart", Verb: "get", PerObject: true}},
	}})
	require.NoError(t, err)
	_, err = manifest.Load([]byte("apiVersion: iam/v1\nmodule: acme\n"+role), manifest.WithModuleSet(facts))
	require.NoError(t, err)
	_, err = manifest.Load([]byte(strings.Replace(document, "parents: [project]", "parents: [cluster]", 1)),
		manifest.WithModuleSet(facts))
	require.ErrorContains(t, err, "acme.widgetPart is not selectable")
}
