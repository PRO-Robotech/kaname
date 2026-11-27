// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package manifest_test

import (
	"os"
	"strings"
	"testing"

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

func TestManifestAccessLabelsOnRegistryParentKeepsRepositoryFeedGate(t *testing.T) {
	doc := ndMutateReader(t, "        children:", "        matchAccessLabels: {team: parent}\n        children:")
	m, err := manifest.Load(doc)
	require.NoError(t, err)
	rule := m.Roles[1].Rules[0].DomainRule()
	require.Equal(t, domain.ArmAccessLabels, rule.Arm())
	require.Equal(t, domain.ArmAnchor, rule.Children[0].Arm())

	doc = ndMutateReader(t, "            classes: [get, list]", "            classes: [get, list]\n            matchAccessLabels: {team: child}")
	ndRequireFinding(t, doc, "type registry.repositories is not selectable")
}
