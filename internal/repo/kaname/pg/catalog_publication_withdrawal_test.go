// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestCatalogPublicationCoverageKeepsOnlyEquivalentOrBroaderRegions(t *testing.T) {
	anchor := catalogPublicationArm{kind: "anchor"}
	names := func(ids ...string) catalogPublicationArm { return catalogPublicationArm{kind: "names", names: ids} }
	labels := func(values map[string]string) catalogPublicationArm {
		return catalogPublicationArm{kind: "labels", labels: values}
	}
	flat := func(arm catalogPublicationArm) catalogPublicationRegion { return catalogPublicationRegion{object: arm} }
	nested := func(object, container catalogPublicationArm) catalogPublicationRegion {
		return catalogPublicationRegion{object: object, container: container,
			containerType: "erp.book", containerObjectType: "erp_book"}
	}
	creatorOnly := flat(anchor)
	creatorOnly.createdBySubject = true
	for _, tc := range []struct {
		name      string
		removed   catalogPublicationRegion
		available []catalogPublicationRegion
		lost      bool
	}{
		{"identical", flat(anchor), []catalogPublicationRegion{flat(anchor)}, false},
		{"union of named siblings", flat(names("a", "b")), []catalogPublicationRegion{flat(names("b")), flat(names("a", "c"))}, false},
		{"one sibling uncovered", flat(names("a", "b")), []catalogPublicationRegion{flat(names("a", "c"))}, true},
		{"label implication", flat(labels(map[string]string{"team": "ops", "env": "dev"})), []catalogPublicationRegion{flat(labels(map[string]string{"team": "ops"}))}, false},
		{"stronger label loses access", flat(labels(map[string]string{"team": "ops"})), []catalogPublicationRegion{flat(labels(map[string]string{"team": "ops", "env": "dev"}))}, true},
		{"creator restriction loses access", flat(anchor), []catalogPublicationRegion{creatorOnly}, true},
		{"ancestor target differs from object", nested(names("a"), names("owner")), []catalogPublicationRegion{flat(anchor)}, true},
		{"container alternatives jointly cover", nested(names("a", "b"), names("x", "y")), []catalogPublicationRegion{
			nested(names("a", "b"), names("x")), nested(names("a"), names("y")), nested(names("b"), names("y")),
		}, false},
		{"one combination uncovered", nested(names("a", "b"), names("x", "y")), []catalogPublicationRegion{
			nested(names("a", "b"), names("x")), nested(names("a"), names("y")),
		}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.lost, catalogPublicationLosesRegion([]catalogPublicationRegion{tc.removed}, tc.available))
		})
	}
}
